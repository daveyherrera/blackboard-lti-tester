"""
DynamoDB implementation of `Store` (hosted mode on Lambda).

One table, on-demand, TTL attribute `ttl` (epoch seconds), one GSI `gsi1` (gsi1pk / gsi1sk).
TTL deletes lag by up to 48 hours, so every read checks expiry in code. Nothing here ever Scans.

Item layout (pk / sk):
  tenant key T#<tid> / KEY                     pem (the tenant's private signing key); removed with the tenant
  tenant    T#<tid>  / META                    gsi1pk=OWN#<owner>, gsi1sk=T#<tid>; no ttl
  host label H#<label> / H                     tid; label -> tenant pointer (per-tenant hostname); removed with the tenant
  state     S#<state> / S                      tenant_id, expires_at, data; ttl = expiry + 60
  state ref T#<tid>  / ST#<state>              lets delete_tenant find pending states without a Scan
  launch    T#<tid>  / L#<inverted ms>#<id>    newest first; id, data; ttl 24 h
  launch ptr LID#<id> / L                      tid + sk of the launch (see below)
  exchange  T#<tid>  / X#<inverted ms>#<id>    same shape as launch
  exch. ptr XID#<id> / X
  token     T#<tid>  / TOK#<sha256(scope)>     data; ttl = expires_at - 60
  rate      R#<key>  / <window start epoch>    n (counter); ttl = window end + 120
  nonce     N#<key>  / N                       ttl

Why a pointer item and not a second full copy: get_launch(id) arrives without a tenant, and update_launch
must change one record. With a pointer there is exactly one copy of the launch, so no two writes can
disagree; the price is a second (cheap, 1 KB) read on get_launch.

Payloads are stored as one JSON string in `data`: no float/Decimal conversion, no empty-string rules, and
a size we can measure. Bodies are trimmed so an item stays under ~100 KB (the table limit is 400 KB).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from typing import Any, Optional

from store import MAX_EXCHANGES, MAX_LAUNCHES, STATE_TTL, Store

RECORD_TTL = 24 * 3600          # launches and exchanges
MAX_ITEM_BYTES = 100_000
_KEYS_PROJ = "#sk, #id"         # attribute names are aliased so a reserved word can never bite
_INV = 10 ** 13                 # inverted-timestamp base: sk sorts newest first


_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,128}")
_LABEL_RE = re.compile(r"[a-z0-9]{1,63}")


def _valid(*ids) -> bool:
    """Ids that arrive from outside (state, launch, exchange, tenant) become key parts; anything else is 'not found'."""
    return all(isinstance(i, str) and _ID_RE.fullmatch(i) for i in ids)


def _need(*ids) -> None:
    if not _valid(*ids):
        raise ValueError("invalid id")


def _s(v: str) -> dict:
    return {"S": v}


def _n(v) -> dict:
    return {"N": str(int(v))}


def _is_conditional_failure(exc: Exception) -> bool:
    return getattr(exc, "response", {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException"


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _short(key: str, limit: int = 200) -> str:
    """Keys built from caller data stay inside DynamoDB's key size limits."""
    return key if len(key.encode()) <= limit else _hash(key)


def _truncate(obj: Any, cap: int) -> Any:
    if isinstance(obj, str):
        return obj if len(obj) <= cap else obj[:cap] + f"…[truncated, {len(obj)} total chars]"
    if isinstance(obj, dict):
        return {k: _truncate(v, cap) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_truncate(v, cap) for v in obj]
    return obj


def _dump(obj: Any) -> str:
    """JSON for an item, with long strings cut until it fits MAX_ITEM_BYTES."""
    text = json.dumps(obj, default=str, separators=(",", ":"))
    for cap in (20_000, 4_000, 1_000, 200):
        if len(text.encode()) <= MAX_ITEM_BYTES:
            return text
        text = json.dumps(_truncate(obj, cap), default=str, separators=(",", ":"))
    if len(text.encode()) > MAX_ITEM_BYTES:  # thousands of small fields: keep only the identity
        keep = {k: obj[k] for k in ("id", "tenant_id", "timestamp") if isinstance(obj, dict) and k in obj}
        keep["truncated"] = True
        text = json.dumps(keep, default=str)
    return text


class DynamoStore(Store):
    def __init__(self, table: Optional[str] = None, client=None):
        self.table = table or os.environ.get("LTI_TABLE", "").strip()
        if not self.table:
            raise RuntimeError("LTI_STORE=dynamo needs LTI_TABLE (the DynamoDB table name)")
        if client is None:
            import boto3  # in the Lambda runtime; imported late so local mode never needs it
            from botocore.config import Config
            client = boto3.client("dynamodb", config=Config(retries={"max_attempts": 4, "mode": "standard"},
                                                            connect_timeout=3, read_timeout=5))
        self.ddb = client

    # ── plumbing ──
    async def _call(self, op: str, **kw):
        return await asyncio.to_thread(getattr(self.ddb, op), TableName=self.table, **kw)

    def _query_all(self, limit: Optional[int] = None, **kw) -> list[dict]:
        items: list[dict] = []
        start = None
        while True:
            args = dict(kw)
            if start:
                args["ExclusiveStartKey"] = start
            if limit is not None:
                args["Limit"] = limit - len(items)
            r = self.ddb.query(TableName=self.table, **args)
            items.extend(r.get("Items", []))
            start = r.get("LastEvaluatedKey")
            if not start or (limit is not None and len(items) >= limit):
                return items

    async def _query(self, pk: str, prefix: Optional[str] = None, limit: Optional[int] = None,
                     forward: bool = True, projection: Optional[str] = None) -> list[dict]:
        cond = "pk = :pk"
        vals = {":pk": _s(pk)}
        if prefix:
            cond += " AND begins_with(sk, :p)"
            vals[":p"] = _s(prefix)
        kw: dict = dict(KeyConditionExpression=cond, ExpressionAttributeValues=vals, ScanIndexForward=forward,
                        ConsistentRead=True)
        if projection:
            kw["ProjectionExpression"] = projection
            kw["ExpressionAttributeNames"] = {"#sk": "sk", "#id": "id"}
        return await asyncio.to_thread(self._query_all, limit, **kw)

    async def _count(self, pk: str, prefix: str) -> int:
        def run() -> int:
            total, start = 0, None
            while True:
                kw = dict(TableName=self.table, KeyConditionExpression="pk = :pk AND begins_with(sk, :p)",
                          ExpressionAttributeValues={":pk": _s(pk), ":p": _s(prefix)}, Select="COUNT",
                          ConsistentRead=True)
                if start:
                    kw["ExclusiveStartKey"] = start
                r = self.ddb.query(**kw)
                total += r["Count"]
                start = r.get("LastEvaluatedKey")
                if not start:
                    return total
        return await asyncio.to_thread(run)

    async def _batch_delete(self, keys: list[tuple[str, str]]) -> None:
        def run() -> None:
            for i in range(0, len(keys), 25):
                reqs = [{"DeleteRequest": {"Key": {"pk": _s(pk), "sk": _s(sk)}}} for pk, sk in keys[i:i + 25]]
                for _ in range(6):
                    r = self.ddb.batch_write_item(RequestItems={self.table: reqs})
                    reqs = r.get("UnprocessedItems", {}).get(self.table, [])
                    if not reqs:
                        break
                    time.sleep(0.2)
        if keys:
            await asyncio.to_thread(run)

    @staticmethod
    def _live(item: dict, now: Optional[float] = None) -> bool:
        ttl = item.get("ttl")
        return ttl is None or int(ttl["N"]) > (now if now is not None else time.time())

    # ── settings: hosted mode has no settings.json; server.py never calls these there ──
    async def get_config(self) -> dict:
        return {}

    async def save_config(self, data: dict) -> None:
        return None

    # ── tenants ──
    async def put_tenant(self, tenant: dict) -> None:
        _need(tenant['id'])
        owner = tenant.get("owner") or "-"
        await self._call("put_item", Item={
            "pk": _s(f"T#{tenant['id']}"), "sk": _s("META"),
            "gsi1pk": _s(f"OWN#{owner}"), "gsi1sk": _s(f"T#{tenant['id']}"),
            "data": _s(_dump(tenant)),
        })

    async def get_tenant(self, tenant_id: str) -> Optional[dict]:
        if not _valid(tenant_id):
            return None
        r = await self._call("get_item", Key={"pk": _s(f"T#{tenant_id}"), "sk": _s("META")}, ConsistentRead=True)
        item = r.get("Item")
        return json.loads(item["data"]["S"]) if item else None

    async def list_tenants(self, owner: str) -> list[dict]:
        items = await asyncio.to_thread(
            self._query_all, None, IndexName="gsi1", KeyConditionExpression="gsi1pk = :o",
            ExpressionAttributeValues={":o": _s(f"OWN#{owner or '-'}")})
        tenants = [json.loads(i["data"]["S"]) for i in items]
        return sorted(tenants, key=lambda t: t.get("created_at", 0))

    async def claim_host_label(self, label: str, tenant_id: str) -> bool:
        if not (isinstance(label, str) and _LABEL_RE.fullmatch(label)):
            raise ValueError("invalid label")
        _need(tenant_id)
        try:
            await self._call("put_item", Item={"pk": _s(f"H#{label}"), "sk": _s("H"), "tid": _s(tenant_id)},
                             ConditionExpression="attribute_not_exists(pk)")
            return True
        except Exception as e:
            if _is_conditional_failure(e):
                return False
            raise

    async def get_host_label(self, label: str) -> Optional[str]:
        if not (isinstance(label, str) and _LABEL_RE.fullmatch(label)):
            return None
        r = await self._call("get_item", Key={"pk": _s(f"H#{label}"), "sk": _s("H")}, ConsistentRead=True)
        item = r.get("Item")
        return item["tid"]["S"] if item else None

    async def release_host_label(self, label: str) -> None:
        if isinstance(label, str) and _LABEL_RE.fullmatch(label):
            await self._call("delete_item", Key={"pk": _s(f"H#{label}"), "sk": _s("H")})

    async def delete_tenant(self, tenant_id: str) -> None:
        if not _valid(tenant_id):
            return None
        meta = await self.get_tenant(tenant_id)
        if meta and meta.get("host_label"):
            await self.release_host_label(meta["host_label"])
        pk = f"T#{tenant_id}"
        items = await self._query(pk, projection=_KEYS_PROJ)
        keys: list[tuple[str, str]] = []
        for it in items:
            sk = it["sk"]["S"]
            keys.append((pk, sk))
            if sk.startswith("L#") and "id" in it:
                keys.append((f"LID#{it['id']['S']}", "L"))
            elif sk.startswith("X#") and "id" in it:
                keys.append((f"XID#{it['id']['S']}", "X"))
            elif sk.startswith("ST#"):
                keys.append((f"S#{sk[3:]}", "S"))
        keys.append((pk, "META"))
        await self._batch_delete(list(dict.fromkeys(keys)))

    # ── per-tenant signing key (same partition as the tenant, so delete_tenant removes it) ──
    async def put_tenant_key(self, tenant_id: str, private_pem: str) -> None:
        _need(tenant_id)
        await self._call("put_item", Item={"pk": _s(f"T#{tenant_id}"), "sk": _s("KEY"), "pem": _s(private_pem)})

    async def get_tenant_key(self, tenant_id: str) -> Optional[str]:
        if not _valid(tenant_id):
            return None
        r = await self._call("get_item", Key={"pk": _s(f"T#{tenant_id}"), "sk": _s("KEY")}, ConsistentRead=True)
        item = r.get("Item")
        return item["pem"]["S"] if item else None

    # ── OIDC state ──
    async def put_state(self, tenant_id: str, state: str, data: dict, ttl: float = STATE_TTL) -> None:
        _need(tenant_id, state)
        expires = time.time() + ttl
        life = int(expires) + 60
        await self._call("put_item", Item={
            "pk": _s(f"S#{state}"), "sk": _s("S"), "tenant_id": _s(tenant_id),
            "data": _s(_dump(data)), "expires_at": {"N": repr(expires)}, "ttl": _n(life)})
        await self._call("put_item", Item={
            "pk": _s(f"T#{tenant_id}"), "sk": _s(f"ST#{state}"), "ttl": _n(life)})

    async def pop_state(self, tenant_id: str, state: str) -> Optional[dict]:
        if not _valid(tenant_id, state):
            return None
        try:
            r = await self._call("delete_item", Key={"pk": _s(f"S#{state}"), "sk": _s("S")},
                                 ConditionExpression="tenant_id = :t",
                                 ExpressionAttributeValues={":t": _s(tenant_id)}, ReturnValues="ALL_OLD")
        except Exception as e:
            if _is_conditional_failure(e):
                return None  # unknown, used, or another tenant's state (left untouched)
            raise
        item = r.get("Attributes")
        if not item:
            return None
        try:
            await self._call("delete_item", Key={"pk": _s(f"T#{tenant_id}"), "sk": _s(f"ST#{state}")})
        except Exception:
            pass  # the reference item expires on its own
        if time.time() > float(item["expires_at"]["N"]):
            return None
        return json.loads(item["data"]["S"])

    async def count_states(self) -> int:
        return 0  # counting would need a Scan; only the local-mode /api/status shows this number

    # ── launches and exchanges (same shape) ──
    async def _add_record(self, kind: str, ptr: str, tenant_id: str, rec: dict, cap: int) -> None:
        rec["tenant_id"] = tenant_id
        rid = str(rec["id"])
        sk = f"{kind}#{_INV - int(time.time() * 1000):013d}#{rid}"
        life = _n(int(time.time()) + RECORD_TTL)
        await self._call("put_item", Item={"pk": _s(f"T#{tenant_id}"), "sk": _s(sk), "id": _s(rid),
                                           "data": _s(_dump(rec)), "ttl": life})
        await self._call("put_item", Item={"pk": _s(f"{ptr}#{rid}"), "sk": _s(kind), "tid": _s(tenant_id),
                                           "isk": _s(sk), "ttl": life})
        # cap per tenant: count, then drop the oldest few
        extra = await self._count(f"T#{tenant_id}", f"{kind}#") - cap
        if extra > 0:
            old = await self._query(f"T#{tenant_id}", f"{kind}#", limit=extra, forward=False,
                                    projection=_KEYS_PROJ)
            keys = []
            for it in old:
                keys += [(f"T#{tenant_id}", it["sk"]["S"]), (f"{ptr}#{it['id']['S']}", kind)]
            await self._batch_delete(keys)

    async def _find(self, kind: str, ptr: str, rid: str, tenant_id: Optional[str]) -> Optional[tuple[dict, dict]]:
        """(item, pointer) for a record id; None when missing, expired, or of another tenant."""
        p = (await self._call("get_item", Key={"pk": _s(f"{ptr}#{rid}"), "sk": _s(kind)},
                              ConsistentRead=True)).get("Item")
        if not p or not self._live(p):
            return None
        tid = p["tid"]["S"]
        if tenant_id is not None and tid != tenant_id:
            return None
        item = (await self._call("get_item", Key={"pk": _s(f"T#{tid}"), "sk": p["isk"]},
                                 ConsistentRead=True)).get("Item")
        if not item or not self._live(item):
            return None
        return item, p

    async def _list_records(self, kind: str, tenant_id: str, cap: int) -> list[dict]:
        items = await self._query(f"T#{tenant_id}", f"{kind}#", limit=cap)
        now = time.time()
        return [json.loads(i["data"]["S"]) for i in items if self._live(i, now)]

    async def _clear(self, kind: str, ptr: str, tenant_id: str) -> None:
        items = await self._query(f"T#{tenant_id}", f"{kind}#", projection=_KEYS_PROJ)
        keys = []
        for it in items:
            keys += [(f"T#{tenant_id}", it["sk"]["S"]), (f"{ptr}#{it['id']['S']}", kind)]
        await self._batch_delete(keys)

    async def add_launch(self, tenant_id: str, launch: dict) -> None:
        _need(tenant_id, launch.get('id'))
        await self._add_record("L", "LID", tenant_id, launch, MAX_LAUNCHES)

    async def get_launch(self, launch_id: str, tenant_id: Optional[str] = None) -> Optional[dict]:
        if not _valid(launch_id, *([tenant_id] if tenant_id is not None else [])):
            return None
        found = await self._find("L", "LID", launch_id, tenant_id)
        return json.loads(found[0]["data"]["S"]) if found else None

    async def list_launches(self, tenant_id: str) -> list[dict]:
        if not _valid(tenant_id):
            return []
        return await self._list_records("L", tenant_id, MAX_LAUNCHES)

    async def count_launches(self, tenant_id: str) -> int:
        if not _valid(tenant_id):
            return 0
        return await self._count(f"T#{tenant_id}", "L#")

    async def update_launch(self, launch_id: str, fields: dict) -> Optional[dict]:
        if not _valid(launch_id):
            return None
        found = await self._find("L", "LID", launch_id, None)
        if not found:
            return None
        item, _ = found
        launch = json.loads(item["data"]["S"])
        launch.update(fields)
        try:
            await self._call("update_item", Key={"pk": item["pk"], "sk": item["sk"]},
                             UpdateExpression="SET #d = :d", ConditionExpression="attribute_exists(pk)",
                             ExpressionAttributeNames={"#d": "data"},
                             ExpressionAttributeValues={":d": _s(_dump(launch))})
        except Exception as e:
            if _is_conditional_failure(e):
                return None  # deleted meanwhile
            raise
        return launch

    async def clear_launches(self, tenant_id: str) -> None:
        if not _valid(tenant_id):
            return None
        await self._clear("L", "LID", tenant_id)

    async def add_exchange(self, tenant_id: str, exchange: dict) -> None:
        _need(tenant_id, exchange.get('id'))
        await self._add_record("X", "XID", tenant_id, exchange, MAX_EXCHANGES)

    async def get_exchange(self, tenant_id: str, exchange_id: str) -> Optional[dict]:
        if not _valid(tenant_id, exchange_id):
            return None
        found = await self._find("X", "XID", exchange_id, tenant_id)
        return json.loads(found[0]["data"]["S"]) if found else None

    async def list_exchanges(self, tenant_id: str) -> list[dict]:
        if not _valid(tenant_id):
            return []
        return await self._list_records("X", tenant_id, MAX_EXCHANGES)

    async def count_exchanges(self, tenant_id: str) -> int:
        if not _valid(tenant_id):
            return 0
        return await self._count(f"T#{tenant_id}", "X#")

    async def clear_exchanges(self, tenant_id: str) -> None:
        if not _valid(tenant_id):
            return None
        await self._clear("X", "XID", tenant_id)

    # ── tokens ──
    async def get_token(self, tenant_id: str, scope_key: str) -> Optional[dict]:
        if not _valid(tenant_id):
            return None
        r = await self._call("get_item", Key={"pk": _s(f"T#{tenant_id}"), "sk": _s(f"TOK#{_hash(scope_key)}")},
                             ConsistentRead=True)
        item = r.get("Item")
        if not item or not self._live(item):
            return None
        return json.loads(item["data"]["S"])

    async def put_token(self, tenant_id: str, scope_key: str, token: dict) -> None:
        _need(tenant_id)
        expires = float(token.get("expires_at") or time.time() + 300)
        await self._call("put_item", Item={
            "pk": _s(f"T#{tenant_id}"), "sk": _s(f"TOK#{_hash(scope_key)}"),
            "data": _s(_dump(token)), "ttl": _n(expires - 60)})

    # ── rate limiting and replay protection ──
    async def rate_hit(self, key: str, limit: int, window: float) -> bool:
        """Fixed window (not the sliding window LocalStore uses): at most `limit` hits per window."""
        w = max(1, int(window))
        start = int(time.time() // w * w)
        try:
            await self._call(
                "update_item", Key={"pk": _s(f"R#{_short(key)}"), "sk": _s(str(start))},
                UpdateExpression="ADD n :one SET #t = :ttl",
                ConditionExpression="attribute_not_exists(n) OR n < :limit",
                ExpressionAttributeNames={"#t": "ttl"},
                ExpressionAttributeValues={":one": {"N": "1"}, ":limit": _n(limit), ":ttl": _n(start + w + 120)})
            return True
        except Exception as e:
            if _is_conditional_failure(e):
                return False
            raise

    async def nonce_add_if_absent(self, key: str, ttl: float) -> bool:
        now = int(time.time())
        try:
            await self._call(
                "put_item", Item={"pk": _s(f"N#{_short(key)}"), "sk": _s("N"), "ttl": _n(now + ttl)},
                ConditionExpression="attribute_not_exists(pk) OR #t < :now",   # an expired one TTL has not removed yet
                ExpressionAttributeNames={"#t": "ttl"}, ExpressionAttributeValues={":now": _n(now)})
            return True
        except Exception as e:
            if _is_conditional_failure(e):
                return False
            raise

    async def purge(self) -> None:
        return None  # DynamoDB TTL does it; expiry is also checked on every read
