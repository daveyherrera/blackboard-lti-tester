"""DynamoStore against an in-memory fake of the DynamoDB client (always), and against moto (when installed).
Also the Lambda origin guard. The fake only understands the expressions DynamoStore sends."""
import asyncio
import json
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import store_dynamo as sd  # noqa: E402
import lambda_handler as lh  # noqa: E402


def run(c):
    return asyncio.run(c)


class CondFail(Exception):
    response = {"Error": {"Code": "ConditionalCheckFailedException"}}


class FakeDynamo:
    page = 1000   # items per Query page; tests lower it to exercise pagination

    def __init__(self):
        self.items: dict[tuple, dict] = {}
        self.scans = 0

    @staticmethod
    def _k(key):
        return (key["pk"]["S"], key["sk"]["S"])

    def put_item(self, TableName, Item, ConditionExpression=None, ExpressionAttributeNames=None,
                 ExpressionAttributeValues=None):
        cur = self.items.get(self._k(Item))
        if ConditionExpression:
            assert ConditionExpression in ("attribute_not_exists(pk) OR #t < :now", "attribute_not_exists(pk)")
            if ConditionExpression == "attribute_not_exists(pk)":
                if cur:
                    raise CondFail()
            elif cur and not int(cur["ttl"]["N"]) < int(ExpressionAttributeValues[":now"]["N"]):
                raise CondFail()
        assert all(v for a in Item.values() for v in a.values()), "empty attribute value"
        self.items[self._k(Item)] = dict(Item)
        return {}

    def get_item(self, TableName, Key, ConsistentRead=False):
        it = self.items.get(self._k(Key))
        return {"Item": dict(it)} if it else {}

    def delete_item(self, TableName, Key, ConditionExpression=None, ExpressionAttributeValues=None,
                    ReturnValues=None):
        k = self._k(Key)
        cur = self.items.get(k)
        if ConditionExpression:
            assert ConditionExpression == "tenant_id = :t"
            if not cur or cur["tenant_id"] != ExpressionAttributeValues[":t"]:
                raise CondFail()
        self.items.pop(k, None)
        return {"Attributes": cur} if (cur and ReturnValues == "ALL_OLD") else {}

    def update_item(self, TableName, Key, UpdateExpression, ExpressionAttributeValues,
                    ExpressionAttributeNames=None, ConditionExpression=None):
        k = self._k(Key)
        cur = self.items.get(k)
        v = ExpressionAttributeValues
        if UpdateExpression == "ADD n :one SET #t = :ttl":
            assert ConditionExpression == "attribute_not_exists(n) OR n < :limit"
            if cur and "n" in cur and not int(cur["n"]["N"]) < int(v[":limit"]["N"]):
                raise CondFail()
            cur = cur or dict(Key)
            cur["n"] = {"N": str(int(cur.get("n", {"N": "0"})["N"]) + 1)}
            cur["ttl"] = v[":ttl"]
            self.items[k] = cur
        else:
            assert UpdateExpression == "SET #d = :d" and ConditionExpression == "attribute_exists(pk)"
            if not cur:
                raise CondFail()
            cur["data"] = v[":d"]
        return {}

    def query(self, TableName, KeyConditionExpression, ExpressionAttributeValues, IndexName=None,
              ScanIndexForward=True, Limit=None, ExclusiveStartKey=None, Select=None, ConsistentRead=False,
              ProjectionExpression=None, ExpressionAttributeNames=None):
        v = ExpressionAttributeValues
        if IndexName:
            assert KeyConditionExpression == "gsi1pk = :o"
            rows = [(i["gsi1sk"]["S"], i) for i in self.items.values() if i.get("gsi1pk") == v[":o"]]
            order = lambda r: r[0]
        else:
            assert KeyConditionExpression in ("pk = :pk AND begins_with(sk, :p)", "pk = :pk")
            pre = v[":p"]["S"] if ":p" in v else ""
            rows = [(i["sk"]["S"], i) for i in self.items.values()
                    if i["pk"] == v[":pk"] and i["sk"]["S"].startswith(pre)]
            order = lambda r: r[0]
        rows.sort(key=order, reverse=not ScanIndexForward)
        keys = [r[0] for r in rows]
        start = keys.index(ExclusiveStartKey["sk"]["S"]) + 1 if ExclusiveStartKey else 0
        n = min(self.page, Limit) if Limit else self.page
        chunk = rows[start:start + n]
        out = {"Count": len(chunk), "Items": [] if Select == "COUNT" else [dict(r[1]) for r in chunk]}
        if start + n < len(rows):
            last = chunk[-1][1]
            out["LastEvaluatedKey"] = {"pk": last["pk"], "sk": last["sk"]}
        return out

    def batch_write_item(self, RequestItems):
        for reqs in RequestItems.values():
            assert len(reqs) <= 25
            for r in reqs:
                self.items.pop(self._k(r["DeleteRequest"]["Key"]), None)
        return {"UnprocessedItems": {}}


def _backends():
    yield "fake"
    try:
        import moto  # noqa: F401
        yield "moto"
    except ImportError:
        yield pytest.param("moto", marks=pytest.mark.skip(reason="moto not installed"))


@pytest.fixture(params=list(_backends()))
def ds(request, monkeypatch):
    if request.param == "fake":
        client = FakeDynamo()
        return sd.DynamoStore("t", client=client)
    import boto3
    from moto import mock_aws
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "x")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    ctx = mock_aws()
    ctx.start()
    request.addfinalizer(ctx.stop)
    c = boto3.client("dynamodb")
    c.create_table(
        TableName="t", BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": a, "AttributeType": "S"} for a in ("pk", "sk", "gsi1pk", "gsi1sk")],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        GlobalSecondaryIndexes=[{"IndexName": "gsi1", "Projection": {"ProjectionType": "ALL"},
                                 "KeySchema": [{"AttributeName": "gsi1pk", "KeyType": "HASH"},
                                               {"AttributeName": "gsi1sk", "KeyType": "RANGE"}]}])
    return sd.DynamoStore("t", client=c)


def test_tenants_by_owner_oldest_first_and_delete_cleans_everything(ds):
    run(ds.put_tenant({"id": "a", "owner": "u1", "created_at": 2}))
    run(ds.put_tenant({"id": "b", "owner": "u1", "created_at": 1}))
    run(ds.put_tenant({"id": "c", "owner": "u2", "created_at": 1}))
    assert [t["id"] for t in run(ds.list_tenants("u1"))] == ["b", "a"]
    assert run(ds.get_tenant("c"))["owner"] == "u2" and run(ds.get_tenant("zz")) is None
    run(ds.add_launch("a", {"id": "L1"}))
    run(ds.add_exchange("a", {"id": "X1"}))
    run(ds.put_token("a", "scope", {"access_token": "t", "expires_at": time.time() + 3600}))
    run(ds.put_tenant_key("a", "PEM-A"))
    run(ds.put_tenant_key("c", "PEM-C"))
    assert run(ds.get_tenant_key("a")) == "PEM-A" and run(ds.get_tenant_key("zz")) is None
    run(ds.put_state("a", "st1", {"n": 1}))
    run(ds.put_state("c", "st2", {"n": 2}))
    run(ds.delete_tenant("a"))
    assert run(ds.get_tenant("a")) is None
    assert run(ds.get_launch("L1")) is None and run(ds.get_exchange("a", "X1")) is None
    assert run(ds.get_token("a", "scope")) is None and run(ds.pop_state("a", "st1")) is None
    assert run(ds.pop_state("c", "st2")) == {"n": 2}          # another tenant untouched
    assert run(ds.get_tenant("c")) is not None
    assert run(ds.get_tenant_key("a")) is None and run(ds.get_tenant_key("c")) == "PEM-C"


def test_pop_state_single_use_expiry_and_tenant_binding(ds):
    run(ds.put_state("t1", "s", {"x": 1}))
    assert run(ds.pop_state("t2", "s")) is None               # wrong tenant does not burn it
    assert run(ds.pop_state("t1", "s")) == {"x": 1}
    assert run(ds.pop_state("t1", "s")) is None
    run(ds.put_state("t1", "old", {"x": 1}, ttl=-1))
    assert run(ds.pop_state("t1", "old")) is None


def test_launches_newest_first_get_update_cap_clear(ds, monkeypatch):
    for i in range(3):
        run(ds.add_launch("t1", {"id": f"L{i}"}))
        time.sleep(0.003)
    run(ds.add_launch("t2", {"id": "other"}))
    assert [l["id"] for l in run(ds.list_launches("t1"))] == ["L2", "L1", "L0"]
    assert run(ds.count_launches("t1")) == 3
    assert run(ds.get_launch("L1"))["tenant_id"] == "t1"
    assert run(ds.get_launch("L1", "t1")) is not None
    assert run(ds.get_launch("L1", "t2")) is None
    out = run(ds.update_launch("L1", {"grade": 5}))
    assert out["grade"] == 5 and run(ds.get_launch("L1"))["grade"] == 5
    assert run(ds.update_launch("nope", {"a": 1})) is None
    monkeypatch.setattr(sd, "MAX_LAUNCHES", 2)
    run(ds._add_record("L", "LID", "t1", {"id": "L3"}, 2))
    ids = [l["id"] for l in run(ds.list_launches("t1"))]
    assert ids == ["L3", "L2"] and run(ds.get_launch("L0")) is None
    run(ds.clear_launches("t1"))
    assert run(ds.list_launches("t1")) == [] and run(ds.get_launch("L3")) is None
    assert run(ds.count_launches("t2")) == 1


def test_expired_records_are_hidden_even_if_ttl_has_not_deleted_them(ds):
    run(ds.add_launch("t1", {"id": "L"}))
    run(ds.add_exchange("t1", {"id": "X"}))
    run(ds.put_token("t1", "k", {"access_token": "a", "expires_at": time.time() + 3600}))
    fake = ds.ddb
    if not isinstance(fake, FakeDynamo):
        pytest.skip("manipulates raw items")
    for it in fake.items.values():
        if "ttl" in it:
            it["ttl"] = {"N": str(int(time.time()) - 5)}
    assert run(ds.get_launch("L")) is None and run(ds.list_launches("t1")) == []
    assert run(ds.get_exchange("t1", "X")) is None and run(ds.list_exchanges("t1")) == []
    assert run(ds.get_token("t1", "k")) is None


def test_exchanges_isolated_by_tenant_and_large_bodies_trimmed(ds):
    big = {"id": "X", "response": {"body": "z" * 500_000}}
    run(ds.add_exchange("t1", big))
    got = run(ds.get_exchange("t1", "X"))
    assert len(json.dumps(got)) < sd.MAX_ITEM_BYTES and "truncated" in got["response"]["body"]
    assert run(ds.get_exchange("t2", "X")) is None
    assert run(ds.count_exchanges("t1")) == 1 and run(ds.list_exchanges("t2")) == []
    run(ds.clear_exchanges("t1"))
    assert run(ds.count_exchanges("t1")) == 0


def test_tokens_per_tenant_and_scope(ds):
    tok = {"access_token": "a", "expires_at": time.time() + 3600}
    run(ds.put_token("t1", "cid scope " + "s" * 2000, tok))     # long keys are fine
    assert run(ds.get_token("t1", "cid scope " + "s" * 2000))["access_token"] == "a"
    assert run(ds.get_token("t2", "cid scope " + "s" * 2000)) is None


def test_rate_hit_fixed_window(ds):
    # a fresh key: exactly `limit` allowed in one window (retry once if the window rolled over mid-test)
    for attempt in range(2):
        key = f"k{attempt}"
        start = int(time.time() // 60)
        res = [run(ds.rate_hit(key, 3, 60)) for _ in range(5)]
        if int(time.time() // 60) == start:
            assert res == [True, True, True, False, False]
            break
    assert run(ds.rate_hit("other", 3, 60)) is True


def test_nonce_replay_and_expired_nonce_reusable(ds):
    assert run(ds.nonce_add_if_absent("n", 600)) is True
    assert run(ds.nonce_add_if_absent("n", 600)) is False
    assert run(ds.nonce_add_if_absent("e", -5)) is True
    assert run(ds.nonce_add_if_absent("e", 600)) is True      # TTL has not swept it yet, but it is expired


def test_config_is_noop_and_purge_is_noop(ds):
    run(ds.save_config({"a": 1}))
    assert run(ds.get_config()) == {} and run(ds.purge()) is None and run(ds.count_states()) == 0


def test_delete_tenant_paginates():
    fake = FakeDynamo()
    fake.page = 3
    ds = sd.DynamoStore("t", client=fake)
    run(ds.put_tenant({"id": "p", "owner": "u"}))
    for i in range(40):
        run(ds._add_record("L", "LID", "p", {"id": f"L{i}"}, 1000))
    run(ds.delete_tenant("p"))
    assert fake.items == {}


def test_requires_table_name(monkeypatch):
    monkeypatch.delenv("LTI_TABLE", raising=False)
    with pytest.raises(RuntimeError):
        sd.DynamoStore(client=object())


# ── Lambda origin guard ──
SECRET = "s" * 40


def _call(headers, secret=SECRET):
    seen = {}

    async def app(scope, receive, send):
        seen["scope"] = scope
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    sent = []

    async def send(m):
        sent.append(m)

    scope = {"type": "http", "client": ("10.0.0.1", 1), "headers": [(k.encode(), v.encode()) for k, v in headers]}
    run(lh.OriginGuard(app, secret)(scope, None, send))
    return sent, seen


def test_guard_rejects_missing_or_wrong_secret():
    for hdrs in ([], [("x-origin-verify", "nope")], [("x-origin-verify", SECRET + "x")]):
        sent, seen = _call(hdrs)
        assert sent[0]["status"] == 403 and sent[1]["body"] == b"" and not seen


def test_guard_sets_client_strips_secret_ignores_xff():
    sent, seen = _call([("x-origin-verify", SECRET), ("x-viewer-ip", "203.0.113.9"), ("cloudfront-viewer-address", "6.6.6.6:1"),
                        ("x-forwarded-for", "6.6.6.6")])
    assert sent[0]["status"] == 200
    assert seen["scope"]["client"] == ("203.0.113.9", 0)
    assert b"x-origin-verify" not in [k for k, _ in seen["scope"]["headers"]]


def test_guard_ipv6_viewer_address():
    _, seen = _call([("x-origin-verify", SECRET), ("x-viewer-ip", "2001:db8::1")])
    assert seen["scope"]["client"] == ("2001:db8::1", 0)


def test_guard_refuses_short_secret():
    with pytest.raises(RuntimeError):
        lh.OriginGuard(None, "short")


def test_each_viewer_gets_its_own_rate_bucket_behind_the_guard():
    """Behind Lambda every request comes from the CloudFront edge; the guard must hand the limiter the viewer."""
    ds = sd.DynamoStore("t", client=FakeDynamo())
    results = {}

    async def app(scope, receive, send):
        ip = scope["client"][0]
        results.setdefault(ip, []).append(await ds.rate_hit(f"oidc:{ip}", 2, 60))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def go():
        g = lh.OriginGuard(app, SECRET)
        async def send(m): pass
        for viewer in ["198.51.100.1"] * 3 + ["198.51.100.2"]:
            scope = {"type": "http", "client": ("130.176.0.1", 443),   # the edge address, same for everyone
                     "headers": [(b"x-origin-verify", SECRET.encode()), (b"x-viewer-ip", viewer.encode())]}
            await g(scope, None, send)
    run(go())
    assert results["198.51.100.1"] == [True, True, False] and results["198.51.100.2"] == [True]


BAD_IDS = ["x" * 129, "a#b", "a b", "", "../x", "é"]


def test_bad_external_ids_are_not_found_and_never_reach_dynamodb(ds):
    run(ds.put_tenant({"id": "t1", "owner": "u"}))
    run(ds.add_launch("t1", {"id": "L1"}))
    run(ds.add_exchange("t1", {"id": "X1"}))
    calls = []
    if isinstance(ds.ddb, FakeDynamo):
        for op in ("get_item", "delete_item", "query", "update_item", "put_item", "batch_write_item"):
            orig = getattr(ds.ddb, op)
            setattr(ds.ddb, op, lambda *a, _o=orig, _n=op, **k: calls.append(_n) or _o(*a, **k))
    for bad in BAD_IDS:
        assert run(ds.pop_state("t1", bad)) is None and run(ds.pop_state(bad, "s")) is None
        assert run(ds.get_launch(bad)) is None and run(ds.get_launch("L1", bad)) is None
        assert run(ds.get_exchange("t1", bad)) is None and run(ds.get_exchange(bad, "X1")) is None
        assert run(ds.update_launch(bad, {"a": 1})) is None
        assert run(ds.get_tenant(bad)) is None and run(ds.get_tenant_key(bad)) is None
        assert run(ds.list_launches(bad)) == [] and run(ds.list_exchanges(bad)) == []
        assert run(ds.count_launches(bad)) == 0 and run(ds.count_exchanges(bad)) == 0
        assert run(ds.get_token(bad, "k")) is None
        run(ds.delete_tenant(bad)); run(ds.clear_launches(bad)); run(ds.clear_exchanges(bad))
        with pytest.raises(ValueError):
            run(ds.put_state("t1", bad, {}))
        with pytest.raises(ValueError):
            run(ds.add_launch("t1", {"id": bad}))
    if isinstance(ds.ddb, FakeDynamo):
        assert calls == []
    assert run(ds.get_launch("L1")) is not None   # real data untouched


def test_guard_ignores_spoofed_cloudfront_viewer_address_and_bad_x_viewer_ip():
    _, seen = _call([("x-origin-verify", SECRET), ("cloudfront-viewer-address", "6.6.6.6:1")])
    assert seen["scope"]["client"] == ("10.0.0.1", 1)            # untouched: shared edge bucket
    for bad in ("not-an-ip", "1.2.3.4:5", "", "1.2.3.4, 5.6.7.8"):
        _, seen = _call([("x-origin-verify", SECRET), ("x-viewer-ip", bad)])
        assert seen["scope"]["client"] == ("10.0.0.1", 1)


def test_host_label_claim_resolve_and_release_with_tenant(ds):
    run(ds.put_tenant({"id": "t1", "owner": "o", "host_label": "abc123", "created_at": 1}))
    assert run(ds.claim_host_label("abc123", "t1")) is True
    assert run(ds.claim_host_label("abc123", "t2")) is False
    assert run(ds.get_host_label("abc123")) == "t1"
    assert run(ds.get_host_label("nope")) is None and run(ds.get_host_label("BAD!")) is None
    run(ds.delete_tenant("t1"))
    assert run(ds.get_host_label("abc123")) is None
