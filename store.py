"""
State store for the LTI tester.

Every piece of mutable app state that must survive a request (settings, OIDC states, launches,
HTTP exchange log, service tokens, rate-limit counters, LTI 1.1 nonces) goes through `Store`.
`LocalStore` keeps it in memory and in settings.json (what `./start.sh` uses). A DynamoDB
implementation can be added later behind the same methods; pick one with env LTI_STORE.

All methods are async so a remote implementation can await I/O. Each method is one atomic
operation (pop_state, rate_hit, nonce_add_if_absent in particular), which a DynamoDB item
update or conditional write can reproduce. A tenant key can later be added as a leading
argument or by wrapping a store per tenant; nothing here depends on there being only one.

Tenants: launches, exchanges, tokens and OIDC states are all scoped to a tenant id (the first
argument). A tenant record is {id, owner, label, client_id, deployment_id, issuers, ..., created_at}.
The built-in `local` tenant of local mode is not stored here; it is built from settings.json.
"""
import json
import os
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

STATE_TTL = 300               # seconds an OIDC state stays valid
MAX_PENDING_STATES = 500
MAX_LAUNCHES = 100
MAX_EXCHANGES = 300
MAX_RATE_KEYS = 10_000        # tracked rate-limit callers, oldest dropped


class Store(ABC):
    # ── settings ──
    @abstractmethod
    async def get_config(self) -> dict:
        """Persisted settings, or {} when none (caller merges defaults)."""

    @abstractmethod
    async def save_config(self, data: dict) -> None: ...

    # ── tenants ──
    @abstractmethod
    async def put_tenant(self, tenant: dict) -> None: ...

    @abstractmethod
    async def get_tenant(self, tenant_id: str) -> Optional[dict]: ...

    @abstractmethod
    async def list_tenants(self, owner: str) -> list[dict]:
        """The tenants of one owner, oldest first."""

    @abstractmethod
    async def delete_tenant(self, tenant_id: str) -> None:
        """Remove the tenant and all of its launches, exchanges, tokens, pending states and signing key."""

    @abstractmethod
    async def claim_host_label(self, label: str, tenant_id: str) -> bool:
        """Reserve a per-tenant hostname label for a tenant. False when the label is already taken."""

    @abstractmethod
    async def get_host_label(self, label: str) -> Optional[str]:
        """The tenant id a hostname label resolves to, or None."""

    @abstractmethod
    async def release_host_label(self, label: str) -> None: ...

    @abstractmethod
    async def put_tenant_key(self, tenant_id: str, private_pem: str) -> None:
        """The tenant's own RSA signing key (PEM). Never returned by any API."""

    @abstractmethod
    async def get_tenant_key(self, tenant_id: str) -> Optional[str]: ...

    # ── OIDC state (single use, TTL, bound to a tenant) ──
    @abstractmethod
    async def put_state(self, tenant_id: str, state: str, data: dict, ttl: float = STATE_TTL) -> None: ...

    @abstractmethod
    async def pop_state(self, tenant_id: str, state: str) -> Optional[dict]:
        """Atomic get-and-delete. None when unknown, already used, expired, or created for another tenant
        (a state of another tenant is left untouched)."""

    @abstractmethod
    async def count_states(self) -> int: ...

    # ── launches (newest first, capped per tenant) ──
    @abstractmethod
    async def add_launch(self, tenant_id: str, launch: dict) -> None:
        """Stores the launch with launch["tenant_id"] set."""

    @abstractmethod
    async def get_launch(self, launch_id: str, tenant_id: Optional[str] = None) -> Optional[dict]:
        """By id. With `tenant_id`, only a launch of that tenant. Launch-token routes call it without
        and take the tenant from the record."""

    @abstractmethod
    async def list_launches(self, tenant_id: str) -> list[dict]: ...

    @abstractmethod
    async def count_launches(self, tenant_id: str) -> int: ...

    @abstractmethod
    async def update_launch(self, launch_id: str, fields: dict) -> Optional[dict]:
        """Merge `fields` into a stored launch. Returns the updated launch, None if missing."""

    @abstractmethod
    async def clear_launches(self, tenant_id: str) -> None: ...

    # ── HTTP exchange log (newest first, capped per tenant) ──
    @abstractmethod
    async def add_exchange(self, tenant_id: str, exchange: dict) -> None:
        """Stores the exchange with exchange["tenant_id"] set."""

    @abstractmethod
    async def get_exchange(self, tenant_id: str, exchange_id: str) -> Optional[dict]: ...

    @abstractmethod
    async def list_exchanges(self, tenant_id: str) -> list[dict]: ...

    @abstractmethod
    async def count_exchanges(self, tenant_id: str) -> int: ...

    @abstractmethod
    async def clear_exchanges(self, tenant_id: str) -> None: ...

    # ── AGS access tokens (per tenant and scope) ──
    @abstractmethod
    async def get_token(self, tenant_id: str, scope_key: str) -> Optional[dict]:
        """{access_token, expires_at} or None."""

    @abstractmethod
    async def put_token(self, tenant_id: str, scope_key: str, token: dict) -> None: ...

    # ── rate limiting and replay protection ──
    @abstractmethod
    async def rate_hit(self, key: str, limit: int, window: float) -> bool:
        """Count a hit. True if allowed; False (and not counted) once `limit` hits fall in `window` seconds."""

    @abstractmethod
    async def nonce_add_if_absent(self, key: str, ttl: float) -> bool:
        """True if `key` was new (now remembered for `ttl` seconds); False on a replay."""

    @abstractmethod
    async def purge(self) -> None:
        """Drop expired states, nonces and stale rate-limit entries (periodic housekeeping)."""


class LocalStore(Store):
    """In-process memory, with settings persisted to a JSON file. Methods never await, so each is atomic."""

    def __init__(self, settings_file: Path | str = "settings.json"):
        self.settings_file = Path(settings_file)
        self._tenants: dict[str, dict] = {}
        self._tenant_keys: dict[str, str] = {}
        self._host_labels: dict[str, str] = {}               # hostname label -> tenant id
        self._states: dict[tuple, tuple[float, dict]] = {}   # (tenant, state) -> (expires_at, data)
        self._launches: dict[str, list[dict]] = {}           # tenant -> newest first
        self._exchanges: dict[str, list[dict]] = {}
        self._tokens: dict[tuple, dict] = {}                 # (tenant, scope) -> token
        self._hits: dict[str, list] = {}                    # key -> recent hit times
        self._rate_window: dict[str, float] = {}
        self._nonces: dict[str, float] = {}                 # key -> expires_at

    async def get_config(self) -> dict:
        if self.settings_file.exists():
            try:
                data = json.loads(self.settings_file.read_text())
            except Exception:
                data = {}
            try:
                os.chmod(self.settings_file, 0o600)
            except OSError:
                pass
            return data if isinstance(data, dict) else {}
        return {}

    async def save_config(self, data: dict) -> None:
        self.settings_file.write_text(json.dumps(data, indent=2))
        os.chmod(self.settings_file, 0o600)

    async def put_tenant(self, tenant):
        self._tenants[tenant["id"]] = dict(tenant)

    async def get_tenant(self, tenant_id):
        t = self._tenants.get(tenant_id)
        return dict(t) if t else None

    async def list_tenants(self, owner):
        return sorted((dict(t) for t in self._tenants.values() if t.get("owner") == owner),
                      key=lambda t: t.get("created_at", 0))

    async def claim_host_label(self, label, tenant_id):
        if label in self._host_labels:
            return False
        self._host_labels[label] = tenant_id
        return True

    async def get_host_label(self, label):
        return self._host_labels.get(label)

    async def release_host_label(self, label):
        self._host_labels.pop(label, None)

    async def delete_tenant(self, tenant_id):
        self._tenants.pop(tenant_id, None)
        for k in [k for k, v in self._host_labels.items() if v == tenant_id]:
            self._host_labels.pop(k, None)
        self._tenant_keys.pop(tenant_id, None)
        self._launches.pop(tenant_id, None)
        self._exchanges.pop(tenant_id, None)
        for k in [k for k in self._tokens if k[0] == tenant_id]:
            self._tokens.pop(k, None)
        for k in [k for k in self._states if k[0] == tenant_id]:
            self._states.pop(k, None)

    async def put_tenant_key(self, tenant_id, private_pem):
        self._tenant_keys[tenant_id] = private_pem

    async def get_tenant_key(self, tenant_id):
        return self._tenant_keys.get(tenant_id)

    async def put_state(self, tenant_id, state, data, ttl=STATE_TTL):
        self._states[(tenant_id, state)] = (time.time() + ttl, data)
        while len(self._states) > MAX_PENDING_STATES:
            self._states.pop(next(iter(self._states)), None)  # drop the oldest

    async def pop_state(self, tenant_id, state):
        item = self._states.pop((tenant_id, state), None)
        if item is None or time.time() > item[0]:
            return None
        return item[1]

    async def count_states(self):
        return len(self._states)

    async def add_launch(self, tenant_id, launch):
        launch["tenant_id"] = tenant_id
        items = self._launches.setdefault(tenant_id, [])
        items.insert(0, launch)
        if len(items) > MAX_LAUNCHES:
            items.pop()

    async def get_launch(self, launch_id, tenant_id=None):
        pools = self._launches.values() if tenant_id is None else [self._launches.get(tenant_id, [])]
        for items in pools:
            for l in items:
                if l["id"] == launch_id:
                    return l
        return None

    async def list_launches(self, tenant_id):
        return list(self._launches.get(tenant_id, []))

    async def count_launches(self, tenant_id):
        return len(self._launches.get(tenant_id, []))

    async def update_launch(self, launch_id, fields):
        launch = await self.get_launch(launch_id)
        if launch is not None:
            launch.update(fields)
        return launch

    async def clear_launches(self, tenant_id):
        self._launches.pop(tenant_id, None)

    async def add_exchange(self, tenant_id, exchange):
        exchange["tenant_id"] = tenant_id
        items = self._exchanges.setdefault(tenant_id, [])
        items.insert(0, exchange)
        if len(items) > MAX_EXCHANGES:
            items.pop()

    async def get_exchange(self, tenant_id, exchange_id):
        return next((e for e in self._exchanges.get(tenant_id, []) if e["id"] == exchange_id), None)

    async def list_exchanges(self, tenant_id):
        return list(self._exchanges.get(tenant_id, []))

    async def count_exchanges(self, tenant_id):
        return len(self._exchanges.get(tenant_id, []))

    async def clear_exchanges(self, tenant_id):
        self._exchanges.pop(tenant_id, None)

    async def get_token(self, tenant_id, scope_key):
        return self._tokens.get((tenant_id, scope_key))

    async def put_token(self, tenant_id, scope_key, token):
        self._tokens[(tenant_id, scope_key)] = token

    async def rate_hit(self, key, limit, window):
        now = time.time()
        hits = [t for t in self._hits.pop(key, []) if now - t < window]
        allowed = len(hits) < limit
        if allowed:
            hits.append(now)
        self._hits[key] = hits  # re-inserted last, so the dict stays ordered by recency
        self._rate_window[key] = window
        while len(self._hits) > MAX_RATE_KEYS:
            old = next(iter(self._hits))
            self._hits.pop(old, None)
            self._rate_window.pop(old, None)
        return allowed

    async def nonce_add_if_absent(self, key, ttl):
        now = time.time()
        for k in [k for k, exp in self._nonces.items() if now > exp]:
            self._nonces.pop(k, None)
        if key in self._nonces:
            return False
        self._nonces[key] = now + ttl
        return True

    async def purge(self):
        now = time.time()
        for s in [s for s, (exp, _) in self._states.items() if now > exp]:
            self._states.pop(s, None)
        for k in [k for k, exp in self._nonces.items() if now > exp]:
            self._nonces.pop(k, None)
        for k in [k for k, h in self._hits.items()
                  if not any(now - t < self._rate_window.get(k, 0) for t in h)]:
            self._hits.pop(k, None)
            self._rate_window.pop(k, None)


def make_store() -> Store:
    kind = os.environ.get("LTI_STORE", "local").strip().lower() or "local"
    if kind == "local":
        return LocalStore()
    if kind == "dynamo":
        from store_dynamo import DynamoStore   # boto3 is only needed (and present) on Lambda
        return DynamoStore()
    raise RuntimeError(f"Unknown LTI_STORE value {kind!r}; supported: local, dynamo")
