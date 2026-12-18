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

    # ── OIDC state (single use, TTL) ──
    @abstractmethod
    async def put_state(self, state: str, data: dict, ttl: float = STATE_TTL) -> None: ...

    @abstractmethod
    async def pop_state(self, state: str) -> Optional[dict]:
        """Atomic get-and-delete. None when unknown, already used, or expired."""

    @abstractmethod
    async def count_states(self) -> int: ...

    # ── launches (newest first, capped) ──
    @abstractmethod
    async def add_launch(self, launch: dict) -> None: ...

    @abstractmethod
    async def get_launch(self, launch_id: str) -> Optional[dict]: ...

    @abstractmethod
    async def list_launches(self) -> list[dict]: ...

    @abstractmethod
    async def update_launch(self, launch_id: str, fields: dict) -> Optional[dict]:
        """Merge `fields` into a stored launch. Returns the updated launch, None if missing."""

    @abstractmethod
    async def clear_launches(self) -> None: ...

    # ── HTTP exchange log (newest first, capped) ──
    @abstractmethod
    async def add_exchange(self, exchange: dict) -> None: ...

    @abstractmethod
    async def get_exchange(self, exchange_id: str) -> Optional[dict]: ...

    @abstractmethod
    async def list_exchanges(self) -> list[dict]: ...

    @abstractmethod
    async def clear_exchanges(self) -> None: ...

    # ── AGS access tokens ──
    @abstractmethod
    async def get_token(self, scope_key: str) -> Optional[dict]:
        """{access_token, expires_at} or None."""

    @abstractmethod
    async def put_token(self, scope_key: str, token: dict) -> None: ...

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
        self._states: dict[str, tuple[float, dict]] = {}   # state -> (expires_at, data)
        self._launches: list[dict] = []
        self._exchanges: list[dict] = []
        self._tokens: dict[str, dict] = {}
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

    async def put_state(self, state, data, ttl=STATE_TTL):
        self._states[state] = (time.time() + ttl, data)
        while len(self._states) > MAX_PENDING_STATES:
            self._states.pop(next(iter(self._states)), None)  # drop the oldest

    async def pop_state(self, state):
        item = self._states.pop(state, None)
        if item is None or time.time() > item[0]:
            return None
        return item[1]

    async def count_states(self):
        return len(self._states)

    async def add_launch(self, launch):
        self._launches.insert(0, launch)
        if len(self._launches) > MAX_LAUNCHES:
            self._launches.pop()

    async def get_launch(self, launch_id):
        return next((l for l in self._launches if l["id"] == launch_id), None)

    async def list_launches(self):
        return list(self._launches)

    async def update_launch(self, launch_id, fields):
        launch = await self.get_launch(launch_id)
        if launch is not None:
            launch.update(fields)
        return launch

    async def clear_launches(self):
        self._launches.clear()

    async def add_exchange(self, exchange):
        self._exchanges.insert(0, exchange)
        if len(self._exchanges) > MAX_EXCHANGES:
            self._exchanges.pop()

    async def get_exchange(self, exchange_id):
        return next((e for e in self._exchanges if e["id"] == exchange_id), None)

    async def list_exchanges(self):
        return list(self._exchanges)

    async def clear_exchanges(self):
        self._exchanges.clear()

    async def get_token(self, scope_key):
        return self._tokens.get(scope_key)

    async def put_token(self, scope_key, token):
        self._tokens[scope_key] = token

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
    raise RuntimeError(f"Unknown LTI_STORE value {kind!r}; supported: local")
