"""
BB LTI 1.3 Tester — FastAPI backend
"""
from __future__ import annotations
from collections import OrderedDict
import asyncio, csv, datetime, io, ipaddress, json, os, re, secrets, socket, time, uuid
from pathlib import Path
from typing import Optional

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
from fastapi import APIRouter, Depends, FastAPI, Request, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, JSONResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
import jwt
from jwt import PyJWK
from jwt.exceptions import PyJWTError, InvalidSignatureError, DecodeError
import base64, hashlib, hmac
from urllib.parse import quote, parse_qsl, urlsplit, urlunsplit, urlencode

import auth
from store import STATE_TTL, Store, make_store

# ── Config ──────────────────────────────────────────────────────────────────

KEYS_DIR = Path("keys")
JWKS_CACHE_TTL = 3600 # 1 hour
JWKS_FORCE_MIN_INTERVAL = 60  # a forced refetch (unknown kid) at most once per minute
MAX_NRPS_PAGES = 20
LAUNCH_TOKEN_TTL = 2 * 3600   # seconds a launch token stays usable
OIDC_LOGIN_LIMIT = 30         # per client address ...
OIDC_LOGIN_WINDOW = 60        # ... per this many seconds
PRIVILEGED_ROLES = {"Instructor", "Administrator", "TeachingAssistant"}
# Origins allowed to call the management API from a browser (dashboard on GitHub Pages or served locally)
ALLOWED_ORIGINS = [
    "https://daveyherrera.github.io",
    "http://localhost:8080",
    "http://127.0.0.1:8080",
]
_LOCAL_HOST_RE = re.compile(r"^(localhost|127\.0\.0\.1):\d{1,5}$")
GITHUB_PAGES_URL = "https://daveyherrera.github.io/blackboard-lti-tester"
_ngrok_domain = os.environ.get("NGROK_DOMAIN", "").strip()
PUBLIC_BACKEND_URL = f"https://{_ngrok_domain}" if _ngrok_domain else "http://localhost:8080"

# ── Mode ──────────────────────────────────────────────────────────────────────
# local  (default): one built-in tenant "local" whose settings live in settings.json; the dashboard
#                   on this machine manages it. LTI 1.1, ngrok and the endpoint check are available.
# hosted: many owners share one deployment; every tenant has its own /t/<id>/... URLs, and callers
#         of management routes sign in with a Cognito ID token (auth.py). No loopback exemption.
MODE = (os.environ.get("LTI_MODE", "local").strip().lower() or "local")
if MODE not in ("local", "hosted"):
    raise RuntimeError(f"Unknown LTI_MODE value {MODE!r}; supported: local, hosted")
HOSTED = MODE == "hosted"
if HOSTED:
    PUBLIC_BACKEND_URL = os.environ.get("LTI_PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not PUBLIC_BACKEND_URL.startswith("https://"):
        raise RuntimeError("LTI_MODE=hosted needs LTI_PUBLIC_BASE_URL set to the public https base URL "
                           "(for example https://lti.partners.blackboard.com)")
    # Browsers call the management API from the admin site, not from localhost
    ALLOWED_ORIGINS = [o.strip() for o in os.environ.get(
        "LTI_ADMIN_ORIGINS",
        "https://admin.partners.blackboard.com,https://admin-test.partners.blackboard.com").split(",") if o.strip()]

# Hosted: every tenant gets its own hostname <label>.<base host> (Blackboard refuses two tools on one domain
# or on a parent/sub of it). The base host keeps the management API, /static and the /t/<id>/... routes.
BASE_HOST = ""
_TENANT_HOST_RE = None
if HOSTED:
    BASE_HOST = (os.environ.get("LTI_BASE_HOST", "").strip().lower()
                 or (urlsplit(PUBLIC_BACKEND_URL).hostname or "").lower())
    _TENANT_HOST_RE = re.compile(rf"^([a-z0-9]{{1,63}})\.{re.escape(BASE_HOST)}$")
HOST_LABEL_LEN = 12
# Root paths a tenant host serves for its own tenant (rewritten to /t/<id><path>)
TENANT_HOST_PATHS = ("/oidc-login", "/login", "/redirect", "/launch", "/jwks")

LOCAL_TENANT_ID = "local"
MAX_TENANTS_PER_OWNER = 5
ALLOWED_ISSUERS = ("https://developer.blackboard.com", "https://blackboard.com")
DEFAULT_ISSUERS = ["https://developer.blackboard.com", "https://blackboard.com"]
TENANT_LABEL_MAX = 80
_TENANT_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")
_CLIENT_ID_RE = re.compile(r"[A-Za-z0-9._\-]{8,128}")
_DEPLOYMENT_ID_RE = re.compile(r"[A-Za-z0-9._:\-]{1,128}")

DEFAULT_CONFIG = {
    "client_id": "",
    "deployment_id": "",
    # These Blackboard values are constants — same for every deployment
    "oidc_auth_url": "https://developer.blackboard.com/api/v1/gateway/oidcauth",
    "jwks_url": "https://developer.blackboard.com/.well-known/jwks.json",
    "issuer": "https://developer.blackboard.com",  # what Blackboard LMS SaaS sends as iss (verified on 4001.9.0, 2026-12-16)
    "token_url": "https://developer.blackboard.com/api/v1/gateway/oauth2/jwttoken",
    # LTI 1.1 provider credentials — generated at first startup if empty
    "lti11_key": "",
    "lti11_secret": "",
}

LTI11_TIMESTAMP_WINDOW = 300  # seconds, +/-
LTI11_NONCE_TTL = 600
LTI1P1_CLAIM = "https://purl.imsglobal.org/spec/lti/claim/lti1p1"

# ── In-memory state ──────────────────────────────────────────────────────────

store: Store = make_store()  # settings, OIDC states, launches, exchange log, tokens, rate limits, nonces
jwks_cache: dict = {"keys": None, "fetched_at": 0, "last_forced": 0}
config: dict = {}  # in-process copy of the stored settings; kept in step by startup and /api/config

# ── Redaction helpers ─────────────────────────────────────────────────────────

_REDACT_FIELDS = {"client_assertion", "access_token", "id_token", "refresh_token"}
_MAX_BODY_DISPLAY = 30_000  # chars


def _redact_str(s: str, field_name: str = "") -> str:
    if len(s) > 40:
        return s[:28] + f"…[{len(s)} chars]"
    return s


def redact_req_headers(headers: dict) -> dict:
    out = {}
    for k, v in headers.items():
        if k.lower() == "authorization" and len(v) > 30:
            out[k] = v[:22] + "…[truncated]"
        else:
            out[k] = v
    return out


def redact_body(body, *, is_response: bool = False) -> object:
    if isinstance(body, dict):
        out = {}
        for k, v in body.items():
            if k in _REDACT_FIELDS and isinstance(v, str):
                out[k] = _redact_str(v, k)
            else:
                out[k] = v
        return out
    if isinstance(body, str) and len(body) > _MAX_BODY_DISPLAY:
        return body[:_MAX_BODY_DISPLAY] + f"…[truncated, {len(body)} total chars]"
    return body


def _interesting_resp_headers(headers: dict) -> dict:
    keep = {"content-type", "www-authenticate", "x-request-id", "link", "retry-after", "x-bb-error"}
    return {k: v for k, v in headers.items() if k.lower() in keep}

# ── Outbound URL guard ────────────────────────────────────────────────────────

def url_origin(url: str) -> tuple[str, str, int]:
    """(scheme, host, port) of a URL, with the default port filled in. Raises ValueError if malformed."""
    u = urlsplit(url)
    scheme = (u.scheme or "").lower()
    host = (u.hostname or "").lower()
    port = u.port or {"http": 80, "https": 443}.get(scheme, 0)
    return scheme, host, port


async def assert_safe_outbound_url(url: str) -> None:
    """Refuse non-https URLs and hosts that resolve to loopback/private/link-local/unspecified space."""
    try:
        scheme, host, port = url_origin(url)
    except ValueError:
        raise HTTPException(status_code=400, detail="Refusing outbound request: malformed URL")
    if scheme != "https" or not host:
        raise HTTPException(status_code=400, detail="Refusing outbound request: only https URLs are allowed")
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise HTTPException(status_code=502, detail=f"Refusing outbound request: cannot resolve {host}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if (not ip.is_global or ip.is_loopback or ip.is_private or ip.is_link_local
                or ip.is_unspecified or ip.is_multicast or ip.is_reserved):
            raise HTTPException(
                status_code=400,
                detail=f"Refusing outbound request: {host} resolves to a non-public address",
            )

# ── HTTP Exchange logger ──────────────────────────────────────────────────────

async def logged_request(
    method: str,
    url: str,
    *,
    tenant_id: str,
    headers: dict | None = None,
    json_body: object = None,
    form_data: dict | None = None,
    operation: str = "",
    launch_id: str | None = None,
    timeout: float = 20.0,
) -> tuple[httpx.Response, str]:
    """
    Make an HTTP request and record the full exchange in memory.
    Returns (response, exchange_id).
    """
    await assert_safe_outbound_url(url)
    exchange_id = str(uuid.uuid4())[:8]

    display_req_headers = redact_req_headers(headers or {})
    if form_data is not None:
        display_body = redact_body(form_data)
    elif json_body is not None:
        display_body = redact_body(json_body)
    else:
        display_body = None

    exchange: dict = {
        "id": exchange_id,
        "timestamp": time.time(),
        "operation": operation,
        "launch_id": launch_id,
        "request": {
            "method": method.upper(),
            "url": url,
            "headers": display_req_headers,
            "body": display_body,
        },
        "response": None,
        "ok": False,
        "duration_ms": 0,
        "error": None,
    }

    start = time.monotonic()
    try:
        req_kwargs: dict = {"headers": headers or {}}
        if json_body is not None:
            req_kwargs["json"] = json_body
        elif form_data is not None:
            req_kwargs["data"] = form_data

        async with httpx.AsyncClient(timeout=timeout) as client:
            r: httpx.Response = await getattr(client, method.lower())(url, **req_kwargs)

        duration_ms = round((time.monotonic() - start) * 1000, 1)

        try:
            resp_body = r.json()
        except Exception:
            resp_body = r.text

        exchange["response"] = {
            "status": r.status_code,
            "reason": r.reason_phrase,
            "headers": _interesting_resp_headers(dict(r.headers)),
            "all_headers": dict(r.headers),
            "body": redact_body(resp_body, is_response=True),
        }
        exchange["ok"] = r.is_success
        exchange["duration_ms"] = duration_ms

    except Exception as e:
        duration_ms = round((time.monotonic() - start) * 1000, 1)
        exchange["response"] = {
            "status": 0,
            "reason": "Connection Error",
            "headers": {},
            "all_headers": {},
            "body": str(e),
        }
        exchange["ok"] = False
        exchange["duration_ms"] = duration_ms
        exchange["error"] = str(e)
        await store.add_exchange(tenant_id, exchange)
        raise

    await store.add_exchange(tenant_id, exchange)
    return r, exchange_id


async def get_exchanges_by_ids(tenant_id: str, ids: list[str]) -> list[dict]:
    id_to_ex = {ex["id"]: ex for ex in await store.list_exchanges(tenant_id)}
    return [id_to_ex[i] for i in ids if i in id_to_ex]

# ── Startup helpers ───────────────────────────────────────────────────────────

async def load_config() -> dict:
    return {**DEFAULT_CONFIG, **await store.get_config()}


def ensure_keys() -> tuple[bytes, bytes]:
    """Generate RSA-2048 key pair if not present. Returns (private_pem, public_pem)."""
    KEYS_DIR.mkdir(exist_ok=True)
    priv_file = KEYS_DIR / "private.pem"
    pub_file = KEYS_DIR / "public.pem"
    if not priv_file.exists():
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend(),
        )
        priv_file.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        pub_file.write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    os.chmod(priv_file, 0o600)
    return priv_file.read_bytes(), pub_file.read_bytes()


def public_key_to_jwks(pub_pem: bytes) -> dict:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    key = load_pem_public_key(pub_pem, backend=default_backend())
    numbers = key.public_numbers()

    def int_to_base64url(n: int) -> str:
        length = (n.bit_length() + 7) // 8
        return base64.urlsafe_b64encode(n.to_bytes(length, "big")).rstrip(b"=").decode()

    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": "lti-tester-key-1",
                "n": int_to_base64url(numbers.n),
                "e": int_to_base64url(numbers.e),
            }
        ]
    }

def _b64u_int(n: int) -> str:
    return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


def jwk_thumbprint(n: str, e: str) -> str:
    """RFC 7638 thumbprint of an RSA public key, used as the kid of a tenant's key."""
    canonical = json.dumps({"e": e, "kty": "RSA", "n": n}, separators=(",", ":"), sort_keys=True)
    return base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode()


def generate_tenant_key_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


_tenant_pem_cache: "OrderedDict[str, tuple[str, str]]" = OrderedDict()   # tenant id -> (private pem, kid)
TENANT_KEY_CACHE_SIZE = 64


async def tenant_signing_key(tenant: dict) -> tuple[str, str]:
    """(private_pem, kid) used for everything signed on behalf of this tenant.
    `local` keeps the keys/ files and its original kid; every other tenant has its own key in the store."""
    tid = tenant["id"]
    if tid == LOCAL_TENANT_ID:
        if HOSTED:
            raise HTTPException(status_code=404, detail="Not found")
        return (KEYS_DIR / "private.pem").read_text(), "lti-tester-key-1"
    hit = _tenant_pem_cache.get(tid)
    if hit:
        _tenant_pem_cache.move_to_end(tid)
        return hit
    pem = await store.get_tenant_key(tid)
    if not pem:
        raise HTTPException(status_code=500, detail="Tenant signing key missing")
    pub = serialization.load_pem_private_key(pem.encode(), None).public_key().public_numbers()
    kid = jwk_thumbprint(_b64u_int(pub.n), _b64u_int(pub.e))
    _tenant_pem_cache[tid] = (pem, kid)
    while len(_tenant_pem_cache) > TENANT_KEY_CACHE_SIZE:
        _tenant_pem_cache.popitem(last=False)
    return pem, kid


async def sign_for_tenant(tenant: dict, claims: dict) -> str:
    pem, kid = await tenant_signing_key(tenant)
    return jwt.encode(claims, pem, algorithm="RS256", headers={"kid": kid})


async def tenant_jwks(tenant: dict) -> dict:
    pem, kid = await tenant_signing_key(tenant)
    pub = serialization.load_pem_private_key(pem.encode(), None).public_key()
    doc = public_key_to_jwks(pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    doc["keys"][0]["kid"] = kid
    return doc

# ── ngrok ────────────────────────────────────────────────────────────────────

async def get_ngrok_url() -> Optional[str]:
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await client.get("http://localhost:4040/api/tunnels")
            tunnels = r.json().get("tunnels", [])
            https = next(
                (t["public_url"] for t in tunnels if t["proto"] == "https"), None
            )
            # Static domains don't appear in tunnels API — fall back to known domain
            if not https and _ngrok_domain and r.status_code == 200:
                return f"https://{_ngrok_domain}"
            return https
    except Exception:
        return None

# ── JWKS fetch ───────────────────────────────────────────────────────────────

async def fetch_jwks(force: bool = False, url: str | None = None) -> Optional[list]:
    now = time.time()
    if (
        not force
        and jwks_cache["keys"]
        and (now - jwks_cache["fetched_at"]) < JWKS_CACHE_TTL
    ):
        return jwks_cache["keys"]
    if force:
        # Unknown-kid refetches are rate limited so forged tokens cannot make us hammer the JWKS endpoint
        if jwks_cache["keys"] and (now - jwks_cache["last_forced"]) < JWKS_FORCE_MIN_INTERVAL:
            return jwks_cache["keys"]
        jwks_cache["last_forced"] = now
    jwks_url = url or config.get("jwks_url")
    if not jwks_url:
        return None
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(jwks_url)
            r.raise_for_status()
            keys = r.json().get("keys", [])
            jwks_cache["keys"] = keys
            jwks_cache["fetched_at"] = now
            return keys
    except Exception:
        return jwks_cache.get("keys")

# ── LTI Service token ─────────────────────────────────────────────────────────

async def get_service_token(
    tenant: dict,
    scopes: list[str],
    launch_id: str | None = None,
) -> tuple[str, str | None]:
    """
    Get OAuth2 service token via JWT client assertion.
    Returns (access_token, exchange_id_or_None_if_cached).
    """
    scope_str = " ".join(sorted(scopes))
    # keyed by client id as well, so editing a tenant's Application ID never reuses the old key's token
    cache_key = f'{tenant.get("client_id", "")} {scope_str}'
    cached = await store.get_token(tenant["id"], cache_key)
    if cached and time.time() < cached["expires_at"] - 30:
        return cached["access_token"], None  # served from cache

    client_id = tenant.get("client_id", "")
    token_url = tenant.get("token_url") or DEFAULT_CONFIG["token_url"]
    now = int(time.time())

    assertion_claims = {
        "iss": client_id,
        "sub": client_id,
        "aud": [token_url],
        "iat": now,
        "exp": now + 300,
        "jti": secrets.token_urlsafe(16),
    }
    assertion = await sign_for_tenant(tenant, assertion_claims)

    r, ex_id = await logged_request(
        "POST",
        token_url,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        form_data={
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion,
            "scope": scope_str,
        },
        operation="token_request",
        tenant_id=tenant["id"],
        launch_id=launch_id,
        timeout=20.0,
    )
    r.raise_for_status()
    data = r.json()
    await store.put_token(tenant["id"], cache_key, {
        "access_token": data["access_token"],
        "expires_at": time.time() + data.get("expires_in", 3600),
    })
    return data["access_token"], ex_id


async def get_launch_or_404(launch_id: str) -> dict:
    launch = await store.get_launch(launch_id)
    if not launch:
        raise HTTPException(status_code=404, detail="Launch not found")
    return launch


def new_launch_token() -> tuple[str, str]:
    """Returns (token, sha256_hex). Only the hash is kept on the launch record."""
    token = secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()


def request_base(request: Optional[Request]) -> str:
    """https://<label>.<base> when the request arrived on a tenant host, else the public base URL."""
    label = request.scope.get("lti_tenant_host") if request is not None else None
    return f"https://{label}.{BASE_HOST}" if label else PUBLIC_BACKEND_URL


def launch_redirect_url(launch_id: str, token: str, suffix: str = "", base: str = "") -> str:
    # The token travels in the fragment so it never reaches server logs, Referer headers or ngrok
    return f"{base or PUBLIC_BACKEND_URL}/static/tool.html?launch={launch_id}{suffix}#t={token}"


def public_launch(launch: dict) -> dict:
    return {k: v for k, v in launch.items() if k not in ("token_hash", "token_expires_at")}


# ── Tenants ───────────────────────────────────────────────────────────────────

def new_launch_id() -> str:
    # 12 hex chars: launch ids are looked up across tenants by the token routes, so keep collisions remote
    return secrets.token_hex(6)


def local_tenant() -> dict:
    """The built-in tenant of local mode: today's settings.json, unchanged."""
    cfg = {**DEFAULT_CONFIG, **config}
    return {
        "id": LOCAL_TENANT_ID, "owner": LOCAL_TENANT_ID, "label": "Local (settings.json)", "builtin": True,
        "client_id": cfg["client_id"], "deployment_id": cfg["deployment_id"],
        "issuers": [cfg["issuer"] or DEFAULT_CONFIG["issuer"]],
        "oidc_auth_url": cfg["oidc_auth_url"], "jwks_url": cfg["jwks_url"], "token_url": cfg["token_url"],
        "created_at": 0,
    }


async def load_tenant(tenant_id: str) -> Optional[dict]:
    """The tenant record, or None. The built-in tenant exists in local mode only."""
    if not isinstance(tenant_id, str) or not _TENANT_ID_RE.fullmatch(tenant_id):
        return None
    if tenant_id == LOCAL_TENANT_ID:
        return None if HOSTED else local_tenant()
    return await store.get_tenant(tenant_id)


async def tenant_or_404(tenant_id: str) -> dict:
    tenant = await load_tenant(tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail="Not found")
    return tenant


async def tenant_of_launch(launch: dict) -> dict:
    """A launch's tenant is whatever the launch record says; never a request parameter."""
    tenant = await load_tenant(launch.get("tenant_id", ""))
    if tenant is None:
        raise HTTPException(status_code=404, detail="Launch not found")
    return tenant


async def require_principal(request: Request) -> str:
    principal = await auth.get_principal(request)
    if not principal:
        raise HTTPException(status_code=401, detail="Sign in required")
    return principal


async def owned_tenant(principal: str, tenant_id: str) -> dict:
    """The caller's own tenant. A tenant that is someone else's answers exactly like one that does not exist."""
    tenant = await load_tenant(tenant_id)
    if tenant is None or tenant.get("owner") != principal:
        raise HTTPException(status_code=404, detail="Not found")
    return tenant


async def public_base() -> str:
    if HOSTED:
        return PUBLIC_BACKEND_URL
    return (await get_ngrok_url()) or PUBLIC_BACKEND_URL


def tenant_urls(base: str, tenant_id: str, host_label: str = "") -> dict:
    """What an owner pastes into the Developer Portal. /launch is a Tool Redirect URL too, because
    Blackboard rejects deep-linked items whose URL is not in that list.
    A hosted tenant with a host_label gets its own hostname (root paths, plus "domain"); without one,
    the /t/<id>/... URLs on the base host."""
    if HOSTED and host_label:
        domain = f"{host_label}.{BASE_HOST}"
        root = f"https://{domain}"
        return {
            "domain": domain,
            "login_initiation": f"{root}/oidc-login",
            "redirect_urls": [f"{root}/redirect", f"{root}/launch"],
            "jwks": f"{root}/jwks",
            "target_link_uri": f"{root}/launch",
            "tool": {
                "domain": domain,
                "login_initiation": f"{root}/oidc-login",
                "redirect_urls": [f"{root}/redirect", f"{root}/launch"],
                "jwks": f"{root}/jwks",
            },
            "placement": {"target_link_uri": f"{root}/launch"},
        }
    root = f"{base}/t/{tenant_id}"
    return {
        "login_initiation": f"{root}/oidc-login",
        "redirect_urls": [f"{root}/redirect", f"{root}/launch"],
        "jwks": f"{root}/jwks",
        "target_link_uri": f"{root}/launch",
        # Grouped for the UI: what goes in the LTI tool registration vs. in each placement
        "tool": {
            "login_initiation": f"{root}/oidc-login",
            "redirect_urls": [f"{root}/redirect", f"{root}/launch"],
            "jwks": f"{root}/jwks",
        },
        "placement": {"target_link_uri": f"{root}/launch"},
    }


def public_tenant(tenant: dict) -> dict:
    return {k: tenant.get(k) for k in ("id", "label", "client_id", "deployment_id", "issuers", "created_at")} | {
        "builtin": bool(tenant.get("builtin")),
        "draft": not tenant.get("client_id"),   # no Application ID yet: URLs can be registered, launches are refused
    }


def is_dashboard_request(request: Request) -> bool:
    """Loopback client, no proxy headers, Host is localhost/127.0.0.1 (DNS rebinding), and any Origin is ours.
    Never true in hosted mode: behind Lambda every request comes from 127.0.0.1."""
    if HOSTED:
        return False
    if not is_local_request(request):
        return False
    if not _LOCAL_HOST_RE.match(request.headers.get("host", "").lower()):
        return False
    origin = request.headers.get("origin")
    return origin is None or origin in ALLOWED_ORIGINS


def require_dashboard(request: Request) -> None:
    """Dependency for management routes: dashboard on this machine only."""
    if not is_dashboard_request(request):
        raise HTTPException(status_code=403, detail="Management API is only available from localhost")


_LTI13_PRIV_ROLE_RE = re.compile(
    r"http://purl\.imsglobal\.org/vocab/lis/v2/membership(?:#(?:Instructor|Administrator)|/(?:Instructor|Administrator)#[A-Za-z]+)"
)
_LTI11_PRIV_ROLE_RE = re.compile(r"(?:urn:lti:role:ims/lis/)?(?:Instructor|Administrator|TeachingAssistant)")


def launch_is_privileged(launch: dict) -> bool:
    """
    True when the user holds a privileged CONTEXT role. Institution and system roles never count.
    1.3: membership#Instructor|Administrator, membership/Instructor|Administrator#<Sub> (e.g. TeachingAssistant),
    or the short names Instructor/Administrator. 1.1: urn:lti:role:ims/lis/Instructor|Administrator|TeachingAssistant
    or the short names.
    """
    if launch.get("version") == "1.1":
        roles = [r.strip() for r in str((launch.get("params") or {}).get("roles", "")).split(",")]
        return any(_LTI11_PRIV_ROLE_RE.fullmatch(r) for r in roles)
    roles = (launch.get("payload") or {}).get("https://purl.imsglobal.org/spec/lti/claim/roles", [])
    if not isinstance(roles, list):
        return False
    return any(isinstance(r, str) and (r in ("Instructor", "Administrator") or _LTI13_PRIV_ROLE_RE.fullmatch(r))
               for r in roles)


def token_matches(launch: dict | None, token: str) -> bool:
    """True when `token` is this launch's unexpired token. Same answer for no launch and wrong token."""
    stored = (launch or {}).get("token_hash", "")
    return bool(token) and bool(stored) and hmac.compare_digest(
        hashlib.sha256(token.encode()).hexdigest().encode(), stored.encode()
    ) and time.time() <= (launch or {}).get("token_expires_at", 0)


async def authorize_launch(request: Request, launch_id: str, *, require_valid: bool = True,
                     privileged_only: bool = False, token: str | None = None) -> dict:
    """
    Launch-scoped access: the local dashboard, or a caller holding this launch's X-Launch-Token
    (or, for plain form posts that cannot send headers, the `token` argument taken from the form).
    With require_valid, launches that failed validation cannot use service or deep-link routes.
    With privileged_only, a token holder must also be an instructor/admin/TA (the dashboard is exempt).
    Sets request.state.via_token so routes can tell the two apart.
    """
    request.state.via_token = False
    if is_dashboard_request(request):
        launch = await get_launch_or_404(launch_id)
    else:
        if token is None:
            token = request.headers.get("x-launch-token", "")
        launch = await store.get_launch(launch_id)
        if not token_matches(launch, token):
            raise HTTPException(status_code=403, detail="Launch token required")
        request.state.via_token = True
    if require_valid and launch.get("valid") is not True:
        raise HTTPException(status_code=403, detail="Launch did not pass validation")
    if privileged_only and request.state.via_token and not launch_is_privileged(launch):
        raise HTTPException(status_code=403, detail="This action needs an Instructor, Administrator or TeachingAssistant role")
    return launch


_LINEITEM_ID_RE = re.compile(r"[A-Za-z0-9_\-]+")


def resolve_lineitem_url(ags_claim: dict, requested: str | None, default_key: str = "lineitems",
                         allow_children: bool = True) -> str:
    """
    AGS URL to call. Without a request: the claim's own URL. With one, an allowlist:
      (a) exactly the `lineitem` claim, (b) exactly the `lineitems` claim, or (c) when allow_children,
      `<lineitems claim>/<id>` with exactly one extra segment of [A-Za-z0-9_-]. Anything else is 403.
    The /scores and /results suffixes are appended by the server, never taken from the client.
    """
    if not requested:
        default = ags_claim.get(default_key)
        if isinstance(default, str) and default:
            return default
        raise HTTPException(status_code=400, detail=f"No '{default_key}' URL in the launch's AGS claim")
    lineitem, lineitems = ags_claim.get("lineitem"), ags_claim.get("lineitems")
    if isinstance(requested, str):
        if isinstance(lineitem, str) and lineitem and requested == lineitem:
            return requested
        if isinstance(lineitems, str) and lineitems and requested == lineitems and allow_children:
            return requested
        if (allow_children and isinstance(lineitems, str) and lineitems
                and not any(c in lineitems for c in "?#%;")
                and requested.startswith(lineitems.rstrip("/") + "/")
                and _LINEITEM_ID_RE.fullmatch(requested[len(lineitems.rstrip("/")) + 1:])):
            return requested
    raise HTTPException(status_code=403, detail="lineitem_url is not the launch's line item or a direct child of its lineitems URL")

# ── JWT validation ───────────────────────────────────────────────────────────

# Pinned explicitly. The algorithm is never taken from the token's own header:
# that is what makes the "alg: none" and RS256-to-HS256 confusion attacks work.
ALLOWED_ALGS = ("RS256", "RS512")


def unverified_claims(token: str) -> dict:
    """Decode the payload WITHOUT verifying anything. Diagnostics only."""
    return jwt.decode(token, options={"verify_signature": False})


async def validate_lti_jwt(
    token: str, expected_nonce: str, tenant: dict
) -> tuple[bool, dict, str]:
    """
    Returns (valid, payload, error). The payload is returned only when the signature verified
    (so the dashboard can explain a claim failure); it is {} whenever the signature did not.
    """
    try:
        header = jwt.get_unverified_header(token)
    except PyJWTError as e:
        return False, {}, f"Cannot decode JWT header: {e}"

    client_id = tenant.get("client_id", "")
    if not client_id:
        return False, {}, "Invalid audience — Application ID (client_id) is not configured in Settings"

    kid = header.get("kid")
    alg = header.get("alg", "RS256")
    if alg not in ALLOWED_ALGS:
        return False, {}, f"Unsupported algorithm: {alg}"

    jwks_url = tenant.get("jwks_url") or DEFAULT_CONFIG["jwks_url"]
    keys = await fetch_jwks(url=jwks_url)
    if not keys:
        return (
            False,
            {},
            "Cannot fetch Blackboard's JWKS — check JWKS URL in Settings",
        )

    signing_key = next((k for k in keys if k.get("kid") == kid), None)
    if not signing_key:
        keys = await fetch_jwks(force=True, url=jwks_url)
        signing_key = next((k for k in (keys or []) if k.get("kid") == kid), None)
    if not signing_key:
        return False, {}, f"No JWKS key found for kid={kid!r}"

    issuers = list(tenant.get("issuers") or DEFAULT_ISSUERS)   # any listed issuer is accepted
    try:
        public_key = PyJWK.from_dict(signing_key).key
        payload = jwt.decode(
            token,
            public_key,
            algorithms=list(ALLOWED_ALGS),
            audience=client_id,
            issuer=issuers,
            leeway=60,
            options={"require": ["exp", "iat", "nonce", "iss", "aud"]},
        )
    except (InvalidSignatureError, DecodeError) as e:
        return False, {}, f"JWT verification failed: {e}"
    except PyJWTError as e:
        # The signature checked out (PyJWT verifies it before the claims), so the claims are safe to show
        try:
            payload = unverified_claims(token)
        except Exception:
            payload = {}
        return False, payload, f"JWT verification failed: {e}"

    if not isinstance(payload.get("nonce"), str) or not hmac.compare_digest(
        payload["nonce"].encode(), expected_nonce.encode()
    ):
        return False, payload, "Nonce mismatch — possible replay attack"

    aud = payload.get("aud")
    if (isinstance(aud, list) and len(aud) > 1 or payload.get("azp") is not None) and payload.get("azp") != client_id:
        return False, payload, "Invalid azp — authorized party does not match the configured Application ID"

    lti_version = payload.get("https://purl.imsglobal.org/spec/lti/claim/version")
    if lti_version != "1.3.0":
        return False, payload, f"Unexpected LTI version: {lti_version!r} (expected '1.3.0')"

    expected_deployment = tenant.get("deployment_id", "")
    if expected_deployment:
        got = payload.get("https://purl.imsglobal.org/spec/lti/claim/deployment_id")
        if got != expected_deployment:
            return False, payload, (
                f"Deployment ID mismatch: launch has {got!r}, Settings expect {expected_deployment!r}"
            )

    return True, payload, ""


# ── LTI 1.1 (OAuth 1.0a) ─────────────────────────────────────────────────────

async def ensure_lti11_credentials():
    """Generate and persist the LTI 1.1 key/secret if they are not set yet."""
    changed = False
    if not config.get("lti11_key"):
        config["lti11_key"] = f"bb-lti-tester-{secrets.token_hex(4)}"
        changed = True
    if not config.get("lti11_secret"):
        config["lti11_secret"] = secrets.token_urlsafe(32)
        changed = True
    if changed:
        await store.save_config(config)


def is_local_request(request: Request) -> bool:
    """True only for a direct loopback client with no proxy/ngrok forwarding headers."""
    host = request.client.host if request.client else ""
    if host not in ("127.0.0.1", "::1"):
        return False
    h = request.headers
    if any(k in h for k in ("x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded", "x-real-ip")):
        return False
    return not any(k.startswith("ngrok-") and k != "ngrok-skip-browser-warning" for k in h.keys())


def oauth_pct(s) -> str:
    """RFC 3986 percent-encoding as required by OAuth 1.0a (unreserved = ALPHA DIGIT - . _ ~)."""
    return quote(str(s), safe="~")


def oauth_base_url(url: str) -> str:
    """Normalised base string URI: lowercase scheme/host, default port dropped, no query/fragment."""
    u = urlsplit(url)
    scheme = u.scheme.lower()
    host = (u.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    port = u.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    return urlunsplit((scheme, host, u.path or "/", "", ""))


def oauth_base_string(method: str, url: str, params: list[tuple[str, str]]) -> str:
    """params: all request params (body + query) as (name, value) pairs; oauth_signature is excluded here."""
    enc = sorted(
        (oauth_pct(k), oauth_pct(v)) for k, v in params if k != "oauth_signature"
    )
    normalized = "&".join(f"{k}={v}" for k, v in enc)
    return "&".join([method.upper(), oauth_pct(oauth_base_url(url)), oauth_pct(normalized)])


def oauth_sign_hmac_sha1(base: str, consumer_secret: str, token_secret: str = "") -> str:
    key = f"{oauth_pct(consumer_secret)}&{oauth_pct(token_secret)}".encode()
    return base64.b64encode(hmac.new(key, base.encode(), hashlib.sha1).digest()).decode()


async def lti11_verify(method: str, candidate_urls: list[str], params: list[tuple[str, str]],
                 consumer_key: str, consumer_secret: str) -> tuple[bool, str, str]:
    """Returns (ok, reason, url_that_matched). Checks key, signature method, timestamp, nonce, signature."""
    d = dict(params)
    if d.get("oauth_consumer_key") != consumer_key:
        return False, "Unknown oauth_consumer_key (does not match the configured LTI 1.1 key)", ""
    if d.get("oauth_signature_method") != "HMAC-SHA1":
        return False, f"Unsupported oauth_signature_method: {d.get('oauth_signature_method')!r} (expected HMAC-SHA1)", ""
    if d.get("oauth_version", "1.0") != "1.0":
        return False, f"Unsupported oauth_version: {d.get('oauth_version')!r}", ""
    try:
        ts = int(d.get("oauth_timestamp", ""))
    except ValueError:
        return False, "Missing or invalid oauth_timestamp", ""
    skew = int(time.time()) - ts
    if abs(skew) > LTI11_TIMESTAMP_WINDOW:
        return False, f"oauth_timestamp outside the allowed +/-{LTI11_TIMESTAMP_WINDOW}s window (skew {skew}s)", ""
    nonce = d.get("oauth_nonce", "")
    if not nonce:
        return False, "Missing oauth_nonce", ""
    sig = d.get("oauth_signature", "")
    if not sig:
        return False, "Missing oauth_signature", ""
    matched = ""
    for url in candidate_urls:
        expected = oauth_sign_hmac_sha1(oauth_base_string(method, url, params), consumer_secret)
        if hmac.compare_digest(expected.encode(), sig.encode()):
            matched = url
            break
    if not matched:
        return False, ("Signature mismatch — wrong secret, a modified parameter, or the launch URL "
                       "Blackboard signed differs from: " + ", ".join(candidate_urls)), ""
    # Nonce is consumed only for a correctly signed request, so forged requests cannot burn nonces
    nk = f"{consumer_key}:{nonce}"
    if not await store.nonce_add_if_absent(nk, LTI11_NONCE_TTL):
        return False, "oauth_nonce already used — replayed request", matched
    return True, "", matched


def verify_lti1p1_consumer_key_sign(payload: dict, client_id: str) -> Optional[dict]:
    """LTI 1.3 migration claim check: oauth_consumer_key_sign = base64(HMAC-SHA256(secret,
    key & deployment_id & iss & aud & exp & nonce)). Returns None if the claim is absent."""
    claim = (payload or {}).get(LTI1P1_CLAIM)
    if not isinstance(claim, dict):
        return None
    out = {
        "user_id": claim.get("user_id"),
        "oauth_consumer_key": claim.get("oauth_consumer_key"),
        "oauth_consumer_key_sign": claim.get("oauth_consumer_key_sign"),
        "resource_link_id": claim.get("resource_link_id"),
        "context_id": claim.get("context_id"),
        "tool_consumer_instance_guid": claim.get("tool_consumer_instance_guid"),
        "claim": claim,
        "sign_valid": None,
        "sign_note": "",
        "key_matches_config": claim.get("oauth_consumer_key") == config.get("lti11_key"),
    }
    sign = claim.get("oauth_consumer_key_sign")
    if not sign:
        out["sign_note"] = "No oauth_consumer_key_sign in the claim"
        return out
    aud = payload.get("aud")
    aud = (aud[0] if isinstance(aud, list) and aud else aud) or client_id
    parts = [
        claim.get("oauth_consumer_key", ""),
        payload.get("https://purl.imsglobal.org/spec/lti/claim/deployment_id", ""),
        payload.get("iss", ""),
        aud or "",
        payload.get("exp", ""),
        payload.get("nonce", ""),
    ]
    base = "&".join(str(x) for x in parts)
    expected = base64.b64encode(
        hmac.new(config.get("lti11_secret", "").encode(), base.encode(), hashlib.sha256).digest()
    ).decode()
    out["sign_valid"] = hmac.compare_digest(expected.encode(), str(sign).encode())
    if not out["sign_valid"]:
        out["sign_note"] = ("Signature does not match. Check the LTI 1.1 secret configured here equals the one "
                            "Blackboard holds for this consumer key" +
                            ("" if out["key_matches_config"] else " (note: oauth_consumer_key differs from the key configured here)"))
    return out

# ── State cleanup ─────────────────────────────────────────────────────────────

async def cleanup_expired_states():
    while True:
        await asyncio.sleep(60)
        await store.purge()

# ── App ──────────────────────────────────────────────────────────────────────

app = FastAPI(title="BB LTI Tester", docs_url=None, redoc_url=None,
              openapi_url=None if HOSTED else "/openapi.json")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,  # no cookies are used; the launch token is a header
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-Launch-Token", "ngrok-skip-browser-warning", "Authorization",
                   "X-Admin-Authorization"],
)

class TenantHostRouter:
    """Hosted only. CloudFront's viewer function sets X-Viewer-Host from the real Host header.
    Base host: unchanged. <label>.<base host>: the root paths in TENANT_HOST_PATHS act for that label's tenant
    (rewritten to /t/<id><path>); management (/api/tenants*) and /t/... are 404 there; /static and the
    launch-token APIs the tool page calls work as on the base host. Any other host is 404. No header at all
    (static assets do not forward it) is treated as the base host: the origin secret already proves the
    request came through our CloudFront."""

    def __init__(self, app):
        self.app = app

    async def _not_found(self, send):
        body = b"Not found"
        await send({"type": "http.response.start", "status": 404,
                    "headers": [(b"content-type", b"text/plain"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        host = None
        for name, value in scope.get("headers", []):
            if name == b"x-viewer-host":
                host = value.decode("latin-1").strip().lower()
        if host is None or host == BASE_HOST:
            return await self.app(scope, receive, send)
        m = _TENANT_HOST_RE.match(host)
        if not m:
            return await self._not_found(send)
        label = m.group(1)
        tid = await store.get_host_label(label)
        path = scope.get("path", "")
        if not tid or path.startswith("/api/tenants") or path == "/t" or path.startswith("/t/"):
            return await self._not_found(send)
        scope = dict(scope)
        scope["lti_tenant_host"] = label
        if path in TENANT_HOST_PATHS:
            scope["path"] = f"/t/{tid}{path}"
            scope["raw_path"] = scope["path"].encode()
        await self.app(scope, receive, send)


if HOSTED:
    app.add_middleware(TenantHostRouter)

app.state.mode = MODE
app.state.dashboard_check = is_dashboard_request

# Routes that exist in local mode only (single built-in tenant, this machine's dashboard, LTI 1.1, ngrok,
# endpoint check). They are attached to the app at the bottom of this file, and not in hosted mode.
legacy = APIRouter()

_pub_pem: bytes = b""
_jwks_response: dict = {}


@app.on_event("startup")
async def startup():
    global config, _pub_pem, _jwks_response
    if not HOSTED:  # hosted mode never reads settings.json
        config = await load_config()
        await ensure_lti11_credentials()
    if not HOSTED:  # hosted tenants have their own keys in the store; keys/ is never used
        _, _pub_pem = ensure_keys()
        _jwks_response = public_key_to_jwks(_pub_pem)
    asyncio.create_task(cleanup_expired_states())


# ── LTI endpoints ─────────────────────────────────────────────────────────────

async def _oidc_login(request: Request, tenant: dict, params, redirect_path: str):
    """Step 1: Receive OIDC initiation from Blackboard for one tenant."""
    # uvicorn already resolves the real client from the proxy chain; a client-supplied X-Forwarded-For is not trusted here
    caller = request.client.host if request.client else ""
    if not await store.rate_hit(f"oidc:{caller}", OIDC_LOGIN_LIMIT, OIDC_LOGIN_WINDOW):
        return HTMLResponse("Too many login attempts, slow down.", status_code=429)

    p = params
    login_hint = p.get("login_hint", "")
    lti_message_hint = p.get("lti_message_hint", "")
    target_link_uri = p.get("target_link_uri", "")
    # Local mode keeps taking the client_id Blackboard sends (hard-coded ids are checked against it). A hosted
    # tenant always uses its own, so a request cannot pick another registration.
    if HOSTED:
        client_id = tenant.get("client_id", "")
        if not client_id:   # draft tenant: never start a login or write state
            return HTMLResponse(
                "<h2>This app has no Application ID yet. Add it on the LTI Tester page in the admin dashboard.</h2>",
                status_code=400,
            )
    else:
        client_id = p.get("client_id") or tenant.get("client_id", "")

    oidc_auth_url = tenant.get("oidc_auth_url")
    if not oidc_auth_url:
        return HTMLResponse(
            "<h2>Error: OIDC Auth URL not configured. Open the LTI Tester and go to Settings.</h2>",
            status_code=400,
        )

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    await store.put_state(tenant["id"], state, {
        "nonce": nonce,
        "initiated_at": time.time(),
        "login_hint": login_hint,
        "lti_message_hint": lti_message_hint,
        "target_link_uri": target_link_uri,
        "client_id": client_id,
        "tenant_id": tenant["id"],
    }, STATE_TTL)

    if request.scope.get("lti_tenant_host"):
        redirect_uri = f"{request_base(request)}/redirect"   # the tenant's own hostname: the path is root-level
    else:
        redirect_uri = f"{PUBLIC_BACKEND_URL}{redirect_path}"

    auth_params = {
        "response_type": "id_token",
        "scope": "openid",
        "login_hint": login_hint,
        "lti_message_hint": lti_message_hint,
        "state": state,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "nonce": nonce,
        "response_mode": "form_post",
    }
    params = urlencode(auth_params)

    # Log what we're sending to Blackboard's OIDC endpoint
    oidc_exchange_id = str(uuid.uuid4())[:8]
    oidc_exchange: dict = {
        "id": oidc_exchange_id,
        "timestamp": time.time(),
        "operation": "oidc_redirect",
        "launch_id": None,
        "request": {
            "method": "GET",
            "url": f"{oidc_auth_url}?{params}",
            "headers": {},
            "body": {
                "note": "Browser redirect — not a direct HTTP call",
                "params": auth_params,
            },
        },
        "response": {
            "status": 302,
            "reason": "Redirect to Blackboard OIDC",
            "headers": {},
            "all_headers": {},
            "body": f"Browser redirected to {oidc_auth_url}",
        },
        "ok": True,
        "duration_ms": 0,
        "error": None,
    }
    await store.add_exchange(tenant["id"], oidc_exchange)

    return RedirectResponse(url=f"{oidc_auth_url}?{params}", status_code=302)


async def _lti_redirect(request: Request, tenant: dict, id_token: str, state: str):
    """Step 2: Receive id_token POST from Blackboard, validate, store, redirect to SPA."""
    tid = tenant["id"]
    # A state created for another tenant is not found here (and is left alone for its own tenant)
    if HOSTED and not await store.rate_hit(f"redirect:{request.client.host if request.client else ''}",
                                           OIDC_LOGIN_LIMIT, OIDC_LOGIN_WINDOW):
        return HTMLResponse("Too many requests, slow down.", status_code=429)
    state_data = await store.pop_state(tid, state)
    if HOSTED and not state_data:
        # Nothing is stored: anyone can POST here, and junk must not push the owner's real launches out
        return HTMLResponse("Unknown or expired state. Start the launch again from your Blackboard LMS course.",
                            status_code=400)

    launch_id = new_launch_id()
    received_at = time.time()

    token, token_hash = new_launch_token()

    if not state_data:
        launch = {
            "id": launch_id,
            "token_hash": token_hash,
            "token_expires_at": time.time() + LAUNCH_TOKEN_TTL,
            "received_at": received_at,
            "valid": False,
            "validation_error": "Unknown or expired state — possible CSRF or replay",
            "header": {},
            "payload": {},
            "raw_token": "[redacted]",
            "version": "1.3",
            "state": state,
            "oidc_flow": {
                "step1_received": None,
                "step2_redirect_sent": None,
                "step3_token_received": received_at,
            },
        }
        await store.add_launch(tid, launch)
        return RedirectResponse(
            url=launch_redirect_url(launch_id, token, "&error=invalid_state", request_base(request)),
            status_code=302,
        )

    try:
        header = jwt.get_unverified_header(id_token)
    except Exception:
        header = {}

    is_valid, payload, error = await validate_lti_jwt(id_token, state_data["nonce"], tenant)

    # Capture what Blackboard sent us
    bb_token_exchange_id = str(uuid.uuid4())[:8]
    bb_exchange: dict = {
        "id": bb_token_exchange_id,
        "timestamp": received_at,
        "operation": "id_token_received",
        "launch_id": launch_id,
        "request": {
            "method": "POST",
            "url": request.url.path + " (Blackboard → Tool)",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": {
                "state": state,
                "id_token": _redact_str(id_token),
            },
        },
        "response": {
            "status": 200 if is_valid else 400,
            "reason": "JWT Valid" if is_valid else f"JWT Invalid: {error}",
            "headers": {},
            "all_headers": {},
            "body": {
                "jwt_header": header,
                "jwt_payload_preview": {
                    k: v for k, v in list((payload or {}).items())[:8]
                },
                "validation_result": "VALID" if is_valid else f"FAILED: {error}",
            },
        },
        "ok": is_valid,
        "duration_ms": 0,
        "error": None if is_valid else error,
    }
    await store.add_exchange(tid, bb_exchange)

    # A token whose signature did not verify is not kept: only the error and the header are stored
    launch = {
        "id": launch_id,
        "token_hash": token_hash,
        "token_expires_at": time.time() + LAUNCH_TOKEN_TTL,
        "received_at": received_at,
        "valid": is_valid,
        "validation_error": error if not is_valid else "",
        "header": header,
        "payload": payload,
        "raw_token": id_token if (is_valid or payload) else "[redacted — signature not verified]",
        "state_data": {k: v for k, v in state_data.items() if k != "nonce"},
        "exchange_ids": [bb_token_exchange_id],
        "version": "1.3",
        "target_link_uri": (payload or {}).get("https://purl.imsglobal.org/spec/lti/claim/target_link_uri", ""),
        # the LTI 1.1 migration check needs the 1.1 secret, which only local mode has
        "lti1p1": None if HOSTED else verify_lti1p1_consumer_key_sign(payload, tenant.get("client_id", "")),
    }
    await store.add_launch(tid, launch)

    suffix = "" if is_valid else "&error=validation_failed"
    return RedirectResponse(url=launch_redirect_url(launch_id, token, suffix, request_base(request)), status_code=302)


# Per-tenant public routes (hosted and local)

@app.get("/t/{tid}/login")
@app.get("/t/{tid}/oidc-login")
async def tenant_oidc_login(request: Request, tid: str):
    tenant = await load_tenant(tid)
    if tenant is None:
        return HTMLResponse("Not found", status_code=404)
    return await _oidc_login(request, tenant, request.query_params, f"/t/{tid}/redirect")


@app.post("/t/{tid}/redirect")
async def tenant_redirect(
    request: Request,
    tid: str,
    id_token: str = Form(...),
    state: str = Form(...),
):
    tenant = await load_tenant(tid)
    if tenant is None:
        return HTMLResponse("Not found", status_code=404)
    return await _lti_redirect(request, tenant, id_token, state)


@app.get("/t/{tid}/launch")
@app.post("/t/{tid}/launch")
async def tenant_launch(request: Request, tid: str):
    """Target Link URI. Launches arrive through the login and redirect routes; this URL is also a Tool
    Redirect URL so deep-linked items are accepted. A request carrying a login_hint is treated as a
    login initiation, which is what some platforms send to the target link."""
    tenant = await load_tenant(tid)
    if tenant is None:
        return HTMLResponse("Not found", status_code=404)
    params = dict(request.query_params)
    if request.method == "POST":
        try:
            params.update({k: v for k, v in (await request.form()).items() if isinstance(v, str)})
        except Exception:
            pass
    if params.get("login_hint"):
        return await _oidc_login(request, tenant, params, f"/t/{tid}/redirect")
    return HTMLResponse(
        "<h2>BB LTI Tester</h2><p>Launch this tool from your Blackboard LMS course. "
        "Opening this address directly does nothing.</p>"
    )


# Legacy un-scoped routes (local mode: they act on the built-in tenant)

@legacy.get("/login")
@legacy.get("/oidc-login")
async def oidc_login(request: Request):
    return await _oidc_login(request, local_tenant(), request.query_params, "/redirect")


@legacy.post("/redirect")
async def lti_redirect(
    request: Request,
    id_token: str = Form(...),
    state: str = Form(...),
):
    return await _lti_redirect(request, local_tenant(), id_token, state)


# ── LTI 1.1 launch endpoint ───────────────────────────────────────────────────

@legacy.post("/lti11/launch")
@legacy.post("/lti11")
async def lti11_launch(request: Request):
    """LTI 1.1 tool provider: verify the OAuth 1.0a signature, record the launch, show the result page."""
    raw = (await request.body()).decode("utf-8", "replace")
    body_params = parse_qsl(raw, keep_blank_values=True)
    query_params = parse_qsl(request.url.query, keep_blank_values=True)
    all_params = body_params + query_params
    d = dict(body_params)

    # URL candidates: the public URL Blackboard used first (ngrok terminates TLS), then what we actually saw
    path = request.url.path
    candidates = [PUBLIC_BACKEND_URL + path]
    fwd_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip()
    fwd_host = request.headers.get("x-forwarded-host", request.headers.get("host", "")).split(",")[0].strip()
    for u in (str(request.url.replace(query="")),
              f"{fwd_proto}://{fwd_host}{path}" if fwd_proto and fwd_host else ""):
        if u and oauth_base_url(u) not in {oauth_base_url(c) for c in candidates}:
            candidates.append(u)

    msg_type = d.get("lti_message_type", "")
    version = d.get("lti_version", "")
    ok, reason, matched = await lti11_verify(
        "POST", candidates, all_params, config.get("lti11_key", ""), config.get("lti11_secret", "")
    )
    if ok and msg_type not in ("basic-lti-launch-request", "ContentItemSelectionRequest"):
        ok, reason = False, f"Unexpected lti_message_type: {msg_type!r} (expected basic-lti-launch-request)"
    elif ok and msg_type == "basic-lti-launch-request" and version != "LTI-1p0":
        ok, reason = False, f"Unexpected lti_version: {version!r} (expected LTI-1p0)"

    params = {k: v for k, v in all_params if k != "oauth_signature"}
    highlighted = {}
    for k, v in params.items():
        if (k in ("user_id", "roles", "context_id", "context_title", "context_label", "resource_link_id",
                  "resource_link_title", "launch_presentation_return_url", "tool_consumer_instance_guid",
                  "lti_message_type", "lti_version")
                or k.startswith(("lis_person_", "custom_", "ext_", "lis_"))):
            highlighted[k] = v

    launch_id = new_launch_id()
    token, token_hash = new_launch_token()
    launch = {
        "id": launch_id,
        "token_hash": token_hash,
        "token_expires_at": time.time() + LAUNCH_TOKEN_TTL,
        "received_at": time.time(),
        "version": "1.1",
        "valid": ok,
        "validation_error": reason,
        "header": {},
        "payload": {},
        "raw_token": "",
        "message_type": msg_type,
        "implemented": msg_type == "basic-lti-launch-request",
        "signed_url": matched,
        "tried_urls": candidates,
        "params": params,
        "highlighted": highlighted,
        "note": ("ContentItemSelectionRequest received and recorded; not implemented by this tool"
                 if msg_type == "ContentItemSelectionRequest" else ""),
    }
    await store.add_launch(LOCAL_TENANT_ID, launch)

    suffix = "" if ok else "&error=validation_failed"
    return RedirectResponse(url=launch_redirect_url(launch_id, token, suffix), status_code=303)


@legacy.get("/jwks")
async def get_jwks():
    """Local mode's public JWKS (keys/ files). Hosted tenants publish /t/<id>/jwks instead."""
    return JSONResponse(_jwks_response)


@app.get("/t/{tid}/jwks")
async def tenant_jwks_route(tid: str):
    """Tool's public JWKS for one tenant — Blackboard uses this to verify messages the tenant's tool signs."""
    tenant = await load_tenant(tid)
    if tenant is None:
        return HTMLResponse("Not found", status_code=404)
    return JSONResponse(await tenant_jwks(tenant))


# ── API endpoints ─────────────────────────────────────────────────────────────

@legacy.get("/api/status", dependencies=[Depends(require_dashboard)])
async def api_status():
    ngrok_url = await get_ngrok_url()
    cfg = config
    config_complete = bool(
        cfg.get("client_id") and cfg.get("oidc_auth_url") and cfg.get("jwks_url")
    )
    return {
        "server": "running",
        "ngrok_url": ngrok_url,
        "config_complete": config_complete,
        "pending_states": await store.count_states(),
        "launch_count": await store.count_launches(LOCAL_TENANT_ID),
        "exchange_count": await store.count_exchanges(LOCAL_TENANT_ID),
        "registration_urls": {
            "oidc_login": f"{ngrok_url}/oidc-login" if ngrok_url else None,
            "redirect": f"{ngrok_url}/redirect" if ngrok_url else None,
            "jwks": f"{ngrok_url}/jwks" if ngrok_url else None,
            "lti11_launch": f"{ngrok_url}/lti11/launch" if ngrok_url else None,
        },
    }


def _launch_list_item(l: dict) -> dict:
    return {k: v for k, v in l.items() if k not in ("raw_token", "token_hash", "token_expires_at")}


@legacy.get("/api/launches", dependencies=[Depends(require_dashboard)])
async def api_launches():
    return [_launch_list_item(l) for l in await store.list_launches(LOCAL_TENANT_ID)]


@app.get("/api/launches/{launch_id}")
async def api_launch_detail(request: Request, launch_id: str):
    # Invalid launches stay viewable (that is how their error is shown); they just cannot use services.
    # Launch-token route: also served in hosted mode, because the tool page loads its launch here.
    launch = await authorize_launch(request, launch_id, require_valid=False)
    out = public_launch(launch)
    if launch.get("tenant_id") != LOCAL_TENANT_ID:
        # the tool page's default deep-link Target Link URI: one of the tenant's Tool Redirect URLs
        t = await load_tenant(launch["tenant_id"])
        out["tenant_launch_url"] = tenant_urls(PUBLIC_BACKEND_URL, launch["tenant_id"],
                                               (t or {}).get("host_label", ""))["target_link_uri"]
    return out


@legacy.delete("/api/launches", dependencies=[Depends(require_dashboard)])
async def api_clear_launches():
    await store.clear_launches(LOCAL_TENANT_ID)
    return {"ok": True}


@legacy.get("/api/config", dependencies=[Depends(require_dashboard)])
async def api_get_config(request: Request, reveal: int = 0):
    out = dict(config)
    if not (reveal and is_local_request(request)) and out.get("lti11_secret"):
        out["lti11_secret"] = "********"
    return out


@legacy.post("/api/config", dependencies=[Depends(require_dashboard)])
async def api_save_config(request: Request):
    global config
    body = await request.json()
    allowed = {"client_id", "deployment_id", "oidc_auth_url", "jwks_url", "issuer", "token_url",
               "lti11_key", "lti11_secret"}
    new = {**DEFAULT_CONFIG, **{k: v for k, v in body.items() if k in allowed}}
    # The LTI 1.1 credentials survive saves that do not mention them (or echo back the mask)
    for k in ("lti11_key", "lti11_secret"):
        if not new.get(k) or new.get(k) == "********":
            new[k] = config.get(k, "")
    config = new
    await ensure_lti11_credentials()
    await store.save_config(config)
    return {"ok": True}


@legacy.get("/api/ngrok", dependencies=[Depends(require_dashboard)])
async def api_ngrok():
    return {"url": await get_ngrok_url()}


@app.get("/api/health")
async def health():
    return {"status": "ok", "timestamp": time.time()}


# ── HTTP Exchange log ─────────────────────────────────────────────────────────

@legacy.get("/api/exchanges", dependencies=[Depends(require_dashboard)])
async def api_exchanges():
    return await store.list_exchanges(LOCAL_TENANT_ID)


@legacy.get("/api/exchanges/{exchange_id}", dependencies=[Depends(require_dashboard)])
async def api_exchange_detail(exchange_id: str):
    ex = await store.get_exchange(LOCAL_TENANT_ID, exchange_id)
    if not ex:
        raise HTTPException(status_code=404, detail="Exchange not found")
    return ex


@legacy.delete("/api/exchanges", dependencies=[Depends(require_dashboard)])
async def api_clear_exchanges():
    await store.clear_exchanges(LOCAL_TENANT_ID)
    return {"ok": True}


# ── LTI Advantage endpoints ───────────────────────────────────────────────────

@app.post("/api/ags/lineitems")
async def api_ags_lineitems(request: Request):
    body = await request.json()
    launch_id = body.get("launch_id", "")
    launch = await authorize_launch(request, launch_id, privileged_only=True)
    tenant = await tenant_of_launch(launch)
    payload = launch.get("payload", {})
    ags_claim = payload.get("https://purl.imsglobal.org/spec/lti-ags/claim/endpoint", {})
    lineitems_url = resolve_lineitem_url(ags_claim, body.get("lineitem_url"))

    try:
        token, token_ex_id = await get_service_token(
            tenant,
            ["https://purl.imsglobal.org/spec/lti-ags/scope/lineitem.readonly"],
            launch_id=launch_id,
        )
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Token fetch failed: {e}")

    r, service_ex_id = await logged_request(
        "GET",
        lineitems_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.ims.lis.v2.lineitemcontainer+json",
        },
        operation="ags_list_lineitems",
        launch_id=launch_id,
        tenant_id=tenant["id"],
    )
    if not r.is_success:
        raise HTTPException(status_code=r.status_code, detail=r.text)

    ex_ids = [i for i in [token_ex_id, service_ex_id] if i]
    return {
        "lineitems": r.json(),
        "launch_id": launch_id,
        "exchanges": await get_exchanges_by_ids(tenant["id"], ex_ids),
    }


@app.post("/api/ags/create-lineitem")
async def api_ags_create_lineitem(request: Request):
    body = await request.json()
    launch_id = body.get("launch_id", "")
    launch = await authorize_launch(request, launch_id, privileged_only=True)
    tenant = await tenant_of_launch(launch)
    payload = launch.get("payload", {})
    ags_claim = payload.get("https://purl.imsglobal.org/spec/lti-ags/claim/endpoint", {})
    lineitems_url = ags_claim.get("lineitems")
    if not lineitems_url:
        raise HTTPException(status_code=400, detail="No lineitems URL in launch payload")

    try:
        token, token_ex_id = await get_service_token(
            tenant,
            ["https://purl.imsglobal.org/spec/lti-ags/scope/lineitem"],
            launch_id=launch_id,
        )
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Token fetch failed: {e}")

    lineitem_body: dict = {
        "label": body.get("label", "Untitled"),
        "scoreMaximum": body.get("scoreMaximum", 100),
    }
    if body.get("resourceId"):
        lineitem_body["resourceId"] = body["resourceId"]
    if body.get("tag"):
        lineitem_body["tag"] = body["tag"]

    r, service_ex_id = await logged_request(
        "POST",
        lineitems_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/vnd.ims.lis.v2.lineitem+json",
        },
        json_body=lineitem_body,
        operation="ags_create_lineitem",
        launch_id=launch_id,
        tenant_id=tenant["id"],
    )
    if not r.is_success:
        raise HTTPException(status_code=r.status_code, detail=r.text)

    ex_ids = [i for i in [token_ex_id, service_ex_id] if i]
    return {**r.json(), "exchanges": await get_exchanges_by_ids(tenant["id"], ex_ids)}


@app.post("/api/ags/scores")
async def api_ags_scores(request: Request):
    body = await request.json()
    launch_id = body.get("launch_id", "")
    launch = await authorize_launch(request, launch_id)
    tenant = await tenant_of_launch(launch)
    ags_claim = launch.get("payload", {}).get("https://purl.imsglobal.org/spec/lti-ags/claim/endpoint", {})
    learner = request.state.via_token and not launch_is_privileged(launch)
    # A learner may only score the exact line item of their own launch
    lineitem_url = resolve_lineitem_url(ags_claim, body.get("lineitem_url"), "lineitem", allow_children=not learner)
    user_id = body.get("userId", "")
    if learner:
        # A learner can only post a grade for themselves
        user_id = launch.get("payload", {}).get("sub", "")
        if not user_id:
            raise HTTPException(status_code=403, detail="Launch has no sub claim to grade")

    try:
        token, token_ex_id = await get_service_token(
            tenant,
            ["https://purl.imsglobal.org/spec/lti-ags/scope/score"],
            launch_id=launch_id,
        )
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Token fetch failed: {e}")

    score_payload = {
        "userId": user_id,
        "scoreGiven": body.get("scoreGiven", 0),
        "scoreMaximum": body.get("scoreMaximum", 100),
        "activityProgress": body.get("activityProgress", "Completed"),
        "gradingProgress": body.get("gradingProgress", "FullyGraded"),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    if body.get("comment"):
        score_payload["comment"] = body["comment"]

    scores_url = lineitem_url.rstrip("/") + "/scores"
    r, service_ex_id = await logged_request(
        "POST",
        scores_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/vnd.ims.lis.v1.score+json",
        },
        json_body=score_payload,
        operation="ags_submit_score",
        launch_id=launch_id,
        tenant_id=tenant["id"],
    )
    if not r.is_success:
        raise HTTPException(status_code=r.status_code, detail=r.text)

    ex_ids = [i for i in [token_ex_id, service_ex_id] if i]
    return {
        "ok": True,
        "status": r.status_code,
        "score_sent": score_payload,
        "exchanges": await get_exchanges_by_ids(tenant["id"], ex_ids),
    }


@app.post("/api/ags/results")
async def api_ags_results(request: Request):
    body = await request.json()
    launch_id = body.get("launch_id", "")
    launch = await authorize_launch(request, launch_id, privileged_only=True)
    tenant = await tenant_of_launch(launch)
    ags_claim = launch.get("payload", {}).get("https://purl.imsglobal.org/spec/lti-ags/claim/endpoint", {})
    lineitem_url = resolve_lineitem_url(ags_claim, body.get("lineitem_url"), "lineitem")

    try:
        token, token_ex_id = await get_service_token(
            tenant,
            ["https://purl.imsglobal.org/spec/lti-ags/scope/result.readonly"],
            launch_id=launch_id,
        )
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Token fetch failed: {e}")

    results_url = lineitem_url.rstrip("/") + "/results"
    r, service_ex_id = await logged_request(
        "GET",
        results_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.ims.lis.v2.resultcontainer+json",
        },
        operation="ags_get_results",
        launch_id=launch_id,
        tenant_id=tenant["id"],
    )
    if not r.is_success:
        raise HTTPException(status_code=r.status_code, detail=r.text)

    ex_ids = [i for i in [token_ex_id, service_ex_id] if i]
    return {
        "results": r.json(),
        "exchanges": await get_exchanges_by_ids(tenant["id"], ex_ids),
    }


ROSTER_CSV_MAX_BYTES = 2 * 1024 * 1024
_CSV_FORMULA_RE = re.compile(r"[=+\-@\t\r]")


def neutralize_csv_formulas(text: str) -> str:
    """Prefix any cell starting with = + - @ (or tab/CR) with ' so spreadsheets do not run it. Idempotent."""
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    for row in csv.reader(io.StringIO(text, newline="")):
        writer.writerow(["'" + c if c and _CSV_FORMULA_RE.match(c[0]) else c for c in row])
    return out.getvalue()


def roster_csv_name(launch: dict) -> str:
    payload = launch.get("payload") or {}
    ctx = payload.get("https://purl.imsglobal.org/spec/lti/claim/context") or {}
    params = launch.get("params") or {}
    label = ctx.get("label") or ctx.get("id") or params.get("context_label") or params.get("context_id") or "course"
    label = re.sub(r"[^A-Za-z0-9._-]", "_", str(label))[:60].strip(".") or "course"
    return f"roster-{label}-{datetime.date.today():%Y%m%d}.csv"


@app.post("/api/nrps/roster.csv")
async def api_nrps_roster_csv(request: Request):
    """Roster CSV as a real download. A form post lets Content-Disposition name the file inside iframes."""
    try:
        declared = int(request.headers.get("content-length", "0"))
    except ValueError:
        declared = 0
    if declared > ROSTER_CSV_MAX_BYTES * 3:
        raise HTTPException(status_code=413, detail="CSV too large")
    form = await request.form(max_part_size=ROSTER_CSV_MAX_BYTES * 3)
    launch_id, token, content = (str(form.get(k) or "") for k in ("launch_id", "launch_token", "csv"))
    launch = await authorize_launch(request, launch_id, privileged_only=True, token=token)
    if len(content.encode("utf-8")) > ROSTER_CSV_MAX_BYTES:
        raise HTTPException(status_code=413, detail="CSV too large")
    body = "\ufeff" + neutralize_csv_formulas(content.lstrip("\ufeff"))
    return Response(
        content=body.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{roster_csv_name(launch)}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.post("/api/nrps/memberships")
async def api_nrps_memberships(request: Request):
    body = await request.json()
    launch_id = body.get("launch_id", "")
    launch = await authorize_launch(request, launch_id, privileged_only=True)
    tenant = await tenant_of_launch(launch)
    payload = launch.get("payload", {})
    nrps_claim = payload.get("https://purl.imsglobal.org/spec/lti-nrps/claim/namesroleservice", {})
    memberships_url = nrps_claim.get("context_memberships_url")
    if not memberships_url:
        raise HTTPException(status_code=400, detail="No NRPS memberships URL in launch payload")

    try:
        token, token_ex_id = await get_service_token(
            tenant,
            ["https://purl.imsglobal.org/spec/lti-nrps/scope/contextmembership.readonly"],
            launch_id=launch_id,
        )
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Token fetch failed: {e}")

    members: list = []
    page_ex_ids: list[str] = []
    next_url: str | None = memberships_url
    first_origin = url_origin(memberships_url)
    pages = 0

    while next_url and len(members) < 500 and pages < MAX_NRPS_PAGES:
        pages += 1
        if url_origin(next_url) != first_origin:
            raise HTTPException(status_code=502, detail="NRPS next link points to a different host; refusing to follow it")
        r, page_ex_id = await logged_request(
            "GET",
            next_url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.ims.lti-nrps.v2.membershipcontainer+json",
            },
            operation="nrps_memberships",
            launch_id=launch_id,
            tenant_id=tenant["id"],
        )
        page_ex_ids.append(page_ex_id)
        if not r.is_success:
            raise HTTPException(status_code=r.status_code, detail=r.text)
        data = r.json()
        members.extend(data.get("members", []))
        next_url = None
        link_header = r.headers.get("link", "")
        for part in link_header.split(","):
            part = part.strip()
            if 'rel="next"' in part:
                url_part = part.split(";")[0].strip()
                if url_part.startswith("<") and url_part.endswith(">"):
                    next_url = url_part[1:-1]
                break

    ex_ids = [i for i in [token_ex_id] + page_ex_ids if i]
    return {
        "members": members,
        "count": len(members),
        "exchanges": await get_exchanges_by_ids(tenant["id"], ex_ids),
    }


@app.post("/api/deep-link/response")
async def api_deep_link_response(request: Request):
    body = await request.json()
    launch_id = body.get("launch_id", "")
    launch = await authorize_launch(request, launch_id, privileged_only=True)
    tenant = await tenant_of_launch(launch)
    payload = launch.get("payload", {})
    dl_settings = payload.get(
        "https://purl.imsglobal.org/spec/lti-dl/claim/deep_linking_settings", {}
    )
    return_url = dl_settings.get("deep_link_return_url")
    if not return_url:
        raise HTTPException(status_code=400, detail="No deep_link_return_url in launch payload")

    dl_data = dl_settings.get("data")
    content_items = body.get("content_items", [])
    now = int(time.time())
    claims = {
        "iss": tenant.get("client_id"),
        # the platform that launched us: the launch's own iss, not a guess from the tenant's issuer list
        "aud": payload.get("iss") or (tenant.get("issuers") or DEFAULT_ISSUERS)[0],
        "iat": now,
        "exp": now + 600,
        "nonce": secrets.token_urlsafe(16),
        "https://purl.imsglobal.org/spec/lti/claim/message_type": "LtiDeepLinkingResponse",
        "https://purl.imsglobal.org/spec/lti/claim/version": "1.3.0",
        "https://purl.imsglobal.org/spec/lti/claim/deployment_id": payload.get("https://purl.imsglobal.org/spec/lti/claim/deployment_id", tenant.get("deployment_id", "")),
        "https://purl.imsglobal.org/spec/lti-dl/claim/content_items": content_items,
    }
    if dl_data:
        claims["https://purl.imsglobal.org/spec/lti-dl/claim/data"] = dl_data

    signed_token = await sign_for_tenant(tenant, claims)

    # Log the deep link response we're about to send
    dl_ex_id = str(uuid.uuid4())[:8]
    dl_exchange: dict = {
        "id": dl_ex_id,
        "timestamp": time.time(),
        "operation": "deep_link_response",
        "launch_id": launch_id,
        "request": {
            "method": "POST",
            "url": return_url + " (browser form POST)",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": {
                "JWT": _redact_str(signed_token),
                "JWT_claims_sent": {
                    k.split("/")[-1]: v
                    for k, v in claims.items()
                    if not isinstance(v, list)
                },
                "content_items": content_items,
            },
        },
        "response": {
            "status": 0,
            "reason": "Browser form POST — response shown in new tab",
            "headers": {},
            "all_headers": {},
            "body": "Form submitted via browser to Blackboard's deep_link_return_url",
        },
        "ok": True,
        "duration_ms": 0,
        "error": None,
    }
    await store.add_exchange(tenant["id"], dl_exchange)

    return {
        "jwt": signed_token,
        "deep_link_return_url": return_url,
        "claims_sent": claims,
        "exchanges": await get_exchanges_by_ids(tenant["id"], [dl_ex_id]),
    }


@app.get("/api/ags/scopes/{launch_id}")
async def api_ags_scopes(request: Request, launch_id: str):
    launch = await authorize_launch(request, launch_id)
    payload = launch.get("payload", {})
    ags_claim = payload.get("https://purl.imsglobal.org/spec/lti-ags/claim/endpoint", {})
    return {
        "scopes": ags_claim.get("scope", []),
        "lineitems": ags_claim.get("lineitems"),
        "lineitem": ags_claim.get("lineitem"),
    }


# ── Tenant management (owner only) ────────────────────────────────────────────
# Every route resolves the caller (auth.get_principal) and then the tenant through owned_tenant(), so a
# tenant that belongs to someone else answers 404, the same as one that does not exist.

def _clean_text(value, what: str, max_len: int) -> str:
    if not isinstance(value, str):
        raise HTTPException(status_code=422, detail=f"{what} must be text")
    value = value.strip()
    if len(value) > max_len or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise HTTPException(status_code=422, detail=f"{what} must be at most {max_len} characters, with no control characters")
    return value


def validate_tenant_input(body, *, creating: bool, current_client_id: str = "") -> dict:
    """Checked, cleaned fields from a create/update body. Unknown keys are ignored (never stored).
    client_id is optional on create (missing/empty = draft, stored as ""). When non-empty it must match
    _CLIENT_ID_RE. On update an empty client_id is a no-op for a draft tenant (current_client_id == "")
    and a 422 otherwise: once set it can be changed but not cleared."""
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="Body must be a JSON object")
    out: dict = {}
    if "label" in body or creating:
        out["label"] = _clean_text(body.get("label", ""), "label", TENANT_LABEL_MAX) or "Untitled"
    if "client_id" in body or creating:
        raw = body.get("client_id")
        cid = _clean_text("" if raw is None and creating else raw, "client_id", 128)
        if cid:
            if not _CLIENT_ID_RE.fullmatch(cid):
                raise HTTPException(status_code=422, detail="client_id (Application ID) must be 8 to 128 characters: letters, digits, . _ -")
            out["client_id"] = cid
        elif creating:
            out["client_id"] = ""
        elif current_client_id:
            raise HTTPException(status_code=422, detail="client_id (Application ID) cannot be cleared once set")
    if "deployment_id" in body:
        did = _clean_text(body.get("deployment_id") or "", "deployment_id", 128)
        if did and not _DEPLOYMENT_ID_RE.fullmatch(did):
            raise HTTPException(status_code=422, detail="deployment_id may only contain letters, digits, . _ : -")
        out["deployment_id"] = did
    elif creating:
        out["deployment_id"] = ""
    if "issuers" in body:
        iss = body["issuers"]
        if (not isinstance(iss, list) or not iss or len(iss) > len(ALLOWED_ISSUERS)
                or any(not isinstance(i, str) or i not in ALLOWED_ISSUERS for i in iss) or len(set(iss)) != len(iss)):
            raise HTTPException(status_code=422, detail="issuers must be a non-empty list drawn from: " + ", ".join(ALLOWED_ISSUERS))
        out["issuers"] = list(iss)
    elif creating:
        out["issuers"] = list(DEFAULT_ISSUERS)
    return out


async def _read_json(request: Request):
    try:
        return await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Body must be JSON")


def new_host_label() -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(HOST_LABEL_LEN))


async def ensure_host_label(tenant: dict) -> dict:
    """Hosted tenants get a unique hostname label (created on POST, backfilled on the owner's next list/get)."""
    if not HOSTED or tenant.get("builtin") or tenant.get("host_label"):
        return tenant
    for _ in range(10):
        label = new_host_label()
        if await store.claim_host_label(label, tenant["id"]):
            tenant["host_label"] = label
            await store.put_tenant(tenant)
            return tenant
    raise HTTPException(status_code=503, detail="Could not allocate a hostname, try again")


async def _tenant_view(tenant: dict) -> dict:
    await ensure_host_label(tenant)
    return {**public_tenant(tenant), "urls": tenant_urls(await public_base(), tenant["id"], tenant.get("host_label", ""))}


@app.get("/api/tenants")
async def api_list_tenants(principal: str = Depends(require_principal)):
    tenants = await store.list_tenants(principal)
    if principal == LOCAL_TENANT_ID and not HOSTED:
        tenants = [local_tenant()] + tenants
    return {"tenants": [await _tenant_view(t) for t in tenants], "max_tenants": MAX_TENANTS_PER_OWNER}


@app.post("/api/tenants", status_code=201)
async def api_create_tenant(request: Request, principal: str = Depends(require_principal)):
    fields = validate_tenant_input(await _read_json(request), creating=True)
    # The built-in local tenant does not count toward the cap
    if len(await store.list_tenants(principal)) >= MAX_TENANTS_PER_OWNER:
        raise HTTPException(status_code=409, detail=f"At most {MAX_TENANTS_PER_OWNER} tenants per person; delete one first")
    tenant = {
        "id": secrets.token_urlsafe(9),   # random; never derived from a name or email
        "owner": principal,
        **fields,
        "oidc_auth_url": DEFAULT_CONFIG["oidc_auth_url"],
        "jwks_url": DEFAULT_CONFIG["jwks_url"],
        "token_url": DEFAULT_CONFIG["token_url"],
        "created_at": time.time(),
    }
    await store.put_tenant_key(tenant["id"], generate_tenant_key_pem())
    await store.put_tenant(tenant)
    return await _tenant_view(tenant)


@app.get("/api/tenants/{tid}")
async def api_get_tenant(tid: str, principal: str = Depends(require_principal)):
    return await _tenant_view(await owned_tenant(principal, tid))


@app.put("/api/tenants/{tid}")
async def api_update_tenant(request: Request, tid: str, principal: str = Depends(require_principal)):
    tenant = await owned_tenant(principal, tid)
    if tenant.get("builtin"):
        raise HTTPException(status_code=400, detail="The built-in local tenant is edited in Settings")
    tenant.update(validate_tenant_input(await _read_json(request), creating=False, current_client_id=tenant.get("client_id", "")))
    await store.put_tenant(tenant)
    return await _tenant_view(tenant)


@app.delete("/api/tenants/{tid}")
async def api_delete_tenant(tid: str, principal: str = Depends(require_principal)):
    tenant = await owned_tenant(principal, tid)
    if tenant.get("builtin"):
        raise HTTPException(status_code=400, detail="The built-in local tenant cannot be deleted")
    await store.delete_tenant(tenant["id"])
    return {"ok": True}


@app.get("/api/tenants/{tid}/status")
async def api_tenant_status(tid: str, principal: str = Depends(require_principal)):
    tenant = await owned_tenant(principal, tid)
    return {
        "tenant": public_tenant(tenant),
        "config_complete": bool(tenant.get("client_id") and tenant.get("oidc_auth_url") and tenant.get("jwks_url")),
        "launch_count": await store.count_launches(tid),
        "exchange_count": await store.count_exchanges(tid),
        "registration_urls": tenant_urls(await public_base(), tid, (await ensure_host_label(tenant)).get("host_label", "")),
    }


@app.get("/api/tenants/{tid}/launches")
async def api_tenant_launches(tid: str, principal: str = Depends(require_principal)):
    await owned_tenant(principal, tid)
    return [_launch_list_item(l) for l in await store.list_launches(tid)]


@app.delete("/api/tenants/{tid}/launches")
async def api_tenant_clear_launches(tid: str, principal: str = Depends(require_principal)):
    await owned_tenant(principal, tid)
    await store.clear_launches(tid)
    return {"ok": True}


@app.get("/api/tenants/{tid}/launches/{launch_id}")
async def api_tenant_launch_detail(tid: str, launch_id: str, principal: str = Depends(require_principal)):
    await owned_tenant(principal, tid)
    launch = await store.get_launch(launch_id, tid)
    if not launch:
        raise HTTPException(status_code=404, detail="Not found")
    return public_launch(launch)


@app.get("/api/tenants/{tid}/exchanges")
async def api_tenant_exchanges(tid: str, principal: str = Depends(require_principal)):
    await owned_tenant(principal, tid)
    return await store.list_exchanges(tid)


@app.delete("/api/tenants/{tid}/exchanges")
async def api_tenant_clear_exchanges(tid: str, principal: str = Depends(require_principal)):
    await owned_tenant(principal, tid)
    await store.clear_exchanges(tid)
    return {"ok": True}


@app.get("/api/tenants/{tid}/exchanges/{exchange_id}")
async def api_tenant_exchange_detail(tid: str, exchange_id: str, principal: str = Depends(require_principal)):
    await owned_tenant(principal, tid)
    ex = await store.get_exchange(tid, exchange_id)
    if not ex:
        raise HTTPException(status_code=404, detail="Not found")
    return ex


# ── Endpoint check ────────────────────────────────────────────────────────────
# Calls every operation in the Blackboard LMS REST spec with a partner's REST app
# credentials (2-legged OAuth) and records only whether the call was allowed.
#
# Safety rules (the target is a shared production LMS):
#   * Key, secret and token live only in local variables of the run task. They are never
#     stored in _ec_run, settings.json or any file, never logged, never returned by the API.
#   * GET calls are real. Every other method uses fake ids and an empty body {}.
#   * Writes that could act without a real target, and anything on the denylist, are skipped.

EC_SPEC_DIR = Path("spec-cache")
EC_SPEC_BASE = "https://devportal-docstore.s3.amazonaws.com"
EC_FAKE_PK = "_999999999_1"
EC_FAKE_OTHER = "fake-probe-id"
EC_DELAY = 0.15          # seconds between calls
EC_TIMEOUT = 30.0
EC_MAX_RETRY_AFTER = 60  # never sleep longer than this for one 429
EC_MAX_429_RETRIES = 5
EC_METHODS = ("get", "post", "put", "patch", "delete")
EC_PROBE_OK = {400, 404, 409, 422}
_EC_HOST_RE = re.compile(r"^(?=.{4,253}$)([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")

# Denylist: operations that trigger jobs, syncs, sends, imports or tasks, or that are not
# data endpoints, are never called, even with fake ids. Matched against the lower-cased
# path (all methods). Reviewed against the 4001.9.0 spec (338 operations):
#   copy      POST /v1/courses/{courseId}/copy, POST /v2/courses/{courseId}/copy (starts a copy job)
#   uploads   POST /v1/uploads (stores a file on the server)
#   batch     PUT  /v1/utilities/batch (runs many sub-requests in one call)
#   oauth2    /v1/oauth2/* (authentication endpoints, not data)
# plus keywords that match nothing in the current spec but guard future versions:
#   sync, task, import, export, send, notification, merge, restore, archive, rebuild
EC_DENY_WORDS = ("copy", "upload", "batch", "oauth2", "sync", "task", "import", "export",
                 "send", "notification", "merge", "restore", "archive", "rebuild")
# Exact-path denylist for sends that the keywords cannot express.
#   POST /v1/courses/{courseId}/messages sends a message to course users.
EC_DENY_WRITES = {("post", "/learn/api/public/v1/courses/{courseId}/messages")}

_ec_run: dict = {"state": "idle"}   # public run state; contains no credentials
_ec_task: Optional[asyncio.Task] = None


def ec_resolve(spec: dict, node):
    """Follow a local $ref (#/a/b/c) once or more; leave anything else alone."""
    seen = 0
    while isinstance(node, dict) and "$ref" in node and seen < 10:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return {}
        cur = spec
        for part in ref[2:].split("/"):
            cur = cur.get(part.replace("~1", "/").replace("~0", "~"), {}) if isinstance(cur, dict) else {}
        node, seen = cur, seen + 1
    return node


def ec_required_fields(spec: dict, schema, depth: int = 0) -> list:
    schema = ec_resolve(spec, schema)
    if not isinstance(schema, dict) or depth > 5:
        return []
    req = list(schema.get("required") or []) if isinstance(schema.get("required"), list) else []
    for sub in schema.get("allOf") or []:
        req += ec_required_fields(spec, sub, depth + 1)
    return sorted(set(req))


def ec_parse_spec(spec: dict) -> list[dict]:
    """Turn a Swagger 2.0 or OpenAPI 3 document into a flat list of operations."""
    ops = []
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for method in EC_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params = [ec_resolve(spec, p) for p in list(shared) + list(op.get("parameters") or [])]
            path_params = [p["name"] for p in params if p.get("in") == "path"]
            for name in re.findall(r"{([^}]+)}", path):   # a path may use a param nobody declared
                if name not in path_params:
                    path_params.append(name)
            query = [p for p in params if p.get("in") == "query"]
            body_schema = None
            for p in params:                               # Swagger 2.0
                if p.get("in") == "body":
                    body_schema = p.get("schema")
            rb = ec_resolve(spec, op.get("requestBody"))   # OpenAPI 3
            if isinstance(rb, dict) and rb.get("content"):
                media = rb["content"].get("application/json") or next(iter(rb["content"].values()))
                body_schema = (media or {}).get("schema")
            ops.append({
                "method": method.upper(),
                "path": path,
                "summary": (op.get("summary") or "").strip(),
                "tags": [t for t in op.get("tags") or []],
                "path_params": path_params,
                "query_params": [q["name"] for q in query],
                "required_query": [q["name"] for q in query if q.get("required")],
                "has_body_schema": body_schema is not None,
                "required_body": ec_required_fields(spec, body_schema) if body_schema is not None else [],
            })
    return ops


def ec_skip_reason(op: dict) -> Optional[str]:
    """Why an operation is not called, or None when it is safe to probe."""
    path, method = op["path"].lower(), op["method"].lower()
    for word in EC_DENY_WORDS:
        # Reads are harmless (e.g. GET .../tasks/{taskId} only reports status); only oauth2 is skipped for every method.
        if word in path and (method != "get" or word == "oauth2"):
            return f"On the denylist ('{word}': could start a job, send, import or run a task)"
    if (method, op["path"]) in EC_DENY_WRITES:
        return "On the denylist (sends a message to users)"
    if method != "get" and not op["path_params"] and not op["required_body"]:
        return "No safe probe (a write with no path id and no required body fields could act on real data)"
    return None


def ec_is_pk_param(name: str) -> bool:
    return name.endswith("Id") or name.endswith("ID")


def ec_fake_id(name: str) -> str:
    return EC_FAKE_PK if ec_is_pk_param(name) else EC_FAKE_OTHER


def ec_build_path(op: dict, id_cache: dict) -> tuple[str, list]:
    """Fill the path parameters. Returns (path, names that got a fake id).
    Only GET may use a discovered real id; every other method always gets fake ids."""
    path, fakes = op["path"], []
    for name in op["path_params"]:
        real = id_cache.get(name) if op["method"] == "GET" else None
        if real:
            value = str(real)
        else:
            value = ec_fake_id(name)
            fakes.append(name)
        path = path.replace("{" + name + "}", quote(value, safe=""))
    return path, fakes


def ec_classify(method: str, status: Optional[int], probe: bool) -> str:
    if status is None:
        return "unclear"
    if 200 <= status < 300:
        return "allowed"
    if status in (401, 403):
        return "denied"
    if probe and status in EC_PROBE_OK:
        return "allowed_probe"
    return "unclear"


def ec_scrub(text: str, secrets_: list) -> str:
    for s in secrets_:
        if s:
            text = text.replace(s, "[hidden]")
    return text


def ec_error_message(resp: httpx.Response, secrets_: list) -> str:
    try:
        msg = resp.json().get("message") or ""
    except Exception:
        msg = ""
    return ec_scrub(str(msg), secrets_)[:120]


def ec_child_params(ops: list[dict]) -> dict:
    """List path -> names of the id params of its one-level-deeper paths (to learn which id a list gives)."""
    paths = {o["path"] for o in ops}
    out: dict = {}
    for p in paths:
        m = re.match(r"^(.*)/\{([^}/]+)\}$", p)
        if m and m.group(1) in paths:
            out.setdefault(m.group(1), []).append(m.group(2))
    return out


async def ec_fetch_spec(version: dict) -> tuple[dict, str]:
    """Download (or load from cache) the swagger file for this version. Returns (spec, source)."""
    ver = f"{int(version['major'])}.{int(version['minor'])}.{int(version['patch'])}"
    EC_SPEC_DIR.mkdir(exist_ok=True)
    exact = EC_SPEC_DIR / f"learn-swagger-{ver}.json"
    if exact.exists():
        return json.loads(exact.read_text()), f"learn-swagger-{ver}.json (cached)"
    async with httpx.AsyncClient(timeout=60) as c:
        r = await c.get(f"{EC_SPEC_BASE}/learn-swagger-{ver}.json")
        if r.status_code == 200:
            exact.write_bytes(r.content)
            return r.json(), f"learn-swagger-{ver}.json"
        r = await c.get(f"{EC_SPEC_BASE}/learn-swagger.json")
        if r.status_code != 200:
            raise RuntimeError(f"Could not download the REST spec for {ver} (HTTP {r.status_code})")
        (EC_SPEC_DIR / f"learn-swagger-{ver}-fallback.json").write_bytes(r.content)
        return r.json(), "learn-swagger.json (no file for this exact version)"


def ec_counts(results: list) -> dict:
    c = {"allowed": 0, "allowed_probe": 0, "denied": 0, "unclear": 0, "not_checked": 0}
    for r in results:
        c[r["verdict"]] = c.get(r["verdict"], 0) + 1
    return c


async def ec_get_token(client: httpx.AsyncClient, host: str, key: str, secret: str) -> tuple[str, float]:
    r = await client.post(
        f"https://{host}/learn/api/public/v1/oauth2/token",
        data={"grant_type": "client_credentials"}, auth=(key, secret),
    )
    if r.status_code != 200:
        raise RuntimeError(f"Blackboard LMS refused the application key and secret (HTTP {r.status_code})")
    body = r.json()
    return body["access_token"], time.time() + int(body.get("expires_in", 3600))


async def ec_run(run: dict, host: str, key: str, secret: str, client: httpx.AsyncClient,
                 spec: Optional[dict] = None, delay: float = EC_DELAY) -> None:
    """Execute a run. `run` is the public state dict. Credentials stay in this frame only."""
    hide = [secret, key]
    token = ""
    try:
        run["state"] = "starting"
        if spec is None:
            r = await client.get(f"https://{host}/learn/api/public/v1/system/version")
            if r.status_code != 200:
                raise RuntimeError(f"Could not read the Blackboard LMS version (HTTP {r.status_code})")
            version = r.json()["learn"]
            run["version"] = f"{version['major']}.{version['minor']}.{version['patch']}"
            spec, run["spec_source"] = await ec_fetch_spec(version)
        ops = ec_parse_spec(spec)
        token, expires = await ec_get_token(client, host, key, secret)
        hide.append(token)

        gets = sorted((o for o in ops if o["method"] == "GET"), key=lambda o: (o["path"].count("/"), o["path"]))
        writes = [o for o in ops if o["method"] != "GET"]
        queue = gets + writes
        child = ec_child_params(ops)
        id_cache: dict = {}
        run.update(total=len(queue), done=0, results=[], state="running")

        for op in queue:
            if run.get("stop_requested"):
                run["state"] = "stopped"
                return
            row = {"method": op["method"], "path": op["path"], "summary": op["summary"],
                   "tags": op["tags"], "status": None, "verdict": "unclear", "note": ""}
            reason = ec_skip_reason(op)
            if reason:
                row.update(verdict="not_checked", note=reason)
            else:
                if time.time() > expires - 60:
                    token, expires = await ec_get_token(client, host, key, secret)
                    hide.append(token)
                path, fakes = ec_build_path(op, id_cache)
                params = {}
                if op["method"] == "GET":
                    if "limit" in op["query_params"]:
                        params["limit"] = "1"
                    for q in op["required_query"]:
                        params.setdefault(q, EC_FAKE_OTHER)
                        fakes.append(q)
                probe = bool(fakes) or op["method"] != "GET"
                resp = None
                for attempt in range(EC_MAX_429_RETRIES + 1):
                    try:
                        resp = await client.request(
                            op["method"], f"https://{host}{path}", params=params or None,
                            headers={"Authorization": f"Bearer {token}"},
                            **({} if op["method"] == "GET" else {"json": {}}),
                        )
                    except httpx.TimeoutException:
                        row["note"] = "Timed out"
                        break
                    except httpx.HTTPError as e:
                        row["note"] = ec_scrub(f"Network error ({type(e).__name__})", hide)
                        break
                    if resp.status_code != 429 or attempt == EC_MAX_429_RETRIES:
                        break
                    try:
                        wait = float(resp.headers.get("Retry-After", "5"))
                    except ValueError:
                        wait = 5.0
                    await asyncio.sleep(min(max(wait, 0), EC_MAX_RETRY_AFTER))
                if resp is not None:
                    row["status"] = resp.status_code
                    row["verdict"] = ec_classify(op["method"], resp.status_code, probe)
                    notes = []
                    if resp.status_code in (401, 403):
                        notes.append(ec_error_message(resp, hide))
                    elif resp.status_code == 429:
                        notes.append("Rate limited after retries")
                    elif row["verdict"] == "unclear":
                        notes.append("Unexpected status")
                    if probe and fakes:
                        notes.append("probe (fake id for " + ", ".join(fakes) + ")" if op["method"] == "GET"
                                     else "probe (fake ids, empty body)")
                    elif probe:
                        notes.append("probe (empty body)")
                    row["note"] = "; ".join(n for n in notes if n)
                    # Learn real ids from successful list calls, for the GETs that follow.
                    if op["method"] == "GET" and 200 <= resp.status_code < 300 and op["path"] in child:
                        try:
                            first = (resp.json().get("results") or [None])[0]
                            if isinstance(first, dict) and first.get("id"):
                                for name in child[op["path"]]:
                                    id_cache.setdefault(name, first["id"])
                        except Exception:
                            pass
                await asyncio.sleep(delay)
            row["note"] = ec_scrub(row["note"], hide)
            run["results"].append(row)
            run["done"] += 1
        run["state"] = "done"
    except asyncio.CancelledError:
        run["state"] = "stopped"
        raise
    except Exception as e:
        run["state"] = "error"
        run["error"] = ec_scrub(str(e) or type(e).__name__, hide)[:300]
    finally:
        run["finished_at"] = time.time()
        token = secret = key = ""   # drop the credentials as soon as the run ends


def ec_public_state(since: int = 0) -> dict:
    run = _ec_run
    results = run.get("results", [])
    return {
        "state": run.get("state", "idle"), "host": run.get("host"), "version": run.get("version"),
        "spec_source": run.get("spec_source"), "total": run.get("total", 0), "done": run.get("done", 0),
        "error": run.get("error"), "counts": ec_counts(results), "offset": since,
        "results": results[since:], "next": len(results),
    }


@legacy.get("/api/endpoint-check/status", dependencies=[Depends(require_dashboard)])
async def api_ec_status(since: int = 0):
    return ec_public_state(max(since, 0))


@legacy.post("/api/endpoint-check/start", dependencies=[Depends(require_dashboard)])
async def api_ec_start(request: Request):
    global _ec_run, _ec_task
    try:
        data = await request.json()
        host = str(data.get("host") or "community-sandbox.blackboard.com").strip().lower()
        key, secret = str(data.get("key") or "").strip(), str(data.get("secret") or "").strip()
    except Exception:
        raise HTTPException(status_code=400, detail="Send JSON with host, key and secret")
    host = re.sub(r"^https?://", "", host).rstrip("/")
    if not _EC_HOST_RE.match(host):
        raise HTTPException(status_code=400, detail="Host must be a plain host name such as community-sandbox.blackboard.com")
    if not key or not secret:
        raise HTTPException(status_code=400, detail="Application key and secret are required")
    if _ec_run.get("state") in ("starting", "running"):
        raise HTTPException(status_code=409, detail="A check is already running")
    await assert_safe_outbound_url(f"https://{host}")
    _ec_run = {"state": "starting", "host": host, "results": [], "total": 0, "done": 0}

    async def go(run):
        async with httpx.AsyncClient(timeout=EC_TIMEOUT, follow_redirects=False) as client:
            await ec_run(run, host, key, secret, client)

    _ec_task = asyncio.create_task(go(_ec_run))
    return {"started": True}


@legacy.post("/api/endpoint-check/stop", dependencies=[Depends(require_dashboard)])
async def api_ec_stop():
    if _ec_run.get("state") in ("starting", "running"):
        _ec_run["stop_requested"] = True
    return {"stopping": bool(_ec_run.get("stop_requested"))}


# ── Static files ──────────────────────────────────────────────────────────────

app.mount("/static", StaticFiles(directory="static"), name="static")


if not HOSTED:
    app.include_router(legacy)

    @app.get("/", include_in_schema=False)
    async def root():
        return RedirectResponse(url="/static/index.html")
