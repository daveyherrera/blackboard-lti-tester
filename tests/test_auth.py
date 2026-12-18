"""auth.get_principal in hosted mode: Cognito ID-token checks, and no loopback exemption."""
import asyncio, time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

import auth

ISS = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TEST"
AUD = "test-client-id"
KID = "k1"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(key, kid=KID):
    d = RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    d.update({"kid": kid, "alg": "RS256", "use": "sig"})
    return d


def _token(**over):
    now = int(time.time())
    claims = {"iss": ISS, "aud": AUD, "sub": "user-sub-1", "email": "a@example.com", "token_use": "id",
              "cognito:groups": ["lti_tester"],
              "iat": now, "exp": now + 600}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": KID})


@pytest.fixture
def client(load_server, monkeypatch):
    auth._jwks_cache.clear()
    fetches = []

    async def fake_fetch(url):
        fetches.append(url)
        return [_jwk(KEY)]
    monkeypatch.setattr(auth, "_fetch_jwks", fake_fetch)
    s = load_server("hosted")
    c = TestClient(s.app)
    c.fetches = fetches
    return c


def _get(c, token=None, header=None):
    h = {"Authorization": header or f"Bearer {token}"} if (token or header) else {}
    return c.get("/api/tenants", headers=h)


def test_valid_token_is_accepted(client):
    r = _get(client, _token())
    assert r.status_code == 200 and r.json()["tenants"] == []


def test_principal_is_the_sub(load_server, monkeypatch):
    auth._jwks_cache.clear()

    async def fake_fetch(url):
        return [_jwk(KEY)]
    monkeypatch.setattr(auth, "_fetch_jwks", fake_fetch)
    s = load_server("hosted")
    c = TestClient(s.app)
    h = {"Authorization": f"Bearer {_token(sub='sub-A')}"}
    t = c.post("/api/tenants", json={"label": "x", "client_id": "client-abc-1"}, headers=h).json()
    assert asyncio.run(s.store.get_tenant(t["id"]))["owner"] == "sub-A"


@pytest.mark.parametrize("over", [
    {"aud": "someone-else"},
    {"iss": ISS + "x"},
    {"token_use": "access"},
    {"exp": int(time.time()) - 3600, "iat": int(time.time()) - 7200},
    {"email": None},
    {"sub": None},
])
def test_bad_claims_are_401(client, over):
    assert _get(client, _token(**over)).status_code == 401


def test_missing_or_malformed_header_is_401(client):
    assert _get(client).status_code == 401
    assert _get(client, header="Basic abc").status_code == 401
    assert _get(client, header="Bearer").status_code == 401
    assert _get(client, "not.a.jwt").status_code == 401


def test_alg_none_and_hs256_rejected(client):
    now = int(time.time())
    claims = {"iss": ISS, "aud": AUD, "sub": "s", "email": "a@b.c", "token_use": "id", "iat": now, "exp": now + 600,
              "cognito:groups": ["lti_tester"]}
    none_tok = jwt.encode(claims, None, algorithm="none", headers={"kid": KID})
    assert _get(client, none_tok).status_code == 401
    # HS256 signed with the public key bytes as the secret (the classic confusion attack)
    from cryptography.hazmat.primitives import serialization
    pub = KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    import base64, hashlib, hmac, json
    def b(x): return base64.urlsafe_b64encode(x).rstrip(b"=").decode()
    head = b(json.dumps({"alg": "HS256", "typ": "JWT", "kid": KID}).encode())
    body = b(json.dumps(claims).encode())
    sig = b(hmac.new(pub, f"{head}.{body}".encode(), hashlib.sha256).digest())
    assert _get(client, f"{head}.{body}.{sig}").status_code == 401


def test_wrong_signing_key_is_401(client):
    now = int(time.time())
    claims = {"iss": ISS, "aud": AUD, "sub": "s", "email": "a@b.c", "token_use": "id", "iat": now, "exp": now + 600,
              "cognito:groups": ["lti_tester"]}
    forged = jwt.encode(claims, OTHER, algorithm="RS256", headers={"kid": KID})
    assert _get(client, forged).status_code == 401


def test_unknown_kid_refetch_is_limited_to_once_a_minute(client):
    now = int(time.time())
    claims = {"iss": ISS, "aud": AUD, "sub": "s", "email": "a@b.c", "token_use": "id", "iat": now, "exp": now + 600,
              "cognito:groups": ["lti_tester"]}
    bad = jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": "unknown"})
    for _ in range(5):
        assert _get(client, bad).status_code == 401
    assert len(client.fetches) == 2   # initial load + one forced refetch, not one per request


def test_loopback_with_localhost_host_gets_no_exemption(client):
    """On Lambda every request comes from 127.0.0.1. Hosted mode must still demand a token."""
    c = TestClient(client.app, base_url="http://localhost:8080", client=("127.0.0.1", 50000))
    assert c.get("/api/tenants", headers={"Host": "localhost:8080"}).status_code == 401
    assert c.post("/api/tenants", json={"client_id": "client-abc-1"}).status_code == 401


def test_failed_jwks_fetch_is_not_retried_for_30_seconds(load_server, monkeypatch):
    auth._jwks_cache.clear()
    calls = []

    async def failing(url):
        calls.append(url)
        raise RuntimeError("down")
    monkeypatch.setattr(auth, "_fetch_jwks", failing)
    c = TestClient(load_server("hosted").app)
    for _ in range(5):
        assert _get(c, _token()).status_code == 401
    assert len(calls) == 1
    monkeypatch.setattr(auth.time, "time", lambda t=time.time: t() + 31)
    _get(c, _token())
    assert len(calls) == 2


def test_x_admin_authorization_header_is_accepted_and_wins(client):
    r = client.get("/api/tenants", headers={"X-Admin-Authorization": f"Bearer {_token()}"})
    assert r.status_code == 200
    # it takes precedence over a bad Authorization header; a bad one of its own is refused
    r = client.get("/api/tenants", headers={"X-Admin-Authorization": f"Bearer {_token()}", "Authorization": "Bearer junk"})
    assert r.status_code == 200
    r = client.get("/api/tenants", headers={"X-Admin-Authorization": "Bearer junk", "Authorization": f"Bearer {_token()}"})
    assert r.status_code == 401


def test_cors_preflight_allows_x_admin_authorization(client):
    r = client.options("/api/tenants", headers={
        "Origin": "https://admin-test.partners.blackboard.com", "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "x-admin-authorization"})
    assert r.status_code == 200 and "x-admin-authorization" in r.headers["access-control-allow-headers"].lower()


@pytest.mark.parametrize("groups,expected", [
    (None, 403),
    ([], 403),
    (["lti_tester"], 200),
    (["super_admin"], 200),
    (["other", "lti_tester"], 200),
    (["service:foo"], 403),
    ("lti_tester", 403),
    ("super_admin", 403),
])
def test_tester_access_by_group(client, groups, expected):
    r = _get(client, _token(**{"cognito:groups": groups}))
    assert r.status_code == expected
    if expected == 403:
        assert "not enabled" in r.json()["detail"]


def test_every_tenant_route_needs_access_but_missing_token_stays_401(client):
    no_access = {"Authorization": f"Bearer {_token(**{'cognito:groups': None})}"}
    for method, path in [("get", "/api/tenants"), ("post", "/api/tenants"), ("get", "/api/tenants/x"),
                         ("put", "/api/tenants/x"), ("delete", "/api/tenants/x"), ("get", "/api/tenants/x/status"),
                         ("get", "/api/tenants/x/launches"), ("delete", "/api/tenants/x/launches"),
                         ("get", "/api/tenants/x/launches/y"), ("get", "/api/tenants/x/exchanges"),
                         ("delete", "/api/tenants/x/exchanges"), ("get", "/api/tenants/x/exchanges/y")]:
        assert getattr(client, method)(path, headers=no_access).status_code == 403, (method, path)
        assert getattr(client, method)(path).status_code == 401, (method, path)
