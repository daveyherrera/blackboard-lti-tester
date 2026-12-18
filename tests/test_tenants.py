"""Tenants: ownership, isolation, cap, per-tenant OIDC state, launch-token routes, hosted-mode route set."""
import asyncio, hashlib, time
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

import auth
from pathlib import Path
ROOT_DIR = Path(__file__).resolve().parent.parent

ISS = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TEST"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ROLE = "http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor"
ROLES = "https://purl.imsglobal.org/spec/lti/claim/roles"


def bearer(sub):
    now = int(time.time())
    tok = jwt.encode({"iss": ISS, "aud": "test-client-id", "sub": sub, "email": f"{sub}@example.com",
                      "token_use": "id", "cognito:groups": ["lti_tester"], "iat": now, "exp": now + 600}, KEY, algorithm="RS256", headers={"kid": "k1"})
    return {"Authorization": f"Bearer {tok}"}


@pytest.fixture
def env(load_server, monkeypatch):
    auth._jwks_cache.clear()

    async def fake_fetch(url):
        d = RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True)
        d.update({"kid": "k1", "alg": "RS256"})
        return [d]
    monkeypatch.setattr(auth, "_fetch_jwks", fake_fetch)
    s = load_server("hosted")
    c = TestClient(s.app)
    c.s = s
    return c


def mk(c, sub, label="t", client_id="client-abc-1"):
    r = c.post("/api/tenants", json={"label": label, "client_id": client_id}, headers=bearer(sub))
    assert r.status_code == 201, r.text
    return r.json()


def add_launch(s, tid, lid="L1", token="tok", roles=(ROLE,)):
    asyncio.run(s.store.add_launch(tid, {
        "id": lid, "version": "1.3", "valid": True,
        "token_hash": hashlib.sha256(token.encode()).hexdigest(),
        "token_expires_at": time.time() + 600,
        "payload": {ROLES: list(roles),
                    "https://purl.imsglobal.org/spec/lti-ags/claim/endpoint": {"lineitems": "https://bb.example/li"}},
    }))


def test_create_returns_random_id_and_url_set(env):
    t = mk(env, "A", label="my app")
    assert len(t["id"]) >= 12 and "my" not in t["id"]
    u = t["urls"]
    d = u["domain"]
    assert d.endswith(".lti.example.test")
    assert u["login_initiation"] == f"https://{d}/oidc-login"
    assert u["redirect_urls"] == [f"https://{d}/redirect", f"https://{d}/launch"]
    assert u["target_link_uri"] == f"https://{d}/launch" and u["target_link_uri"] in u["redirect_urls"]
    assert u["jwks"] == f"https://{d}/jwks"
    assert t["issuers"] == ["https://developer.blackboard.com", "https://blackboard.com"]


def test_owner_isolation_is_404(env):
    t = mk(env, "A")
    tid = t["id"]
    add_launch(env.s, tid)
    asyncio.run(env.s.store.add_exchange(tid, {"id": "E1"}))
    # A sees it
    a = bearer("A")
    assert env.get(f"/api/tenants/{tid}/launches/L1", headers=a).status_code == 200
    assert env.get(f"/api/tenants/{tid}/exchanges/E1", headers=a).status_code == 200
    # B gets 404 on everything, the same answer as for a tenant that does not exist
    b = bearer("B")
    missing = env.get("/api/tenants/nope12345678", headers=b)
    for method, path in [("get", ""), ("put", ""), ("delete", ""), ("get", "/status"), ("get", "/launches"),
                         ("delete", "/launches"), ("get", "/launches/L1"), ("get", "/exchanges"),
                         ("delete", "/exchanges"), ("get", "/exchanges/E1")]:
        r = getattr(env, method)(f"/api/tenants/{tid}{path}", headers=b, **({"json": {}} if method == "put" else {}))
        assert r.status_code == 404, (method, path)
        assert r.json() == missing.json()
    assert env.get("/api/tenants", headers=b).json()["tenants"] == []
    # nothing of A's was touched
    assert asyncio.run(env.s.store.count_launches(tid)) == 1
    assert asyncio.run(env.s.store.get_tenant(tid)) is not None


def test_management_needs_sign_in(env):
    assert env.get("/api/tenants").status_code == 401


def test_cap_of_five_per_owner(env):
    for i in range(5):
        mk(env, "A", client_id=f"client-abc-{i}")
    r = env.post("/api/tenants", json={"label": "6", "client_id": "client-abc-9"}, headers=bearer("A"))
    assert r.status_code == 409
    assert env.post("/api/tenants", json={"label": "1", "client_id": "client-abc-9"}, headers=bearer("B")).status_code == 201
    tid = env.get("/api/tenants", headers=bearer("A")).json()["tenants"][0]["id"]
    assert env.delete(f"/api/tenants/{tid}", headers=bearer("A")).status_code == 200
    assert env.post("/api/tenants", json={"label": "6", "client_id": "client-abc-9"}, headers=bearer("A")).status_code == 201


@pytest.mark.parametrize("body", [
    {"client_id": "short"}, {"client_id": "has space in it"}, {"client_id": "x" * 200},
    {"client_id": "client-abc-1", "label": "x" * 81},
    {"client_id": "client-abc-1", "issuers": ["https://evil.example"]},
    {"client_id": "client-abc-1", "issuers": []},
    {"client_id": "client-abc-1", "deployment_id": "bad id!"},
    {"client_id": 5},
])
def test_input_is_validated(env, body):
    assert env.post("/api/tenants", json=body, headers=bearer("A")).status_code == 422


def test_update_and_delete(env):
    t = mk(env, "A")
    r = env.put(f"/api/tenants/{t['id']}", json={"label": "new", "deployment_id": "dep-1", "owner": "B"}, headers=bearer("A"))
    assert r.status_code == 200 and r.json()["label"] == "new" and r.json()["deployment_id"] == "dep-1"
    assert asyncio.run(env.s.store.get_tenant(t["id"]))["owner"] == "A"   # owner cannot be reassigned
    add_launch(env.s, t["id"])
    assert env.delete(f"/api/tenants/{t['id']}", headers=bearer("A")).status_code == 200
    assert asyncio.run(env.s.store.count_launches(t["id"])) == 0
    assert env.get(f"/api/tenants/{t['id']}", headers=bearer("A")).status_code == 404


def test_status_counts_and_urls(env):
    t = mk(env, "A")
    add_launch(env.s, t["id"])
    st = env.get(f"/api/tenants/{t['id']}/status", headers=bearer("A")).json()
    assert st["launch_count"] == 1 and st["exchange_count"] == 0 and st["config_complete"] is True
    assert st["registration_urls"]["jwks"] == t["urls"]["jwks"]


def test_oidc_login_uses_tenant_client_id_and_redirect(env):
    t = mk(env, "A", client_id="client-aaaa-1")
    r = env.get(f"/t/{t['id']}/oidc-login?login_hint=h&client_id=client-evil-9&target_link_uri=x", follow_redirects=False)
    assert r.status_code == 302
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["client_id"] == ["client-aaaa-1"]
    assert q["redirect_uri"] == [f"https://lti.example.test/t/{t['id']}/redirect"]
    # the OIDC step is logged to this tenant only
    assert asyncio.run(env.s.store.count_exchanges(t["id"])) == 1


def test_unknown_tenant_is_404_on_public_routes(env):
    assert env.get("/t/nope12345678/oidc-login").status_code == 404
    assert env.get("/t/nope12345678/launch").status_code == 404
    assert env.post("/t/nope12345678/redirect", data={"id_token": "x", "state": "y"}).status_code == 404
    assert env.get("/t/local/oidc-login").status_code == 404    # no built-in tenant in hosted mode


def test_state_of_tenant_a_is_refused_at_tenant_b(env):
    a, b = mk(env, "A"), mk(env, "B", client_id="client-bbbb-1")
    loc = env.get(f"/t/{a['id']}/oidc-login?login_hint=h", follow_redirects=False).headers["location"]
    state = parse_qs(urlsplit(loc).query)["state"][0]
    r = env.post(f"/t/{b['id']}/redirect", data={"id_token": "x.y.z", "state": state}, follow_redirects=False)
    assert r.status_code == 400
    assert asyncio.run(env.s.store.count_launches(b["id"])) == 0   # nothing stored for a bad state
    # the state was not burned: tenant A can still use it (here it fails later, on the bogus token, not on state)
    r = env.post(f"/t/{a['id']}/redirect", data={"id_token": "x.y.z", "state": state}, follow_redirects=False)
    assert r.status_code == 302 and "error=invalid_state" not in r.headers["location"]
    assert asyncio.run(env.s.store.count_launches(a["id"])) == 1   # valid state: the failure is recorded
    assert asyncio.run(env.s.store.count_launches(b["id"])) == 0


def test_launch_token_routes_use_the_launchs_tenant(env, monkeypatch):
    a, b = mk(env, "A", client_id="client-aaaa-1"), mk(env, "B", client_id="client-bbbb-1")
    add_launch(env.s, a["id"], lid="LA", token="tokA")
    add_launch(env.s, b["id"], lid="LB", token="tokB")
    seen = []

    async def fake_service_token(tenant, scopes, launch_id=None):
        seen.append(tenant["client_id"])
        return "svc", None

    class R:
        is_success, status_code = True, 200
        def json(self): return []

    async def fake_logged(method, url, *, tenant_id, **kw):
        await env.s.store.add_exchange(tenant_id, {"id": f"X-{tenant_id}"})
        seen.append(tenant_id)
        return R(), f"X-{tenant_id}"

    monkeypatch.setattr(env.s, "get_service_token", fake_service_token)
    monkeypatch.setattr(env.s, "logged_request", fake_logged)
    r = env.post("/api/ags/lineitems", json={"launch_id": "LA"}, headers={"X-Launch-Token": "tokA"})
    assert r.status_code == 200, r.text
    assert seen == ["client-aaaa-1", a["id"]]
    # tenant B's token does not open tenant A's launch, and a tenant parameter changes nothing
    r = env.post("/api/ags/lineitems?tenant_id=" + b["id"], json={"launch_id": "LA", "tenant_id": b["id"]},
                 headers={"X-Launch-Token": "tokB"})
    assert r.status_code == 403
    assert asyncio.run(env.s.store.count_exchanges(b["id"])) == 0
    assert asyncio.run(env.s.store.count_exchanges(a["id"])) == 1


def test_service_tokens_are_cached_per_tenant(env, monkeypatch):
    a, b = mk(env, "A", client_id="client-aaaa-1"), mk(env, "B", client_id="client-bbbb-1")
    asyncio.run(env.s.store.put_token(a["id"], "client-aaaa-1 s", {"access_token": "t", "expires_at": time.time() + 999}))
    assert asyncio.run(env.s.store.get_token(b["id"], "client-aaaa-1 s")) is None


def test_launch_detail_offers_tenant_launch_url(env):
    t = mk(env, "A")
    add_launch(env.s, t["id"])
    r = env.get("/api/launches/L1", headers={"X-Launch-Token": "tok"})
    assert r.status_code == 200 and r.json()["tenant_launch_url"] == t["urls"]["target_link_uri"]
    assert "token_hash" not in r.json()


def test_target_link_with_login_hint_acts_as_login_initiation(env):
    t = mk(env, "A")
    r = env.get(f"/t/{t['id']}/launch?login_hint=h", follow_redirects=False)
    assert r.status_code == 302
    assert env.get(f"/t/{t['id']}/launch").status_code == 200


# ── hosted-mode route set ──

LEGACY = [("get", "/jwks"), ("get", "/oidc-login"), ("get", "/login"), ("post", "/redirect"), ("get", "/api/config"),
          ("post", "/api/config"), ("get", "/api/launches"), ("delete", "/api/launches"), ("get", "/api/exchanges"),
          ("get", "/api/exchanges/x"), ("delete", "/api/exchanges"), ("get", "/api/status"), ("get", "/api/ngrok"),
          ("post", "/lti11"), ("post", "/lti11/launch"), ("get", "/api/endpoint-check/status"),
          ("post", "/api/endpoint-check/start"), ("post", "/api/endpoint-check/stop")]


def test_hosted_loopback_gets_401_on_management_and_404_on_legacy(env):
    c = TestClient(env.app, base_url="http://localhost:8080", client=("127.0.0.1", 50000))
    assert c.get("/api/tenants").status_code == 401
    assert c.get("/api/tenants/anything/status").status_code == 401
    for method, path in LEGACY:
        r = getattr(c, method)(path, **({"data": {"id_token": "x", "state": "y"}} if method == "post" else {}))
        assert r.status_code == 404, (method, path, r.status_code)
    assert c.get("/openapi.json").status_code == 404


def test_hosted_requires_public_base_url(load_server):
    with pytest.raises(RuntimeError, match="LTI_PUBLIC_BASE_URL"):
        load_server("hosted", LTI_PUBLIC_BASE_URL="")


def test_unknown_mode_is_a_startup_error(load_server):
    with pytest.raises(RuntimeError, match="LTI_MODE"):
        load_server("bogus")


def test_hosted_never_exempts_loopback(env):
    from starlette.requests import Request
    scope = {"type": "http", "method": "GET", "path": "/", "headers": [(b"host", b"localhost:8080")],
             "client": ("127.0.0.1", 1), "query_string": b"", "app": env.app}
    assert env.s.is_dashboard_request(Request(scope)) is False
    with pytest.raises(Exception):
        env.s.require_dashboard(Request(scope))


# ── local mode: the built-in tenant ──

def test_local_mode_builtin_tenant_and_legacy_routes(load_server, tmp_path):
    s = load_server("local")
    c = TestClient(s.app, base_url="http://localhost:8080", client=("127.0.0.1", 50000))
    assert c.get("/api/status").status_code == 200
    ts = c.get("/api/tenants").json()["tenants"]
    assert [t["id"] for t in ts] == ["local"] and ts[0]["builtin"] is True
    assert c.delete("/api/tenants/local").status_code == 400
    r = c.get("/oidc-login?login_hint=h&client_id=given", follow_redirects=False)
    assert r.status_code == 302
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["client_id"] == ["given"] and q["redirect_uri"] == ["http://localhost:8080/redirect"]
    assert asyncio.run(s.store.count_exchanges("local")) == 1
    # not loopback / wrong host: no principal
    other = TestClient(s.app)
    assert other.get("/api/tenants").status_code == 401


# ── security review regressions ──

def test_junk_redirect_stores_nothing_and_keeps_real_launches(env):
    v = mk(env, "VICTIM")
    add_launch(env.s, v["id"], lid="REAL")
    for i in range(25):
        r = env.post(f"/t/{v['id']}/redirect", data={"id_token": "x", "state": f"junk{i}"}, follow_redirects=False)
        assert r.status_code == 400
    ids = [l["id"] for l in asyncio.run(env.s.store.list_launches(v["id"]))]
    assert ids == ["REAL"]
    assert asyncio.run(env.s.store.count_exchanges(v["id"])) == 0


def test_redirect_and_login_are_rate_limited_per_caller(env):
    v = mk(env, "VICTIM")
    codes = [env.post(f"/t/{v['id']}/redirect", data={"id_token": "x", "state": "s"}).status_code for _ in range(31)]
    assert codes[:30] == [400] * 30 and codes[30] == 429
    for _ in range(30):
        env.get(f"/t/{v['id']}/oidc-login?login_hint=h", follow_redirects=False)
    assert env.get(f"/t/{v['id']}/oidc-login?login_hint=h", follow_redirects=False).status_code == 429


def test_each_tenant_has_its_own_signing_key(env):
    a, b = mk(env, "A"), mk(env, "B", client_id="client-abc-1")  # same client id on purpose
    ja = env.get(f"/t/{a['id']}/jwks").json()["keys"][0]
    jb = env.get(f"/t/{b['id']}/jwks").json()["keys"][0]
    assert ja["n"] != jb["n"] and ja["kid"] != jb["kid"]
    assert "d" not in ja and "p" not in ja
    # kid is the RFC 7638 thumbprint
    assert ja["kid"] == env.s.jwk_thumbprint(ja["n"], ja["e"])
    assert env.get("/t/nope12345678/jwks").status_code == 404
    pem_a = asyncio.run(env.s.store.get_tenant_key(a["id"]))
    assert pem_a and pem_a != asyncio.run(env.s.store.get_tenant_key(b["id"]))


def test_signatures_use_the_launchs_tenant_key(env, monkeypatch):
    a, b = mk(env, "A", client_id="client-abc-1"), mk(env, "B", client_id="client-abc-1")
    claims = {"iss": "client-abc-1"}
    tok_a = asyncio.run(env.s.sign_for_tenant(asyncio.run(env.s.load_tenant(a["id"])), claims))
    jwk_a = env.get(f"/t/{a['id']}/jwks").json()["keys"][0]
    jwk_b = env.get(f"/t/{b['id']}/jwks").json()["keys"][0]
    assert jwt.get_unverified_header(tok_a)["kid"] == jwk_a["kid"]
    from jwt import PyJWK
    jwt.decode(tok_a, PyJWK.from_dict(jwk_a).key, algorithms=["RS256"])
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(tok_a, PyJWK.from_dict(jwk_b).key, algorithms=["RS256"])
    # a deep-link response from a tenant-A launch is signed with A's key
    add_launch(env.s, a["id"], lid="LA", token="tokA")
    r = env.post("/api/deep-link/response", json={"launch_id": "LA", "content_items": []}, headers={"X-Launch-Token": "tokA"})
    assert r.status_code == 400   # no deep_link_return_url in this launch; signing is covered above
    # deleting the tenant deletes its key
    env.delete(f"/api/tenants/{a['id']}", headers=bearer("A"))
    assert asyncio.run(env.s.store.get_tenant_key(a["id"])) is None


def test_deep_link_aud_is_the_launchs_iss(env):
    a = mk(env, "A")
    DL = "https://purl.imsglobal.org/spec/lti-dl/claim/deep_linking_settings"
    asyncio.run(env.s.store.add_launch(a["id"], {
        "id": "LD", "version": "1.3", "valid": True,
        "token_hash": hashlib.sha256(b"tk").hexdigest(), "token_expires_at": time.time() + 600,
        "payload": {ROLES: [ROLE], "iss": "https://blackboard.com", DL: {"deep_link_return_url": "https://bb.example/ret"}},
    }))
    r = env.post("/api/deep-link/response", json={"launch_id": "LD", "content_items": []}, headers={"X-Launch-Token": "tk"})
    assert r.status_code == 200 and r.json()["claims_sent"]["aud"] == "https://blackboard.com"


def test_hosted_never_touches_keys_dir(load_server, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "static").mkdir()
    s = load_server("hosted")
    with TestClient(s.app) as c:
        assert c.get("/jwks").status_code == 404
    assert not (tmp_path / "keys").exists() and not (tmp_path / "settings.json").exists()


def test_local_tenant_jwks_and_global_jwks_match(load_server, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)          # keys/ and settings.json are created here, not in the repo
    (tmp_path / "static").mkdir()
    s = load_server("local")
    with TestClient(s.app, base_url="http://localhost:8080", client=("127.0.0.1", 5)) as c:
        g = c.get("/jwks").json()
        assert c.get("/t/local/jwks").json() == g and g["keys"][0]["kid"] == "lti-tester-key-1"


def test_draft_tenant_lifecycle(env):
    r = env.post("/api/tenants", json={"label": "draft app"}, headers=bearer("A"))
    assert r.status_code == 201
    t = r.json()
    assert t["draft"] is True and t["client_id"] == ""
    assert t["urls"]["tool"]["jwks"].endswith("/jwks")
    assert t["urls"]["placement"]["target_link_uri"].endswith("/launch")
    # a draft never starts a login
    r = env.get(f"/t/{t['id']}/oidc-login?login_hint=h&target_link_uri=x", follow_redirects=False)
    assert r.status_code == 400 and "no Application ID" in r.text and "location" not in r.headers
    assert asyncio.run(env.s.store.count_exchanges(t["id"])) == 0
    # empty on a draft is a no-op; bad id is 422
    assert env.put(f"/api/tenants/{t['id']}", json={"client_id": ""}, headers=bearer("A")).json()["draft"] is True
    assert env.put(f"/api/tenants/{t['id']}", json={"client_id": "short"}, headers=bearer("A")).status_code == 422
    r = env.put(f"/api/tenants/{t['id']}", json={"client_id": "client-new-123"}, headers=bearer("A"))
    assert r.status_code == 200 and r.json()["draft"] is False
    assert env.get(f"/t/{t['id']}/oidc-login?login_hint=h&target_link_uri=x", follow_redirects=False).status_code == 302
    # once set it cannot be cleared
    assert env.put(f"/api/tenants/{t['id']}", json={"client_id": ""}, headers=bearer("A")).status_code == 422


def test_drafts_count_toward_cap_and_bad_id_on_create(env):
    for i in range(5):
        assert env.post("/api/tenants", json={"label": str(i)}, headers=bearer("A")).status_code == 201
    assert env.post("/api/tenants", json={"label": "6"}, headers=bearer("A")).status_code == 409
    assert env.post("/api/tenants", json={"label": "x", "client_id": "bad"}, headers=bearer("B")).status_code == 422


# ── per-tenant hostnames ──────────────────────────────────────────────────────

BASE = "lti.example.test"


def vh(host):
    return {"x-viewer-host": host}


def test_tenant_gets_label_urls_and_pointer(env):
    t = mk(env, "A")
    label = t["urls"]["domain"].split(".")[0]
    assert len(label) == 12 and label.isalnum() and label == label.lower()
    d = f"{label}.{BASE}"
    u = t["urls"]
    assert u["domain"] == d and u["tool"]["domain"] == d
    assert u["login_initiation"] == f"https://{d}/oidc-login"
    assert u["redirect_urls"] == [f"https://{d}/redirect", f"https://{d}/launch"]
    assert u["jwks"] == f"https://{d}/jwks" and u["target_link_uri"] == f"https://{d}/launch"
    assert u["tool"]["redirect_urls"] == u["redirect_urls"] and u["placement"] == {"target_link_uri": f"https://{d}/launch"}
    assert asyncio.run(env.s.store.get_host_label(label)) == t["id"]


def test_tenant_host_routes_for_its_tenant(env):
    t = mk(env, "A", client_id="client-aaaa-1")
    d = t["urls"]["domain"]
    r = env.get("/oidc-login?login_hint=h&target_link_uri=x", headers=vh(d), follow_redirects=False)
    assert r.status_code == 302
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["client_id"] == ["client-aaaa-1"] and q["redirect_uri"] == [f"https://{d}/redirect"]
    assert env.get("/jwks", headers=vh(d)).json()["keys"]
    assert env.get("/launch", headers=vh(d)).status_code == 200
    assert env.get("/static/tool.html", headers=vh(d)).status_code == 200
    # management and path routes are not served on a tenant host
    assert env.get("/api/tenants", headers={**bearer("A"), **vh(d)}).status_code == 404
    assert env.get(f"/t/{t['id']}/jwks", headers=vh(d)).status_code == 404


def test_unknown_label_and_bogus_host_are_404(env):
    mk(env, "A")
    assert env.get("/oidc-login", headers=vh(f"zzzzzzzzzzzz.{BASE}")).status_code == 404
    for h in ("evil.example.com", f"a.b.{BASE}", f"x{BASE}", f"-.{BASE}"):
        assert env.get("/static/tool.html", headers=vh(h)).status_code == 404
    # base host still serves management and path URLs
    assert env.get("/api/tenants", headers={**bearer("A"), **vh(BASE)}).status_code == 200


def test_path_urls_still_work_on_base_host(env):
    t = mk(env, "A", client_id="client-aaaa-1")
    r = env.get(f"/t/{t['id']}/oidc-login?login_hint=h&target_link_uri=x", headers=vh(BASE), follow_redirects=False)
    assert r.status_code == 302
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["redirect_uri"] == [f"https://{BASE}/t/{t['id']}/redirect"]


def test_label_backfill_and_delete_removes_pointer(env):
    t = mk(env, "A")
    rec = asyncio.run(env.s.store.get_tenant(t["id"]))
    old = rec.pop("host_label")
    asyncio.run(env.s.store.release_host_label(old))
    asyncio.run(env.s.store.put_tenant(rec))
    assert asyncio.run(env.s.store.get_host_label(old)) is None
    got = env.get(f"/api/tenants/{t['id']}", headers=bearer("A")).json()
    label = got["urls"]["domain"].split(".")[0]
    assert asyncio.run(env.s.store.get_host_label(label)) == t["id"]
    assert env.get("/api/tenants", headers=bearer("A")).json()["tenants"][0]["urls"]["domain"] == got["urls"]["domain"]
    assert env.delete(f"/api/tenants/{t['id']}", headers=bearer("A")).status_code == 200
    assert asyncio.run(env.s.store.get_host_label(label)) is None
