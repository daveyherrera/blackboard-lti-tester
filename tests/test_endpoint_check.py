"""Endpoint check: spec parsing, skip rules, id substitution, classification, secret handling.
All HTTP is mocked with httpx.MockTransport; nothing touches the network."""
import asyncio, json, logging, sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server as s  # noqa: E402

SECRET, KEY = "s3cr3t-value-XYZ", "key-abc-123"
P = "/learn/api/public"

SPEC = {
    "swagger": "2.0",
    "parameters": {"CourseIdParam": {"name": "courseId", "in": "path", "required": True, "type": "string"}},
    "definitions": {"NewThing": {"type": "object", "required": ["title"], "properties": {"title": {"type": "string"}}}},
    "paths": {
        f"{P}/v1/oauth2/token": {"post": {"summary": "Token", "tags": ["auth"]}},
        f"{P}/v3/courses": {
            "get": {"summary": "List courses", "tags": ["courses"], "parameters": [{"name": "limit", "in": "query", "type": "integer"}]},
            "post": {"summary": "Create course", "tags": ["courses"],
                     "parameters": [{"in": "body", "name": "b", "schema": {"$ref": "#/definitions/NewThing"}}]},
        },
        f"{P}/v3/courses/{{courseId}}": {
            "parameters": [{"$ref": "#/parameters/CourseIdParam"}],
            "get": {"summary": "Get course", "tags": ["courses"]},
            "patch": {"summary": "Update course", "tags": ["courses"]},
            "delete": {"summary": "Delete course", "tags": ["courses"]},
        },
        f"{P}/v1/courses/{{courseId}}/copy": {"post": {"summary": "Copy", "tags": ["courses"],
                                                       "parameters": [{"name": "courseId", "in": "path", "required": True}]}},
        f"{P}/v1/announcements": {"post": {"summary": "Create announcement", "tags": ["announcements"],
                                           "parameters": [{"in": "body", "name": "b", "schema": {"type": "object", "properties": {}}}]}},
        f"{P}/v1/terms": {"post": {"summary": "Create term", "tags": ["terms"]}},
        f"{P}/v1/courses/{{courseId}}/messages": {"post": {"summary": "Send", "tags": ["messages"],
                                                          "parameters": [{"name": "courseId", "in": "path", "required": True}]}},
        f"{P}/v1/calendars/items/{{calendarItemType}}/{{calendarItemId}}": {
            "delete": {"summary": "Delete item", "tags": ["calendar"]}},
    },
}


def ops_by_key():
    return {(o["method"], o["path"].replace(P, "")): o for o in s.ec_parse_spec(SPEC)}


# ── spec parsing ──
def test_parse_swagger2_with_refs_and_path_level_params():
    ops = ops_by_key()
    assert len(ops) == 11
    get = ops[("GET", "/v3/courses/{courseId}")]
    assert get["path_params"] == ["courseId"] and get["summary"] == "Get course" and get["tags"] == ["courses"]
    assert ops[("POST", "/v3/courses")]["required_body"] == ["title"]
    assert ops[("GET", "/v3/courses")]["query_params"] == ["limit"]
    assert ops[("POST", "/v1/terms")]["has_body_schema"] is False
    assert ops[("POST", "/v1/announcements")]["required_body"] == []


def test_parse_openapi3_request_body():
    spec = {"openapi": "3.0.0", "paths": {"/x/{id}": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"type": "object", "required": ["a", "b"]}}}}, "parameters": [{"name": "id", "in": "path"}]}}}}
    (op,) = s.ec_parse_spec(spec)
    assert op["required_body"] == ["a", "b"] and op["path_params"] == ["id"]


# ── skip rules ──
def test_write_without_path_param_and_required_body_is_skipped():
    ops = ops_by_key()
    assert "No safe probe" in s.ec_skip_reason(ops[("POST", "/v1/announcements")])   # body schema, nothing required
    assert "No safe probe" in s.ec_skip_reason(ops[("POST", "/v1/terms")])           # no body schema at all


def test_write_without_path_param_but_required_body_is_probed():
    assert s.ec_skip_reason(ops_by_key()[("POST", "/v3/courses")]) is None


def test_write_with_path_params_is_probed_and_get_always_called():
    ops = ops_by_key()
    assert s.ec_skip_reason(ops[("PATCH", "/v3/courses/{courseId}")]) is None
    assert s.ec_skip_reason(ops[("DELETE", "/v3/courses/{courseId}")]) is None
    assert s.ec_skip_reason(ops[("GET", "/v3/courses")]) is None


def test_denylist():
    ops = ops_by_key()
    assert "denylist" in s.ec_skip_reason(ops[("POST", "/v1/courses/{courseId}/copy")])
    assert "denylist" in s.ec_skip_reason(ops[("POST", "/v1/courses/{courseId}/messages")])
    assert "denylist" in s.ec_skip_reason(ops[("POST", "/v1/oauth2/token")])
    for path in ("/v1/uploads", "/v1/utilities/batch", "/v1/x/sync", "/v1/x/{id}/import", "/v1/x/{id}/export"):
        assert "denylist" in s.ec_skip_reason({"method": "PUT", "path": P + path, "path_params": ["id"], "required_body": []})


# ── id substitution ──
def test_get_uses_cached_real_id_and_writes_never_do():
    cache = {"courseId": "_12_1"}
    ops = ops_by_key()
    path, fakes = s.ec_build_path(ops[("GET", "/v3/courses/{courseId}")], cache)
    assert path.endswith("/_12_1") and fakes == []
    for m in ("PATCH", "DELETE"):
        path, fakes = s.ec_build_path(ops[(m, "/v3/courses/{courseId}")], cache)
        assert path.endswith("/_999999999_1") and fakes == ["courseId"]


def test_fake_ids_by_param_kind_and_get_without_cache():
    ops = ops_by_key()
    path, fakes = s.ec_build_path(ops[("DELETE", "/v1/calendars/items/{calendarItemType}/{calendarItemId}")], {"calendarItemId": "_5_1"})
    assert path.endswith("/items/fake-probe-id/_999999999_1")
    path, fakes = s.ec_build_path(ops[("GET", "/v3/courses/{courseId}")], {})
    assert path.endswith("/_999999999_1") and fakes == ["courseId"]


# ── classification ──
def test_classification():
    c = s.ec_classify
    assert c("GET", 200, False) == "allowed" and c("POST", 201, True) == "allowed"
    assert c("GET", 401, False) == "denied" and c("DELETE", 403, True) == "denied"
    for st in (400, 404, 409, 422):
        assert c("PATCH", st, True) == "allowed_probe"
        assert c("GET", st, False) == "unclear"
    for st in (405, 500, 503, 429):
        assert c("GET", st, True) == "unclear"
    assert c("GET", None, False) == "unclear"


# ── full run with mocked HTTP ──
def make_handler(log):
    def handler(req: httpx.Request) -> httpx.Response:
        log.append(req)
        path = req.url.path
        if path.endswith("/oauth2/token"):
            return httpx.Response(200, json={"access_token": "tok-SECRETTOKEN", "expires_in": 3600})
        if req.method == "GET" and path == f"{P}/v3/courses":
            return httpx.Response(200, json={"results": [{"id": "_77_1"}]})
        if req.method == "GET" and path == f"{P}/v3/courses/_77_1":
            return httpx.Response(200, json={"id": "_77_1"})
        if req.method == "PATCH":
            return httpx.Response(403, json={"message": f"Forbidden {SECRET} " + "x" * 200})
        if req.method == "DELETE" and "courses" in path:
            return httpx.Response(404, json={"message": "no such course"})
        if req.method == "POST" and path == f"{P}/v3/courses":
            return httpx.Response(400, json={"message": "title required"})
        return httpx.Response(500)
    return handler


def run_it(spec=SPEC):
    log, run = [], {"state": "idle"}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(make_handler(log))) as client:
            await s.ec_run(run, "community-sandbox.blackboard.com", KEY, SECRET, client, spec=spec, delay=0)
    asyncio.run(go())
    return run, log


def test_full_run_verdicts_ids_and_no_secret_leaks(caplog):
    caplog.set_level(logging.DEBUG)
    run, log = run_it()
    assert run["state"] == "done" and run["done"] == run["total"] == 11
    rows = {(r["method"], r["path"].replace(P, "")): r for r in run["results"]}
    assert rows[("GET", "/v3/courses")]["verdict"] == "allowed"
    assert rows[("GET", "/v3/courses/{courseId}")]["verdict"] == "allowed"          # real id found by the list call
    assert rows[("PATCH", "/v3/courses/{courseId}")]["verdict"] == "denied"
    assert rows[("DELETE", "/v3/courses/{courseId}")]["verdict"] == "allowed_probe"
    assert rows[("POST", "/v3/courses")]["verdict"] == "allowed_probe"
    assert rows[("POST", "/v1/terms")]["verdict"] == "not_checked"
    assert rows[("POST", "/v1/courses/{courseId}/copy")]["verdict"] == "not_checked"
    assert len(rows[("PATCH", "/v3/courses/{courseId}")]["note"]) <= 200
    # never called: skipped operations
    called = {(r.method, r.url.path) for r in log}
    assert ("POST", f"{P}/v1/terms") not in called and ("POST", f"{P}/v1/courses/_999999999_1/copy") not in called
    # every non-GET went to a fake id with body {}
    for r in log:
        if r.method in ("PATCH", "DELETE"):
            assert r.url.path.endswith("/_999999999_1")
        if r.method in ("POST", "PATCH", "DELETE") and not r.url.path.endswith("/oauth2/token"):
            assert json.loads(r.content) == {}
    # the real GET used the discovered id and limit=1
    assert (("GET", f"{P}/v3/courses/_77_1")) in called
    # secret, key and token appear nowhere in the public state or the logs
    blob = json.dumps(run) + caplog.text
    for secret in (SECRET, "tok-SECRETTOKEN"):
        assert secret not in blob
    assert "[hidden]" in rows[("PATCH", "/v3/courses/{courseId}")]["note"]


def test_429_honours_retry_after(monkeypatch):
    sleeps, calls = [], {"n": 0}
    real_sleep = asyncio.sleep

    async def fake_sleep(t):
        sleeps.append(t)
        await real_sleep(0)
    monkeypatch.setattr(s.asyncio, "sleep", fake_sleep)

    def handler(req):
        if req.url.path.endswith("/oauth2/token"):
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
        calls["n"] += 1
        return httpx.Response(429, headers={"Retry-After": "7"}) if calls["n"] == 1 else httpx.Response(200, json={})
    spec = {"swagger": "2.0", "paths": {f"{P}/v1/system/version": {"get": {"summary": "v"}}}}
    run = {}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            await s.ec_run(run, "h.example.com", KEY, SECRET, c, spec=spec, delay=0)
    asyncio.run(go())
    assert 7.0 in sleeps and run["results"][0]["verdict"] == "allowed"


def test_bad_credentials_give_error_without_secret():
    def handler(req):
        return httpx.Response(401, json={"error": f"bad {SECRET}"})
    run = {}

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            await s.ec_run(run, "h.example.com", KEY, SECRET, c, spec=SPEC, delay=0)
    asyncio.run(go())
    assert run["state"] == "error" and SECRET not in json.dumps(run)


# ── routes: dashboard only, secret never returned ──
def test_routes_refuse_non_dashboard_and_hide_secret():
    from fastapi.testclient import TestClient
    # TestClient's client host is "testclient", so it is not a loopback caller: all routes must refuse it.
    c = TestClient(s.app)
    for method, url in (("get", "/api/endpoint-check/status"), ("post", "/api/endpoint-check/start"), ("post", "/api/endpoint-check/stop")):
        r = getattr(c, method)(url, headers={"host": "localhost:8080"})
        assert r.status_code == 403
    # Through CloudFront the request carries X-Forwarded-For: refused even from loopback.
    c2 = TestClient(s.app, client=("127.0.0.1", 5000))
    r = c2.post("/api/endpoint-check/start", headers={"host": "localhost:8080", "x-forwarded-for": "1.2.3.4"},
                json={"key": KEY, "secret": SECRET})
    assert r.status_code == 403 and SECRET not in r.text
    # A bad host from the dashboard is a plain 400 that does not echo the secret.
    r = c2.post("/api/endpoint-check/start", headers={"host": "localhost:8080"},
                json={"host": "bad host/..", "key": KEY, "secret": SECRET})
    assert r.status_code == 400 and SECRET not in r.text
    r = c2.get("/api/endpoint-check/status", headers={"host": "localhost:8080"})
    assert r.status_code == 200 and SECRET not in r.text
