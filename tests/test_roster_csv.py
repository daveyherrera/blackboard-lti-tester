"""POST /api/nrps/roster.csv: token auth via form field, attachment headers, size limit, formula escaping."""
import asyncio, hashlib, sys, time
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server as s  # noqa: E402

TOKEN = "tok-abc-123"
ROLE = "http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor"
CTX = "https://purl.imsglobal.org/spec/lti/claim/context"
ROLES = "https://purl.imsglobal.org/spec/lti/claim/roles"


def _launch(roles=(ROLE,), expires=None):
    return {
        "id": "L1", "version": "1.3", "valid": True,
        "token_hash": hashlib.sha256(TOKEN.encode()).hexdigest(),
        "token_expires_at": expires if expires is not None else time.time() + 600,
        "payload": {CTX: {"id": "ctx-1", "label": "BIO 101/a b"}, ROLES: list(roles)},
    }


def _post(csv_text="a,b\r\n", token=TOKEN, launch_id="L1", launch=None):
    asyncio.run(s.store.clear_launches("local"))
    asyncio.run(s.store.add_launch("local", launch or _launch()))
    c = TestClient(s.app)
    data = {"launch_id": launch_id, "csv": csv_text}
    if token is not None:
        data["launch_token"] = token
    return c.post("/api/nrps/roster.csv", data=data)


def test_missing_or_wrong_token_is_403():
    assert _post(token=None).status_code == 403
    assert _post(token="nope").status_code == 403
    assert _post(launch_id="other").status_code == 403


def test_expired_token_is_403():
    assert _post(launch=_launch(expires=time.time() - 1)).status_code == 403


def test_non_privileged_is_403():
    assert _post(launch=_launch(roles=("http://purl.imsglobal.org/vocab/lis/v2/membership#Learner",))).status_code == 403


def test_valid_token_downloads_csv():
    r = _post('"Name"\r\n"Ann"\r\n')
    assert r.status_code == 200
    cd = r.headers["content-disposition"]
    assert cd.startswith("attachment;") and cd.endswith('.csv"')
    assert "roster-BIO_101_a_b-" in cd
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.content.startswith(b"\xef\xbb\xbf")


def test_size_limit_413():
    assert _post("x" * (s.ROSTER_CSV_MAX_BYTES + 1)).status_code == 413


def test_formula_prefix_server_side():
    out = s.neutralize_csv_formulas('"=1+1","+x","-y","@z","ok","\'=already"\r\n')
    assert out == '"\'=1+1","\'+x","\'-y","\'@z","ok","\'=already"\r\n'
    r = _post('"=cmd"\r\n')
    assert "'=cmd" in r.content.decode("utf-8-sig")
