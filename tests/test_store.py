"""LocalStore: single-use states, TTLs, rate limit, nonces, exchange cap, config round-trip."""
import asyncio, json, os, sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import store as st  # noqa: E402


def run(c):
    return asyncio.run(c)


def test_pop_state_is_single_use(tmp_path):
    s = st.LocalStore(tmp_path / "s.json")
    run(s.put_state("t", "a", {"nonce": "n"}))
    assert run(s.pop_state("t", "a")) == {"nonce": "n"}
    assert run(s.pop_state("t", "a")) is None


def test_pop_state_respects_ttl(tmp_path):
    s = st.LocalStore(tmp_path / "s.json")
    run(s.put_state("t", "a", {"x": 1}, ttl=-1))
    assert run(s.pop_state("t", "a")) is None
    assert run(s.count_states()) == 0


def test_rate_hit_allows_30_refuses_31st(tmp_path):
    s = st.LocalStore(tmp_path / "s.json")
    assert all(run(s.rate_hit("ip", 30, 60)) for _ in range(30))
    assert run(s.rate_hit("ip", 30, 60)) is False
    assert run(s.rate_hit("other", 30, 60)) is True


def test_rate_hit_window_expires(tmp_path):
    s = st.LocalStore(tmp_path / "s.json")
    assert run(s.rate_hit("ip", 1, 0.05)) is True
    assert run(s.rate_hit("ip", 1, 0.05)) is False
    import time; time.sleep(0.06)
    assert run(s.rate_hit("ip", 1, 0.05)) is True


def test_nonce_replay_refused(tmp_path):
    s = st.LocalStore(tmp_path / "s.json")
    assert run(s.nonce_add_if_absent("k:n", 600)) is True
    assert run(s.nonce_add_if_absent("k:n", 600)) is False
    assert run(s.nonce_add_if_absent("k:n2", 600)) is True


def test_nonce_expires(tmp_path):
    s = st.LocalStore(tmp_path / "s.json")
    assert run(s.nonce_add_if_absent("k", -1)) is True
    assert run(s.nonce_add_if_absent("k", 600)) is True


def test_exchanges_newest_first_and_capped(tmp_path):
    s = st.LocalStore(tmp_path / "s.json")
    for i in range(st.MAX_EXCHANGES + 5):
        run(s.add_exchange("t", {"id": str(i)}))
    ex = run(s.list_exchanges("t"))
    assert len(ex) == st.MAX_EXCHANGES
    assert ex[0]["id"] == str(st.MAX_EXCHANGES + 4)
    assert run(s.get_exchange("t", ex[0]["id"])) is ex[0]
    assert run(s.get_exchange("t", "0")) is None  # oldest fell off
    run(s.clear_exchanges("t"))
    assert run(s.list_exchanges("t")) == []


def test_launches_order_cap_update(tmp_path):
    s = st.LocalStore(tmp_path / "s.json")
    for i in range(st.MAX_LAUNCHES + 2):
        run(s.add_launch("t", {"id": str(i)}))
    ls = run(s.list_launches("t"))
    assert len(ls) == st.MAX_LAUNCHES and ls[0]["id"] == str(st.MAX_LAUNCHES + 1)
    assert run(s.update_launch("5", {"valid": False}))["valid"] is False
    assert run(s.get_launch("5"))["valid"] is False
    assert run(s.update_launch("nope", {})) is None
    run(s.clear_launches("t"))
    assert run(s.list_launches("t")) == []


def test_tokens_round_trip(tmp_path):
    s = st.LocalStore(tmp_path / "s.json")
    assert run(s.get_token("t", "a b")) is None
    run(s.put_token("t", "a b", {"access_token": "t", "expires_at": 1}))
    assert run(s.get_token("t", "a b"))["access_token"] == "t"


def test_config_round_trip_temp_file(tmp_path):
    f = tmp_path / "settings.json"
    s = st.LocalStore(f)
    assert run(s.get_config()) == {}
    run(s.save_config({"client_id": "abc"}))
    assert json.loads(f.read_text()) == {"client_id": "abc"}
    assert oct(os.stat(f).st_mode & 0o777) == "0o600"
    assert run(st.LocalStore(f).get_config()) == {"client_id": "abc"}
    f.write_text("not json")
    assert run(s.get_config()) == {}


def test_make_store(monkeypatch):
    monkeypatch.delenv("LTI_STORE", raising=False)
    assert isinstance(st.make_store(), st.LocalStore)
    monkeypatch.setenv("LTI_STORE", "bogus")
    with pytest.raises(RuntimeError, match="bogus"):
        st.make_store()
