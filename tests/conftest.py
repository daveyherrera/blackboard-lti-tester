"""Shared helpers: load a private copy of server.py in a chosen mode, so tests never disturb `import server`."""
import importlib.util
import itertools
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
_n = itertools.count()


@pytest.fixture
def load_server(monkeypatch):
    """load_server(mode="hosted", **env) -> a fresh server module (own app, own store)."""
    def _load(mode="hosted", **env):
        monkeypatch.setenv("LTI_MODE", mode)
        if mode == "hosted":
            monkeypatch.setenv("LTI_PUBLIC_BASE_URL", "https://lti.example.test")
            monkeypatch.setenv("COGNITO_ISSUER", "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TEST")
            monkeypatch.setenv("COGNITO_CLIENT_ID", "test-client-id")
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        spec = importlib.util.spec_from_file_location(f"server_under_test_{next(_n)}", ROOT / "server.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    return _load
