"""
AWS Lambda entry point for the hosted LTI 1.3 tester (CloudFront -> Lambda Function URL).

  1. (Signing keys are per tenant and live in the table; nothing to load at startup.)
  2. Wraps server.app in OriginGuard:
       - refuses (403, empty body) any request without the right X-Origin-Verify (env ORIGIN_VERIFY_SECRET),
         so only our CloudFront distribution can reach the Function URL;
       - takes the client address from CloudFront-Viewer-Address (ip:port), never X-Forwarded-For;
       - removes X-Origin-Verify, so the app never sees the secret.
  3. `handler` is Mangum around that. lifespan="on" runs server.py's startup hook; a failure
     there is an error on every invocation instead of a half-started app.

On Lambda, server.py's periodic cleanup task is created but does nothing useful: DynamoStore.purge() is a
no-op (TTL + in-code expiry do that work).
"""
from __future__ import annotations

import hmac
import os

_ORIGIN_HEADER = b"x-origin-verify"
_VIEWER_HEADER = b"cloudfront-viewer-address"


def parse_viewer_address(value: str) -> tuple[str, int] | None:
    """'203.0.113.9:4711' or '2001:db8::1:4711' -> (ip, port). None if it does not look like one."""
    value = (value or "").strip()
    if not value:
        return None
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdigit() or not host:
        return None
    return host.strip("[]"), int(port)


class OriginGuard:
    """ASGI middleware. Pass-through for lifespan; HTTP requests are checked and rewritten."""

    def __init__(self, app, secret: str):
        if len(secret) < 32:
            raise RuntimeError("ORIGIN_VERIFY_SECRET is missing or too short (min 32 characters)")
        self.app = app
        self.secret = secret.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        supplied = b""
        viewer = None
        kept = []
        for name, value in scope.get("headers", []):
            if name == _ORIGIN_HEADER:
                supplied = value
                continue                      # never reaches the app
            if name == _VIEWER_HEADER:
                viewer = value.decode("latin-1")
            kept.append((name, value))
        if not hmac.compare_digest(supplied, self.secret):
            await send({"type": "http.response.start", "status": 403,
                        "headers": [(b"content-length", b"0")]})
            await send({"type": "http.response.body", "body": b""})
            return
        scope = dict(scope)
        scope["headers"] = kept
        addr = parse_viewer_address(viewer or "")
        if addr:
            scope["client"] = addr
        await self.app(scope, receive, send)


def build_handler():
    from mangum import Mangum
    import server
    guarded = OriginGuard(server.app, os.environ.get("ORIGIN_VERIFY_SECRET", ""))
    return Mangum(guarded, lifespan="on")


# Only on Lambda: unit tests import this module for OriginGuard without needing SSM or mangum.
if os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
    handler = build_handler()
