"""
Who is calling a management route.

Local mode: a request that passes the dashboard check (loopback client, localhost Host, our own
Origin) is the principal `local`. Anything else has no principal.

Hosted mode: `Authorization: Bearer <Cognito ID token>`, verified here against the user pool's
JWKS. The principal is the token's `sub`. The loopback/dashboard check is never consulted: behind
Lambda every request arrives from 127.0.0.1.

server.py puts `mode` and `dashboard_check` on `app.state`, so several app instances (tests) can
live in one process.
"""
from __future__ import annotations

import os
import time
from typing import Optional

import httpx
import jwt
from fastapi import HTTPException, Request
from jwt import PyJWK
from jwt.exceptions import PyJWTError

LEEWAY = 30                      # seconds of clock skew allowed on exp / iat
JWKS_TTL = 3600                  # seconds a fetched JWKS is reused
JWKS_FORCE_MIN_INTERVAL = 60     # an unknown kid triggers a refetch at most once per minute

JWKS_FAIL_BACKOFF = 30           # after a failed fetch, no new fetch for this many seconds

# issuer -> {"keys": list|None, "fetched_at": float, "last_forced": float}
_jwks_cache: dict[str, dict] = {}


async def _fetch_jwks(url: str) -> list[dict]:
    """Download the pool's JWKS. Tests replace this."""
    async with httpx.AsyncClient(timeout=10.0) as client:
        r = await client.get(url)
        r.raise_for_status()
        return r.json().get("keys", [])


async def _signing_key(issuer: str, kid: Optional[str]) -> Optional[dict]:
    entry = _jwks_cache.setdefault(issuer, {"keys": None, "fetched_at": 0.0, "last_forced": 0.0})
    now = time.time()
    url = issuer.rstrip("/") + "/.well-known/jwks.json"

    async def refresh() -> None:
        try:
            entry["keys"] = await _fetch_jwks(url)
            entry["fetched_at"] = time.time()
        except Exception:
            entry["failed_at"] = time.time()   # keep whatever we had, and do not retry for a while

    backing_off = now - entry.get("failed_at", 0.0) < JWKS_FAIL_BACKOFF
    if (entry["keys"] is None or now - entry["fetched_at"] >= JWKS_TTL) and not backing_off:
        await refresh()
    key = next((k for k in entry["keys"] or [] if k.get("kid") == kid), None)
    backing_off = time.time() - entry.get("failed_at", 0.0) < JWKS_FAIL_BACKOFF
    if key is None and now - entry["last_forced"] >= JWKS_FORCE_MIN_INTERVAL and not backing_off:
        entry["last_forced"] = now   # a forged kid cannot make us refetch more than once a minute
        await refresh()
        key = next((k for k in entry["keys"] or [] if k.get("kid") == kid), None)
    return key


async def verify_cognito_id_token(token: str) -> Optional[dict]:
    """Claims of a valid Cognito ID token for our app client, else None."""
    issuer = os.environ.get("COGNITO_ISSUER", "").strip()
    client_id = os.environ.get("COGNITO_CLIENT_ID", "").strip()
    if not issuer or not client_id or not token:
        return None
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256":     # never taken from the token: no none, no HS256
            return None
        jwk = await _signing_key(issuer, header.get("kid"))
        if jwk is None:
            return None
        claims = jwt.decode(
            token,
            PyJWK.from_dict(jwk).key,
            algorithms=["RS256"],
            audience=client_id,
            issuer=issuer,
            leeway=LEEWAY,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except (PyJWTError, ValueError, KeyError):
        return None
    if claims.get("token_use") != "id":
        return None
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        return None
    if not isinstance(claims.get("email"), str) or not claims["email"]:
        return None
    return claims


TESTER_GROUPS = ("lti_tester", "super_admin")


async def has_tester_access(principal_claims: dict) -> bool:
    """True only when the verified ID token's `cognito:groups` is a list holding lti_tester or super_admin.
    Anything else (no claim, a string, other groups such as `service:foo`) is False."""
    groups = principal_claims.get("cognito:groups")
    return isinstance(groups, list) and any(isinstance(g, str) and g in TESTER_GROUPS for g in groups)


async def get_principal(request: Request) -> Optional[str]:
    """The caller's principal id, or None (the route answers 401).
    A valid token without tester access raises 403."""
    state = request.app.state
    if getattr(state, "mode", "local") != "hosted":
        check = getattr(state, "dashboard_check", None)
        return "local" if check is not None and check(request) else None
    # X-Admin-Authorization first: CloudFront does not reliably forward Authorization to the origin,
    # so the admin page sends the token in this header. Plain Authorization still works (API clients, tests).
    header = request.headers.get("x-admin-authorization") or request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer":
        return None
    claims = await verify_cognito_id_token(token.strip())
    if claims is None:
        return None
    if not await has_tester_access(claims):
        raise HTTPException(status_code=403, detail="LTI tester access is not enabled for your account")
    request.state.principal_claims = claims   # email is for display only
    return claims["sub"]
