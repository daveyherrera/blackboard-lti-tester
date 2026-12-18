# BB LTI Tester: shared and serverless

Status: phase 1 done 2026-12-18 (store interface, local only). Phases 2-6 not started.

## Goal

Colleagues sign in to admin.partners.blackboard.com, register their own Developer Portal
application (LTI 1.3 only), get their own set of URLs, and test launches against any
Blackboard LMS site. Each person sees only their own launches, line items and logs.

The tool runs only when used: no server to start or stop.

## Why serverless removes the 20-minute timer

Lambda runs only while a request is in flight and costs nothing between requests. "Go live
on the first request, go off when idle" is how it works out of the box. The first request
after a quiet spell takes 1-2 seconds longer (cold start), well inside Blackboard LMS's
launch timeouts. The EC2 stack (`aws/lti-tester.yaml`) and its start/stop script retire.

## What stays and what changes

| Today (one server, one user) | Serverless, shared |
|---|---|
| FastAPI app in `server.py` | Same app, run on Lambda through an adapter (Lambda Web Adapter or Mangum) |
| One config in `settings.json` | One record per person ("tenant") in DynamoDB |
| Pending logins, launches, request log, token cache, rate limiter in memory | DynamoDB items that expire on their own (TTL) |
| Signing key file in `keys/` | SSM Parameter Store (SecureString, free tier); one key for every tenant, published at `/jwks` |
| Dashboard answers only on localhost | Page in the admin dashboard, behind its Cognito sign-in |
| ngrok public URL | Fixed HTTPS host behind CloudFront |
| LTI 1.1 routes | Removed in the hosted build |
| Endpoint check (REST, 2-legged) | Left out of phase 1, see decisions |

Unchanged: JWT validation, deep linking (with the new-window option), AGS line items and
scores, NRPS roster and the roster CSV route, the launch token in the URL fragment,
service URLs taken only from launch claims, and the instructor-only checks.

Local mode stays: `./start.sh` with ngrok keeps working by keeping an in-memory store
behind the same interface.

## How it fits the admin site

What the admin site already has, read from `~/bb-registration-platform/template.yaml`:

- **Sign-in:** Cognito pool `bb-registration-dashboard-users`, invite only
  (`AllowAdminCreateUserOnly`). Access is per user: super admin, or a list of services.
- **Hosting:** S3 + CloudFront, with a strict headers policy: `frame-ancestors 'none'` and
  `X-Frame-Options: DENY`.
- **API calls:** the CSP already allows `https://*.execute-api.us-east-1.amazonaws.com`.

The framing rule matters. Blackboard LMS opens tools inside an iframe, so the launch pages
cannot be served with the admin site's headers. Opening framing on the admin origin would
expose the admin panel to clickjacking, and tool pages would share an origin with it.

Decided (Davey, 2026-12-18):

- **Management page in the admin site:** `admin.partners.blackboard.com/lti-tester`. You
  register your app, copy your URLs, and read your launches and logs there. This uses the
  admin sign-in and headers as they are.
- **Launch endpoints on their own host:** `lti.partners.blackboard.com` (test:
  `lti-test.partners.blackboard.com`). This host serves the OIDC login, redirect, JWKS and
  tool pages, with framing allowed. It holds no admin tokens.

## Who gets in

Invited admin-dashboard users with a new "LTI tester" access flag, set in the existing
Access dialog. A colleague who only needs the tester gets an invite with that flag and
nothing else. This changes the production admin dashboard, so it gets an entry in
`docs/plans/production-migration.md` in the platform repo.

## Per-person URLs

Each tenant gets a random, opaque id (never a name or email). URLs to paste into the
Developer Portal:

| Field | Value |
|---|---|
| Login Initiation URL | `https://lti.partners.blackboard.com/t/<id>/oidc-login` |
| Tool Redirect URL(s) | `https://lti.partners.blackboard.com/t/<id>/redirect`, `https://lti.partners.blackboard.com/t/<id>/launch` |
| Tool JWKS URL | `https://lti.partners.blackboard.com/jwks` |
| Target Link URI | `https://lti.partners.blackboard.com/t/<id>/launch` |

The `/launch` redirect URL is listed because Blackboard LMS rejects deep-linked items whose
URL is not among the Tool Redirect URLs (and reports it as a deleted placement).

The tenant record holds: owner (Cognito user), client ID (Application Key), allowed
deployment IDs, and the accepted issuers. Both `https://blackboard.com` and
`https://developer.blackboard.com` are accepted by default, because SaaS 4001.9.0 sends the
second one.

## AWS pieces

One SAM stack, `bb-lti-tester`, apart from the registration platform so the two deploy
separately. Account 874972061024, us-east-1.

- **Lambda (Python 3.12, arm64):** the FastAPI app.
- **API Gateway HTTP API**, with two route groups:
  - public: `/t/{id}/oidc-login`, `/t/{id}/redirect`, `/t/{id}/launch`, `/jwks`, and the
    launch-token routes the tool page calls.
  - management: tenant setup, launch and log reads. These use a JWT authorizer on the admin
    Cognito pool, plus a check for the "LTI tester" flag.
- **DynamoDB**, one on-demand table with TTL:
  - `TENANT#<id>`: kept.
  - `STATE#<nonce>`: 10 minutes.
  - `LAUNCH#<id>#<time>`: 24 hours.
  - `EXCH#<id>#<time>`: 24 hours, with large bodies cut off (400 KB item limit).
  - `TOKEN#<id>#<scope>`: until the AGS token expires.
  - `RATE#<ip>#<minute>`: 2 minutes.
- **SSM Parameter Store (SecureString):** the RSA signing key. Free standard tier, default `aws/ssm` key.
- **CloudFront + ACM** for `lti(-test).partners.blackboard.com` (Route 53 zone
  partners.blackboard.com). Its own headers policy allows framing from Blackboard LMS hosts.
- **Admin dashboard:** a new `lti-tester.html`/`.js` page following the existing CSP rules
  (no inline scripts).

Rough cost at team usage (estimate, list prices, us-east-1): under $1 a month. Lambda,
HTTP API and DynamoDB on-demand cost cents at a few thousand requests; CloudFront stays in
its always-free allowance; ACM and the existing Route 53 zone add nothing. Logs are the
main line item, so log retention is set to 14 days. A throttle on the HTTP API stage caps
the worst case if someone hammers the public launch routes. The EC2 stack and its two
CloudFront distributions are deleted at the end.

## Phases

1. **Store interface.** Move all in-memory state and `settings.json` behind one store, with
   memory and DynamoDB versions. Tests keep passing locally.

   Done 2026-12-18. `store.py` holds a `Store` interface (async) and `LocalStore` (memory + settings.json), picked by env `LTI_STORE` (default `local`). server.py keeps no state globals except an in-process `config` copy and per-process caches (Blackboard JWKS cache, tool keys, endpoint-check run). 30 tests pass (11 new in tests/test_store.py). One behaviour change: an OIDC state now expires at 300 s when it is used, not only when the 60 s cleanup runs.

2. **Tenants.** Add `/t/{id}/...` routes, tenant config, owner checks on every management
   route, and a hosted mode that drops LTI 1.1, ngrok and the endpoint check.
3. **Stack.** SAM template, Lambda adapter, table, secret, HTTP API, CloudFront and cert,
   deployed to test (`lti-test.partners.blackboard.com`).
4. **Admin page.** `lti-tester` page and the "LTI tester" access flag, on
   admin-test.partners.blackboard.com first.
5. **Test.** Two tenants with two Developer Portal apps against
   community-sandbox.blackboard.com: launch, deep linking (iframe and new window), AGS,
   roster CSV, and tenant isolation. Davey does the Blackboard LMS GUI steps. Security
   review and a Dr Malito pass on tenant isolation.
6. **Production.** Deploy, add the migration plan entry, update the README, then delete the
   EC2 stack.

## Notes for the DynamoDB store (phase 3)

From the phase 1 security review:

- `pop_state`: use DeleteItem with ReturnValues=ALL_OLD, and check expiry in code. DynamoDB TTL deletes can lag up to 48 hours.
- `rate_hit`: use a per-window counter with UpdateItem ADD and a condition count < limit. The in-memory sliding window has no direct equivalent. Namespace keys (e.g. `oidc:<ip>`).
- `nonce_add_if_absent`: use PutItem with attribute_not_exists. Never prune by scanning. LTI 1.1 is removed in the hosted build, so this may go.
- `get_launch` returns a live dict locally. A remote store returns a copy. Any change to a launch must go through `update_launch`.
- `/api/status` counts launches and exchanges with full lists. Add count methods so it is not a Scan per call.
- Secrets at rest: AGS tokens and raw id_tokens would sit in the table. Use table encryption with KMS and keep the signing key in Parameter Store.
- The in-process `config` copy goes stale across Lambda instances after a save. Phase 2 reads tenant config from the store per request, with at most a short cache.
- Behind API Gateway and CloudFront, `request.client.host` is not the caller. Take the client address from the trusted forwarded header, or the rate limit becomes one shared bucket.
- Item size: a launch with a large id_token or a big exchange body can hit the 400 KB limit. Cut bodies off.

## Decisions needed

Decided: launch endpoints on `lti.partners.blackboard.com` (Davey, 2026-12-18).

1. **Endpoint check:** drop it from the hosted build, or keep it later as a background job.
   It runs whoever's REST key against shared production sites, and runs past the API's
   29-second limit.
2. **Retention:** 24 hours for launches and logs, or longer.

## Known low risks (carried from phase 1)

All three predate phase 1.

- `/api/config` sets the in-process config before the save succeeds.
- `save_config` creates a new settings.json at the default umask before chmod 600.
- Expired states count toward the 500-state cap until cleanup.
