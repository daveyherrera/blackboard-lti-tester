# BB LTI Tester: shared and serverless

Status: phases 1-4 and 6 done 2026-12-18. The test stack is live at `lti-test.partners.blackboard.com`.
Production is live at `lti.partners.blackboard.com` (stack `bb-lti-tester-prod`, prod admin Cognito pool
`us-east-1_yIYq45HQm`), and the LTI Tester page is under Tools in the production admin dashboard.
Phase 5 (testing) is skipped for now.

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
| Signing key file in `keys/` | One RSA key per tenant, kept in the DynamoDB table; published at `/t/<id>/jwks` |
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

- **Management page in the admin site:** the LTI Tester page (Tools > LTI Tester, route
  `/lti-tester`). You register your app, copy your URLs, and read your launches and logs there.
  This uses the admin sign-in and headers as they are. Built in phase 4.
- **Launch endpoints on their own host:** `lti.partners.blackboard.com` (test:
  `lti-test.partners.blackboard.com`). This host serves the OIDC login, redirect, JWKS and
  tool pages, with framing allowed. It holds no admin tokens.

## Who gets in

Invited admin-dashboard users with a new "LTI tester" access flag, set in the existing
Access dialog (super admins only). The flag is the Cognito group `lti_tester`. A colleague who
only needs the tester gets an invite with that flag and nothing else. The management routes
accept the `lti_tester` or `super_admin` group and answer 403 otherwise. The ID token goes in
the `X-Admin-Authorization` header, because CloudFront does not forward `Authorization`.
Revoking the group takes effect when the ID token expires (up to 60 minutes). This changes the
production admin dashboard, so it has an entry in `docs/plans/production-migration.md` in the
platform repo.

## Per-person URLs

Each tenant gets a random, opaque id (never a name or email). URLs to paste into the
Developer Portal:

| Field | Value |
|---|---|
| Login Initiation URL | `https://lti.partners.blackboard.com/t/<id>/oidc-login` |
| Tool Redirect URL(s) | `https://lti.partners.blackboard.com/t/<id>/redirect`, `https://lti.partners.blackboard.com/t/<id>/launch` |
| Tool JWKS URL | `https://lti.partners.blackboard.com/t/<id>/jwks` (each app has its own RSA key) |
| Target Link URI | `https://lti.partners.blackboard.com/t/<id>/launch` |

The `/launch` redirect URL is listed because Blackboard LMS rejects deep-linked items whose
URL is not among the Tool Redirect URLs (and reports it as a deleted placement).

The tenant record holds: owner (Cognito user), client ID (Application ID; optional, a tenant without it is a draft), host label and its own hostname `<label>.lti.partners.blackboard.com` (one tool per domain in Blackboard LMS; on test only, commit after 7593171), allowed
deployment IDs, and the accepted issuers. Both `https://blackboard.com` and
`https://developer.blackboard.com` are accepted by default, because SaaS 4001.9.0 sends the
second one.

## AWS pieces

One SAM stack, `bb-lti-tester`, apart from the registration platform so the two deploy
separately. Account 874972061024, us-east-1.

- **Lambda (Python 3.12, arm64):** the FastAPI app, with a Function URL (auth NONE; the origin
  header below is its only guard) and reserved concurrency 10.
- **Routes**, two groups:
  - public: `/t/{id}/oidc-login`, `/t/{id}/redirect`, `/t/{id}/launch`, `/t/{id}/jwks`, and the
    launch-token routes the tool page calls.
  - management: tenant setup, launch and log reads. The app checks the ID token in code (no
    API Gateway authorizer): `cognito:groups` must hold `lti_tester` or `super_admin`.
- **Origin check:** CloudFront sends `X-Origin-Verify` to the Function URL. The value is created
  in SSM at `/bb-lti-tester/<env>/origin-secret` by `aws/serverless.sh init-secrets`. A
  CloudFront viewer-request function sets `X-Viewer-IP` from the real connection and drops
  spoofed `X-Origin-Verify` and `CloudFront-Viewer-Address` headers. The rate limit reads that
  address.
- **DynamoDB**, one on-demand table with TTL, point-in-time recovery and deletion protection.
  The table is kept when the stack is deleted. Item types:
  - `TENANT#<id>`: kept.
  - `STATE#<nonce>`: 10 minutes.
  - `LAUNCH#<id>#<time>`: 24 hours.
  - `EXCH#<id>#<time>`: 24 hours, with large bodies cut off (400 KB item limit).
  - `TOKEN#<id>#<scope>`: until the AGS token expires.
  - `RATE#<ip>#<minute>`: 2 minutes.
- **Signing keys:** one RSA key per tenant, stored as `TENANT#<id>` in the table. No key file
  and no signing-key secret.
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

   Done 2026-12-18 (commit c88b0a4). Each tenant has its own RSA key and its own JWKS. The
   endpoint check is left out of the hosted build. Five apps per person (`MAX_TENANTS_PER_OWNER`).
3. **Stack.** SAM template, Lambda adapter, table, secret, CloudFront and cert, deployed to
   test (`lti-test.partners.blackboard.com`).

   Done 2026-12-18 (commits ddc4445, aa20ecc, a83c7f2). The stack is `bb-lti-tester-test`, deployed
   with `aws/serverless.sh`. The origin secret is in SSM and the signing keys are in the table, so
   there is no HTTP API and no Parameter Store key. The viewer-request function (a83c7f2) makes the
   rate limit per real client address, so a forged header cannot dodge it. Prod needed the prod Cognito pool id and
   client id (`COGNITO_ISSUER`, `COGNITO_CLIENT_ID`). Prod was deployed 2026-12-18 (phase 6). On test only so far: draft apps
   (name only, commit 30ac134); production needs a rebuild and deploy of the tester (`build prod`, `deploy prod`).
4. **Admin page.** `lti-tester` page and the "LTI tester" access flag, on
   admin-test.partners.blackboard.com first.

   Done 2026-12-18 on test only (platform commits 7720c18, 217f612, e871279, 218f1bc; tester
   commits 5a61731, 35e4d10). The management routes check the `lti_tester` or `super_admin` group
   (5a61731). The admin API refuses any caller with no super admin and no service group (218f1bc),
   so users with neither now get 403. In production since 2026-12-18. See the platform's migration plan.
5. **Test.** Two tenants with two Developer Portal apps against
   community-sandbox.blackboard.com: launch, deep linking (iframe and new window), AGS,
   roster CSV, and tenant isolation. Davey does the Blackboard LMS GUI steps. Security
   review and a Dr Malito pass on tenant isolation.
6. **Production.** Deploy, add the migration plan entry, update the README, then delete the
   EC2 stack.

   Done 2026-12-18. Stack `bb-lti-tester-prod` at `https://lti.partners.blackboard.com`, prod admin
   Cognito pool `us-east-1_yIYq45HQm`. The migration plan entry is in the platform repo ("The admin
   dashboard" section). Remaining: grant the `lti_tester` flag to the first users (super admin, Access
   dialog); the live test in phase 5 (skipped to go to production); delete the old EC2 stack
   `bb-lti-tester` (stopped, not deleted yet) after Davey's go.

## Notes for the DynamoDB store (phase 3)

From the phase 1 security review. The store now uses DynamoDB (`store_dynamo.py`), and the
client address and signing key points are done in phases 2-3:

- `pop_state`: use DeleteItem with ReturnValues=ALL_OLD, and check expiry in code. DynamoDB TTL deletes can lag up to 48 hours.
- `rate_hit`: use a per-window counter with UpdateItem ADD and a condition count < limit. The in-memory sliding window has no direct equivalent. Namespace keys (e.g. `oidc:<ip>`).
- `nonce_add_if_absent`: use PutItem with attribute_not_exists. Never prune by scanning. LTI 1.1 is removed in the hosted build, so this may go.
- `get_launch` returns a live dict locally. A remote store returns a copy. Any change to a launch must go through `update_launch`.
- `/api/status` counts launches and exchanges with full lists. Add count methods so it is not a Scan per call.
- Secrets at rest: AGS tokens and raw id_tokens sit in the table, and so do the tenant signing keys. The template sets no KMS key, so the table uses DynamoDB's default encryption.
- The in-process `config` copy goes stale across Lambda instances after a save. Phase 2 reads tenant config from the store per request, with at most a short cache.
- Done: behind CloudFront, the client address comes from `X-Viewer-IP` (set by the viewer-request function), not from `request.client.host`.
- Item size: a launch with a large id_token or a big exchange body can hit the 400 KB limit. Cut bodies off.

## Decisions needed

Decided: launch endpoints on `lti.partners.blackboard.com` (Davey, 2026-12-18).

1. **Endpoint check:** decided: dropped from the hosted build (phase 2). It can come back later
   as a background job. It runs whoever's REST key against shared production sites, and runs
   past the API's 29-second limit.
2. **Retention:** 24 hours for launches and logs, or longer. Still open.

## Known low risks (phases 1-4, 2026-12-18)

- **Five-app cap is not atomic.** Two registrations at the same moment can create a sixth app.
- **A junk id_token can still write launches.** Someone with a real login state can post a junk
  id_token and write launches, limited to 30 a minute per client address.
- **CSP needs `'unsafe-inline'` on the tester.** Its current pages need it. Remove it when the
  pages move to external scripts.
- **The origin secret sits in the Lambda environment.** Anyone who can read the function's
  configuration can read it.
- **No WAF.** Left out for cost.
- **Group revocation waits for token expiry.** Removing `lti_tester` takes effect when the ID
  token expires, up to 60 minutes.

Carried from phase 1, local mode, still open:

- `/api/config` sets the in-process config before the save succeeds.
- `save_config` creates a new settings.json at the default umask before chmod 600.
- Expired states count toward the 500-state cap until cleanup.
