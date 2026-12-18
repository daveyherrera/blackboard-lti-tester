# BB LTI Tester

A local LTI 1.3 tool tester for Blackboard Learn. Receives and inspects LTI launch JWTs from Blackboard via a browser-based dashboard — no code changes needed between launches.

## What it does

- Completes the full LTI 1.3 OIDC login flow (GET `/oidc-login` → redirect to Blackboard → POST `/redirect`)
- Validates the signed JWT from Blackboard using their published JWKS
- Displays decoded claims in a structured inspector: user info, roles, context, resource link, AGS/NRPS services, and Blackboard-specific extensions
- Shows your ngrok public URL for registering in the Developer Portal
- Exposes your tool's own JWKS endpoint at `/jwks` (for Deep Linking response signing)

## Security model

- **In local mode the dashboard is local only.** The management API (`/api/...`, except the LTI endpoints) answers only a direct loopback client, with no proxy or ngrok forwarding headers, and a `Host` of `localhost` or `127.0.0.1`. Open the dashboard at **`http://localhost:8080`**. A dashboard served from elsewhere (GitHub Pages is an allowed browser origin) can still call the API, but only from the same machine, on `localhost:8080`.
- **Launch tokens travel in the URL fragment.** After a launch the tester redirects to `/static/tool.html?launch=<id>#t=<token>`. A fragment never reaches server logs, Referer headers or ngrok. The server keeps only a SHA-256 hash of the token. A token is valid for **2 hours**. Callers other than the local dashboard send it as the `X-Launch-Token` header.
- **Instructor-only routes check context roles only.** Institution and system roles never count. A route that needs an instructor accepts `Instructor`, `Administrator` or `TeachingAssistant` from the course context (1.3 membership claims, or the 1.1 `roles` parameter). The local dashboard is exempt.
- **The Application ID is required for 1.3 launches.** Set **Client ID** (the Application ID from the Developer Portal) in Settings. Without it, every 1.3 launch fails validation with "Application ID (client_id) is not configured in Settings".
- **Service URLs come only from launch claims.** The AGS line item and line item lists come from the launch's AGS claim. A requested line item must be the claim's own `lineitem`, its `lineitems` URL, or one direct child of `lineitems`. The NRPS memberships URL comes from the NRPS claim, and follow-up pages must stay on its origin. Anything else answers 403 or 400.
- **`/oidc-login` is rate limited.** 30 requests per minute per client address. The 31st answers `429`. The alias `/login` is limited the same way.

## Prerequisites

- Python 3.8+
- [ngrok](https://ngrok.com/download) (required for real Blackboard launches — Blackboard needs a public HTTPS URL)
  ```
  brew install ngrok/ngrok/ngrok
  ngrok config add-authtoken <your-token>
  ```

## Quick Start

```bash
git clone <your-repo-url> bb-lti-tester
cd bb-lti-tester
chmod +x start.sh stop.sh
./start.sh
```

The script will:
1. Create a Python virtual environment and install dependencies
2. Generate RSA keys in `keys/` (auto, first run only)
3. Start the FastAPI server on port 8080
4. Start an ngrok tunnel (if ngrok is installed)
5. Open `http://localhost:8080` in your browser

## 5-Step Setup

### Step 1 — Start the tool
Run `./start.sh`. Note the ngrok URL printed in the terminal (e.g. `https://abc123.ngrok-free.app`).

### Step 2 — Register in the Blackboard Developer Portal
Go to [developer.blackboard.com](https://developer.blackboard.com) → My Apps → Create App.

| Field | Value |
|-------|-------|
| OIDC Login Initiation URL | `https://<ngrok-url>/oidc-login` |
| OIDC Redirect URL(s) | `https://<ngrok-url>/redirect` |
| JWKS URL | `https://<ngrok-url>/jwks` |

After saving, copy your **Client ID**.

### Step 3 — Configure this tool
Open the dashboard → Settings. Enter:
- **Client ID** (the Application ID) — from the Developer Portal. Required for 1.3 launches
- **OIDC Auth URL** — `https://developer.blackboard.com/api/v1/gateway/oidcauth`
- **Blackboard JWKS URL** — `https://developer.blackboard.com/api/v1/management/applications/keys`

Click **Save Configuration**.

### Step 4 — Register in Blackboard Learn
In your Learn instance: **System Admin → LTI Tool Providers → Register LTI 1.3 Tool**. Enter your Client ID and approve the tool to get a **Deployment ID**.

### Step 5 — Place and launch the tool
In a course: **Edit content area → Build Content → LTI Tool**. Select your tool, submit, then click the link. The launch will appear on the Launches page.

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Redirects to dashboard |
| `/oidc-login` | GET | LTI OIDC login initiation — Blackboard calls this first |
| `/redirect` | POST | LTI redirect endpoint — receives the signed JWT |
| `/lti11/launch` (`/lti11`) | POST | LTI 1.1 launch endpoint (OAuth 1.0a) |
| `/jwks` | GET | This tool's public key (for Deep Linking response verification) |
| `/api/status` | GET | Server status, ngrok URL, config completeness |
| `/api/launches` | GET | List of received launches (no raw token) |
| `/api/launches/{id}` | GET | Full launch detail including raw JWT |
| `/api/launches` | DELETE | Clear all launches |
| `/api/config` | GET | Current configuration |
| `/api/config` | POST | Save configuration |
| `/api/ngrok` | GET | Current ngrok public URL |

## Hosted mode (shared, on AWS)

A shared copy of the tester runs on AWS. Staff with the LTI tester access can register up to five
Developer Portal apps (LTI 1.3 only) and get their own URLs for each one. Launches, line items and
logs are visible only to the app's owner. Nothing runs on your laptop, and there is no ngrok.

Start by giving the app a name only. Its URLs appear at once. The app is a draft until you add its Application ID,
and the hosted tester refuses launches for a draft with 400. Copy the URLs into the Developer Portal in two groups,
with `<label>` the app's host label from the LTI Tester page. Each app has its own hostname, because Blackboard LMS
allows one tool per domain and refuses the shared host. The LTI Tester page shows Domain(s) first, so set it before the URLs.

Domain(s): `<label>.lti-test.partners.blackboard.com`

For the LTI tool:

| Field | Value (test) |
|---|---|
| Login Initiation URL | `https://<label>.lti-test.partners.blackboard.com/oidc-login` |
| Tool Redirect URLs | `https://<label>.lti-test.partners.blackboard.com/redirect, https://<label>.lti-test.partners.blackboard.com/launch` (one comma-separated line) |
| Tool JWKS URL | `https://<label>.lti-test.partners.blackboard.com/jwks` |

For the placements:

| Field | Value (test) |
|---|---|
| Target Link URI | `https://<label>.lti-test.partners.blackboard.com/launch` (also used for Deep Linking) |

Then create the placements in the Developer Portal as before, synchronise them, and only then add the Application ID
(and the Deployment ID, if you have one) on the LTI Tester page. The Application ID can be changed later, but not cleared.

Production uses `<label>.lti.partners.blackboard.com` in place of `<label>.lti-test.partners.blackboard.com`, with the
same paths. The `/launch` redirect URL is needed for deep linking. The old path URLs (`/t/<id>/...` on the base host)
still work, but the base host cannot be a tool domain.

Apps registered on the shared host before this change must be updated in the Developer Portal: Domain(s) set to
`<label>.<base>` and the new URLs, then press Check again in the hub. This needs the Community Bridge B2 version 0.7.8
installed on the site. Until then the hub refuses the new domain.

The create-tenant API, `POST /api/tenants`, takes `client_id` (the Application ID) as optional. Without it the app is a draft.

The LTI Tester page is in the admin dashboard at `admin.partners.blackboard.com` under **Tools > LTI Tester**. The Tools item is at the end of the menu. The test dashboard is `admin-test.partners.blackboard.com`. Who gets in:

- Users in the Cognito group `lti_tester`, or in `super_admin`. A super admin sets the flag in the
  dashboard's **Access** dialog.
- Requests send the ID token in the `X-Admin-Authorization` header, because CloudFront does not forward `Authorization`.
- Removing the flag takes effect when the ID token expires, up to 60 minutes later.

Deploy from the repository root, on macOS, with the AWS CLI and SAM CLI installed. No Docker is needed.
Run the commands one at a time, in this order:

```bash
aws/serverless.sh init-secrets test
```

```bash
aws/serverless.sh build test
```

```bash
aws/serverless.sh deploy test
```

```bash
aws/serverless.sh status test
```

```bash
aws/serverless.sh logs test
```

`delete` asks first. The DynamoDB table and the SSM secret stay. For prod, pass the admin pool's
`COGNITO_ISSUER` and `COGNITO_CLIENT_ID`, then run `deploy prod`. The prod stack is `bb-lti-tester-prod`, deployed
on 2026-12-18 at `lti.partners.blackboard.com` with the production admin pool.

Local mode is unchanged. `./start.sh` with ngrok, `settings.json` and the single local tenant work as
described above.

## LTI 1.1

The tester is also an LTI 1.1 tool provider, so you can register it in Blackboard Learn as a 1.1 tool on the **same domain** as its LTI 1.3 registration and practise the in-place 1.1 to 1.3 migration.

Open **Settings → LTI 1.1** in the tester for the values to enter in Learn (Administrator Panel → LTI Tool Providers → Register Provider Domain):

- **Domain** — your ngrok host
- **Launch URL** — `https://<ngrok-domain>/lti11/launch` (`/lti11` also works)
- **Key** / **Secret** — generated on first start and stored in `settings.json` (`lti11_key`, `lti11_secret`). The secret is masked in the UI and in `GET /api/config`; use **Reveal** or `GET /api/config?reveal=1`.

Launches are verified with OAuth 1.0a HMAC-SHA1 (the signed URL is `PUBLIC_BACKEND_URL` + path, with the request URL as fallback; timestamp within ±300 s; nonces are single-use) and appear on the Launches page tagged **1.1**, with a "signature verified" or "failed: reason" banner. `ContentItemSelectionRequest` launches are recorded but not implemented.

For migration, a 1.3 launch that carries the `lti1p1` claim shows its `oauth_consumer_key`, a valid/invalid check of `oauth_consumer_key_sign` (using the configured 1.1 secret) and the `target_link_uri`. The claim does not carry the old 1.1 `user_id`. The 1.3 `sub` is the Learn user UUID, and it equals the old 1.1 `user_id` only if the 1.1 tool sent UUIDs. Verified live on 2026-12-03 (instructor and Student 2 launches, signature valid). A migrated link's `target_link_uri` is the old `/lti11/launch` URL; the 1.3 flow handles it normally.

## Dependencies

Pinned in `requirements.txt`:

| Package | Version |
|---|---|
| fastapi | 0.116.1 |
| starlette | `>=0.47.2,<0.48` |
| uvicorn[standard] | 0.29.0 |
| PyJWT[crypto] | 2.15.1 |
| cryptography | 44.0.3 |
| httpx | 0.27.0 |
| python-multipart | 0.0.20 |

Python 3.8 or later. `start.sh` installs these into `venv/`.

## Stopping the server

```bash
./stop.sh
```

Or press `Ctrl+C` in the terminal running `start.sh`.

## Files

```
bb-lti-tester/
├── server.py          # FastAPI app — all server logic
├── requirements.txt   # Python dependencies
├── start.sh           # Start server + ngrok
├── stop.sh            # Stop server + ngrok
├── settings.json      # Created on first save (gitignored)
├── keys/              # Auto-generated RSA key pair (gitignored)
└── static/
    └── index.html     # Single-file SPA dashboard
```
