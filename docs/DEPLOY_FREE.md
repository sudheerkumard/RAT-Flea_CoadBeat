# Free public deployment guide

This guide hosts RAT Flea CoadBeat with free plans:

| Part | Host | Plan |
| --- | --- | --- |
| API (FastAPI, Docker) | Render | Free web service |
| Database (PostgreSQL) | Neon | Free |
| Console (React static build) | Cloudflare Pages | Free |

Cloudflare Pages hosts only the browser console. The API and the database need their own
hosts. The steps below use two different domains, so the browser calls the API across
origins. CORS and the frontend API base URL are set for this case.

## What you need

- A GitHub account with this repository.
- A Neon account: <https://neon.com>
- A Render account: <https://render.com>
- A Cloudflare account: <https://dash.cloudflare.com>

## Step 1: Create the Neon database

1. In Neon, create a project. Pick the region near your Render region.
2. Open **Connect** and copy the connection string. It looks like:
   `postgresql://user:password@host/dbname?sslmode=require`
3. Change the scheme from `postgresql://` to `postgresql+psycopg://`. The API uses the
   psycopg 3 driver. Keep `?sslmode=require` at the end.
   Example: `postgresql+psycopg://user:password@host/dbname?sslmode=require`
4. Keep this string for Step 2. The API runs `alembic upgrade head` on each start, so the
   tables are created automatically.

pgvector is not used in this build. A standard Neon database is sufficient.

## Step 2: Deploy the API on Render

`render.yaml` in the repository root describes the API service. It uses
`backend/Dockerfile` with `backend/` as the build context.

1. In Render, choose **New > Blueprint** and select this repository. Render reads
   `render.yaml`.
2. Render generates a strong `COADBEAT_JWT_SECRET` value. The file also sets
   `COADBEAT_ENV=production` and `COADBEAT_DEMO_MODE=false`.
3. Fill the environment variables that have no value in the file:

   | Variable | Value |
   | --- | --- |
   | `COADBEAT_DATABASE_URL` | The Neon string from Step 1 |
   | `COADBEAT_CORS_ORIGINS` | Your Pages URL, for example `https://rat-flea-coadbeat.pages.dev`. Add the final URL after Step 3. You can edit it later. |
   | `COADBEAT_BOOTSTRAP_ADMIN_EMAIL` | Email for the first administrator |
   | `COADBEAT_BOOTSTRAP_ADMIN_PASSWORD` | A long password (at least 12 characters) |

4. Apply the Blueprint and wait for the deploy. Check `https://<service>.onrender.com/health`.
   The answer must be `{"status":"ok",...}` with `"database":true`.
5. The first start creates the administrator account from the bootstrap variables. After
   that, the account exists and the variables can be removed.
6. Sign in to `https://<service>.onrender.com/api/docs` is not needed. Use the console after
   Step 3. More users are added in the console under **Admin** by this administrator.

The Docker image reads the `PORT` variable that Render sets. The same Dockerfile still
uses port 8000 for Docker Compose.

To make the JWT secret yourself, run:
`python -c "import secrets; print(secrets.token_urlsafe(48))"`

## Step 3: Deploy the console on Cloudflare Pages

1. In Cloudflare Pages, choose **Create a project** and connect this repository.
2. Set the build settings:

   | Setting | Value |
   | --- | --- |
   | Framework preset | None (or Vite) |
   | Root directory | `frontend` |
   | Build command | `npm run build` |
   | Build output directory | `dist` |

3. Add a build environment variable:

   | Variable | Value |
   | --- | --- |
   | `VITE_API_BASE_URL` | `https://<service>.onrender.com` (your Render URL from Step 2, no trailing slash) |

4. Start the deploy. Cloudflare Pages gives you a URL such as
   `https://rat-flea-coadbeat.pages.dev`.
5. Go back to Render and set `COADBEAT_CORS_ORIGINS` to this exact origin, including
   `https://` and no trailing slash. Save the change. Render restarts the service.
6. Open the Pages URL and sign in with the bootstrap administrator account.

`frontend/public/_redirects` sends client-side routes to `index.html`, so page reloads on
deep links work on Cloudflare Pages.

## Environment variable summary

| Variable | Where | Notes |
| --- | --- | --- |
| `COADBEAT_ENV` | Render | `production` |
| `COADBEAT_DEMO_MODE` | Render | `false`. Never turn on for public use. |
| `COADBEAT_JWT_SECRET` | Render | Strong random value. Required in production. |
| `COADBEAT_DATABASE_URL` | Render | Neon URL with `postgresql+psycopg://` and `sslmode=require` |
| `COADBEAT_CORS_ORIGINS` | Render | Comma-separated console origins |
| `COADBEAT_DATA_DIR` | Render | `/data` inside the container |
| `COADBEAT_BOOTSTRAP_ADMIN_EMAIL` | Render | First administrator email |
| `COADBEAT_BOOTSTRAP_ADMIN_PASSWORD` | Render | First administrator password |
| `VITE_API_BASE_URL` | Cloudflare Pages | Render API origin. Empty means same origin. |

## Optional: connect Wazuh

Wazuh has a live read-only alert connector. It reads alerts from the Wazuh indexer (default
HTTPS port 9200). Add these variables on Render to enable it. The Render service must be able
to reach the indexer over the network.

| Variable | Value |
| --- | --- |
| `WAZUH_INDEXER_URL` | For example `https://wazuh.example.com:9200` |
| `WAZUH_INDEXER_USER` | Indexer user with read access to `wazuh-alerts-*` |
| `WAZUH_INDEXER_PASSWORD` | Password for that user |
| `WAZUH_TENANT_SLUG` | `default` (the tenant from the bootstrap administrator) |
| `WAZUH_INDEXER_VERIFY_TLS` | `false` only when the indexer uses a self-signed certificate |

Then open the console, go to **Integrations**, find **Wazuh**, and choose **Check readiness**.
When it shows verified, choose **Sync** to import alerts. See `docs/CONNECTOR_SDK.md` for the
mapping and limits.

## Limits of the free setup

- **Render free web service sleeps** after about 15 minutes without traffic. The next
  request takes some seconds to start. Free hours are limited each month.
- **The Render container disk is temporary.** Reports and workspaces are saved under
  `/data` and are lost on redeploy or restart. The Neon database keeps tenants, findings,
  audit events and other records. Do not rely on old report files.
- **No demo users.** With `COADBEAT_DEMO_MODE=false` the login page has no demo buttons and
  `/api/v1/auth/demo` returns 403.
- **No live containment** and no live connectors other than Wazuh. Data comes from seeded or imported records. See `docs/PRODUCTION_READINESS.md`.
- **Password reset emails** need SMTP settings. Without them, the reset request does not
  send mail.
- **Use HTTPS URLs** in `COADBEAT_CORS_ORIGINS` and `VITE_API_BASE_URL` exactly as the
  browser sees them. An extra or missing slash or a `www` prefix will block requests.

## Custom domains

Add your domain in Cloudflare Pages (for example `console.example.com`) and in Render (for
example `api.example.com`). Then update `COADBEAT_CORS_ORIGINS` on Render and
`VITE_API_BASE_URL` on Cloudflare Pages, and redeploy the frontend so the new build uses the
new API URL.
