# NETRAXIS — Production Deployment Guide

**SEE BEYOND THE NETWORK.** — *Detect. Analyze. Investigate.*  
Advanced Behavioral Intrusion Detection & Lateral Movement Intelligence.

## Recommended Hosting Stack

| Layer | Recommended Host | Config File |
| :--- | :--- | :--- |
| Frontend (Angular 21 SPA) | **Vercel** or **Netlify** (or Nginx) | [frontend/vercel.json](frontend/vercel.json), [frontend/netlify.toml](frontend/netlify.toml), [frontend/nginx.conf](frontend/nginx.conf) |
| Backend (FastAPI + scikit-learn) | **Render** or **Railway** (Docker) | [backend/Dockerfile](backend/Dockerfile), [render.yaml](render.yaml), [backend/Procfile](backend/Procfile) |
| Database | **MongoDB Atlas** (`cluster0.l9jmpd5.mongodb.net`) | Backend env var `MONGODB_URI` |

---

## 1. MongoDB Atlas Setup

1. In MongoDB Atlas → **Network Access**, allow outbound IPs from your backend host (Render/Railway).
2. In **Database Access**, ensure your database user has read/write access to `ids_project` and use a newly rotated password.
3. Keep the URI format:
   ```text
   mongodb+srv://<DB_USERNAME>:<NEW_PASSWORD>@cluster0.l9jmpd5.mongodb.net/ids_project?retryWrites=true&w=majority
   ```
4. Verify connectivity locally (without printing secrets):
   ```powershell
   cd backend
   python -c "from src.database import Database; print(Database().verify_connection())"
   ```
5. Check the printed `counts` for `network_events`, `alerts`, and `host_baselines`. Switching to a fresh Atlas cluster does **not** automatically migrate local records.

---

## 2. Backend Deployment (Render / Railway / Docker)

### Option A: Render (Blueprint via `render.yaml`)
1. Initialize a Git repository (confirm `backend/.env` is ignored by `.gitignore`) and push to GitHub/GitLab.
2. In Render → **New → Blueprint** → select the repository. Render reads `render.yaml` (with `rootDir: backend`) and builds `backend/Dockerfile`.
3. Set the required secret environment variables in Render Dashboard:
   - `MONGODB_URI` = your Atlas URI (real credentials, rotated password)
   - `CORS_ALLOWED_ORIGINS` = `https://netraxix.vercel.app` (no trailing slash, never `*`; preconfigured in `render.yaml`)
4. Confirm health check passes: `GET https://<your-backend-domain>/api/health` → HTTP `200`, `{"status":"ok","service":"netraxis-api","database":"connected"}`.

### Option B: Railway / Procfile
Use `backend/Dockerfile` (root directory `backend/`) or `backend/Procfile`:
```bash
uvicorn src.api:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*' --workers 1
```
Keep `--workers 1` when using the built-in in-memory login rate limiter (for multi-worker horizontal scaling, move rate limiting to Redis or a MongoDB TTL collection).

### CSV Upload Storage
`POST /api/analyze-csv` reads uploads strictly in memory (`BytesIO`) without writing temporary files to local disk, so ephemeral container filesystems are fully supported.

---

## 3. Frontend Deployment (Vercel / Netlify / Nginx)

1. Build root directory: `frontend/`
2. Build command: `npm run build`
3. Output directory: `dist/frontend/browser`
4. Production API routing — choose **one**:
   - **Recommended (First-party cookies, `AUTH_COOKIE_SAMESITE=lax`, `AUTH_COOKIE_SECURE=true`)**:
     Proxy `/api/*` from your frontend host to your backend URL so cookies remain same-site:
     - **Vercel**: add before the SPA fallback in `frontend/vercel.json`:
       ```json
       { "source": "/api/:path*", "destination": "https://<your-backend-domain>/api/:path*" }
       ```
     - **Netlify**: add above the `/*` rule in `frontend/netlify.toml`:
       ```toml
       [[redirects]]
         from = "/api/*"
         to = "https://<your-backend-domain>/api/:splat"
         status = 200
         force = true
       ```
     - **Nginx**: replace `BACKEND_ORIGIN` in `frontend/nginx.conf`.
   - **Alternative (Direct cross-origin)**:
     Set `AUTH_COOKIE_SAMESITE=none` and `AUTH_COOKIE_SECURE=true` on the backend, set `CORS_ALLOWED_ORIGINS=https://<your-frontend-domain>`, and edit the deployed `runtime-config.js` to set:
     ```js
     window.__NETRAXIS_CONFIG__ = {
       apiBaseUrl: "https://<your-backend-domain>/api",
       apiHostLabel: "<your-backend-domain>"
     };
     ```

SPA fallback rewrites ensure refreshing `/login`, `/dashboard`, `/alerts`, `/network`, or `/csv-analysis` serves `/index.html` instead of a 404.

---

## 4. Bootstrap Initial Production Users

> Rotate all previously shared passwords before going live. Never commit passwords or store them in frontend files.

Run once against the production `MONGODB_URI` (via your host shell or locally from `backend/` with Atlas URI set in environment):
```bash
cd backend
python src/seed_users.py
```
Provide strong unique passwords via `NETRAXIS_SEED_NIKHIL_PASSWORD`, `NETRAXIS_SEED_ADMIN_PASSWORD`, and `NETRAXIS_SEED_ANALYST_PASSWORD` (or answer the interactive `getpass` prompts). The script is idempotent and skips existing usernames. All accounts share the same NETRAXIS dashboard with no roles.

---

## 5. Exact Local Verification Commands

```powershell
# Backend tests
cd backend
python -m pytest -v

# Backend production-style start (single worker, no reload)
python -m uvicorn src.api:app --host 0.0.0.0 --port 8000 --workers 1

# Frontend production build & tests (from repo root)
npm --prefix frontend run build
npm --prefix frontend test -- --watch=false
```
