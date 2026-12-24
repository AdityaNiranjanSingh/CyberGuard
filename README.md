# CyberGuard — Vulnerability Management Platform

CyberGuard is an authenticated defensive security workspace for recording authorized assets, importing scanner reports, prioritizing findings, tracking remediation, and exporting reports.

## Features
- React + Vite dashboard and FastAPI REST API.
- PostgreSQL on Render; SQLite fallback for local development.
- JWT sign-in, Argon2 password hashing, and role-based access (admin, analyst, viewer).
- One-time first-administrator bootstrap protected by a server-side secret.
- Asset inventory with explicit authorization confirmation.
- Finding lifecycle: Open, In Progress, Fixed, Accepted.
- Import adapters for Nmap XML, OWASP ZAP JSON, and Trivy JSON (imports only; no scanning).
- CVSS v3.1 base-score calculator, dashboard, and authenticated CSV/JSON exports.
- Upload limit of 10 MB and maximum 5,000 findings per import.

## Security boundary
Use this platform only for systems you own or have explicit permission to assess, or intentionally vulnerable local labs. CyberGuard manages imported reports; it does not launch scans or probe targets. Do not upload reports containing sensitive data to a publicly accessible deployment. This project is a learning/portfolio MVP, not a certified vulnerability management product.

## Local development
Requirements: Python 3.10+, Node.js 20+.

Backend (PowerShell):
```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:JWT_SECRET_KEY = "replace-with-a-random-secret-at-least-32-characters"
$env:BOOTSTRAP_ADMIN_TOKEN = "replace-with-a-separate-random-token-at-least-20-characters"
uvicorn app.main:app --reload
```

Frontend (second terminal):
```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. On first launch choose **First-time setup? Create administrator**, enter the bootstrap token from the backend environment, and create an account with a password of at least 12 characters. Then sign in. The bootstrap endpoint automatically closes after the first account exists. Keep both secrets private.

## Render deployment

### Backend Web Service
- Root directory: `backend`
- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`

Set these backend environment variables in Render:
- `DATABASE_URL`: Internal Database URL from your Render PostgreSQL instance. Use the internal URL when the database and web service are in the same Render region.
- `JWT_SECRET_KEY`: a newly generated random secret with at least 32 characters.
- `BOOTSTRAP_ADMIN_TOKEN`: a different newly generated random token with at least 20 characters.
- `FRONTEND_ORIGIN`: `https://cyberguard-frontend-h41j.onrender.com`

Generate secrets locally with Python:
```powershell
py -c "import secrets; print(secrets.token_urlsafe(48))"
```
Run it separately for each secret. Do not paste secrets into GitHub, source code, screenshots, or chat. Set the actual values only in Render's Environment page.

### Frontend Static Site
- Root directory: `frontend`
- Build command: `yarn install && yarn build`
- Publish directory: `dist`
- Optional environment variable `VITE_API_URL`: `https://cyberguard-backend-k52t.onrender.com`

Create a Render PostgreSQL database first, then copy its **Internal Database URL** into the backend `DATABASE_URL`. Deploy the backend after setting all four environment variables. Deploy the frontend after backend deployment succeeds. The first administrator is created once from the sign-in screen using `BOOTSTRAP_ADMIN_TOKEN`.

## Roles
- **admin**: read/write all workspace data, delete findings, create users, and activate/deactivate accounts.
- **analyst**: view data, register authorized assets, create/update findings, and import reports.
- **viewer**: read-only access.

An administrator can create additional users through `POST /api/users` in Swagger UI at `/docs` after signing in with a bearer token. Passwords must be at least 12 characters. The API returns no password hashes.

## API overview
- Public: `GET /api/health`, `POST /api/auth/bootstrap` (only before the first account), `POST /api/auth/login`
- Authenticated: `GET /api/auth/me`, dashboard, assets, findings, CVSS, imports, and reports
- Admin only: `GET/POST /api/users`, `PATCH /api/users/{id}/active`
- Analyst/admin: create assets, create/update findings, import scanner reports
- Admin only: delete findings

## Import formats
- Nmap XML export
- OWASP ZAP traditional JSON report
- Trivy JSON report

Always review imported records before treating them as confirmed vulnerabilities. Parser behavior may need updates if upstream report schemas change.

## CVSS note
The built-in calculator implements CVSS v3.1 base metrics for common valid vectors. It excludes temporal and environmental metrics. Verify formal risk ratings with the official FIRST CVSS calculator.

## Project structure
```text
CyberGuard/
  backend/app/
    main.py
    database.py
    models.py
    schemas.py
    parsers.py
    scoring.py
  backend/requirements.txt
  frontend/src/
    App.jsx
    api.js
    styles.css
  README.md
```

## Production limitations and next hardening steps
- Configure a managed PostgreSQL database and take regular backups.
- Add Alembic migrations before changing existing production table structures.
- Add automated API, parser, and frontend tests before treating the service as production-ready.
- Add audit logging, rate limiting, password reset, account invitation expiry, and security monitoring.
- Configure a custom domain and stricter deployment policies if exposing the service beyond a private portfolio demo.

Do not use real customer, employer, or third-party vulnerability data in this portfolio deployment.
