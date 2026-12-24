# CyberGuard — Vulnerability Management Platform

CyberGuard is a portfolio-grade defensive security application for recording assets, importing authorized scanner results, prioritizing vulnerabilities, tracking remediation, and producing reports.

## What is implemented
- FastAPI REST backend with SQLite persistence (no external database required for local setup).
- Asset inventory with an explicit authorization confirmation field.
- Findings lifecycle: Open, In Progress, Fixed, Accepted.
- CVSS v3.1 base-score calculator for the common metric combinations used in this project.
- Import adapters for:
  - Nmap XML (`-oX` output)
  - OWASP ZAP JSON report (traditional JSON report structure)
  - Trivy JSON vulnerability report
- Dashboard summary, severity breakdown, filtering, and CSV export.
- React + Vite dashboard with asset and finding management, import panel, CVSS calculator, and report export.
- Demo seed data and API documentation through Swagger UI.

## Important safety boundary
Use CyberGuard only for systems you own or have explicit written permission to assess, or for intentionally vulnerable local labs. The application imports scan files; it does not launch scans or automatically probe targets. Do not scan public or third-party systems without authorization.

## Requirements
- Python 3.10+
- Node.js 20+
- npm

## Run locally (Windows PowerShell)

Terminal 1 — backend:
```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload
```
If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that terminal, then activate again.

Terminal 2 — frontend:
```powershell
cd frontend
npm install
npm run dev
```

Open:
- Frontend: http://localhost:5173
- API docs: http://127.0.0.1:8000/docs

The frontend proxies `/api` to the backend. For a different backend address, create `frontend/.env` with `VITE_API_URL=http://127.0.0.1:8000`.

## Import formats
- Nmap: export XML, commonly with `nmap -oX scan.xml <authorized-lab-host>`.
- OWASP ZAP: export a JSON report from the ZAP reporting add-on.
- Trivy: save a JSON report, e.g. `trivy image --format json --output trivy.json <authorized-image>`.
Import files through the dashboard. Validate scanner version and report schema if a vendor changes its output format.

## CVSS note
The built-in calculator implements CVSS v3.1 base metrics for typical valid vectors and is intended as a learning/triage aid. Confirm scores with the official FIRST CVSS calculator before publishing formal risk ratings. Environmental and temporal metrics are not included.

## Project structure
```text
CyberGuard/
  backend/
    app/
      main.py
      database.py
      models.py
      schemas.py
      scoring.py
      parsers.py
    requirements.txt
  frontend/
    index.html
    package.json
    vite.config.js
    src/
      main.jsx
      App.jsx
      api.js
      styles.css
  docs/
    CYBERGUARD_PROJECT_GUIDE.pdf
  README.md
```

## API overview
- `GET /api/health`
- `GET /api/dashboard`
- `GET /api/assets`
- `POST /api/assets`
- `GET /api/findings`
- `POST /api/findings`
- `PATCH /api/findings/{id}`
- `DELETE /api/findings/{id}`
- `POST /api/import/{scanner}` where scanner is `nmap`, `zap`, or `trivy`
- `GET /api/reports/findings.csv`
- `GET /api/reports/summary.json`

## Suggested demo sequence
1. Add an asset representing a local lab or your own test application.
2. Confirm that you are authorized to assess it.
3. Import a sample scanner report or add a finding manually.
4. Review severity and CVSS vector, then update remediation status.
5. Export a CSV report.
6. Explain the architecture, parser adapters, scoring logic, and safety boundary in your README/LinkedIn post.

## Roadmap (future enhancements)
- Authentication, role-based access control, and audit log.
- PostgreSQL migration and Alembic migrations.
- Background import jobs and large-file limits.
- More robust scanner schema-version adapters and parser tests.
- CVSS v4.0, environmental scoring, CWE/CVE enrichment.
- Notification integrations and scheduled authorized assessments.
- Signed PDF reports and multi-tenant deployment hardening.

This is a learning/portfolio MVP, not a certified vulnerability scanner or a substitute for professional security review.
