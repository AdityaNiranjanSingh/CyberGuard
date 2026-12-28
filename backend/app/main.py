import os, csv, json, secrets
from datetime import datetime, timedelta, timezone
from io import StringIO
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from sqlalchemy import func, text
import jwt
from pwdlib import PasswordHash
from .database import Base, engine, get_db
from .models import Asset, Finding, User
from .schemas import AssetCreate, AssetOut, FindingCreate, FindingUpdate, BootstrapCreate, LoginInput, UserCreate
from .parsers import parse_nmap_xml, parse_zap_json, parse_trivy_json
from .scoring import calculate_cvss, severity_for

Base.metadata.create_all(bind=engine)

# Existing PostgreSQL deployments need this migration because create_all()
# does not alter columns on tables that already exist.
if engine.dialect.name == "postgresql":
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE findings ALTER COLUMN cvss_score DROP NOT NULL"))
        # Older importer versions stored placeholder values where no CVSS
        # score was supplied by the scanner. Clear only known placeholders.
        connection.execute(text(
            "UPDATE findings SET cvss_score = NULL "
            "WHERE source IN ('Nmap', 'OWASP ZAP')"
        ))
        connection.execute(text(
            "UPDATE findings SET cvss_score = NULL "
            "WHERE source = 'Trivy' AND cvss_score = 0"
        ))
app = FastAPI(title="CyberGuard API", version="2.0.0",
              description="Authenticated defensive vulnerability management for authorized assets.")
frontend_origin = os.getenv("FRONTEND_ORIGIN", "https://cyberguard-frontend-h41j.onrender.com")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173","http://127.0.0.1:5173",frontend_origin],
                   allow_credentials=True, allow_methods=["GET","POST","PATCH","DELETE","OPTIONS"],
                   allow_headers=["Authorization","Content-Type"])
JWT_SECRET = os.getenv("JWT_SECRET_KEY", "")
BOOTSTRAP_TOKEN = os.getenv("BOOTSTRAP_ADMIN_TOKEN", "")
JWT_ALGORITHM = "HS256"
TOKEN_MINUTES = int(os.getenv("ACCESS_TOKEN_MINUTES", "60"))
password_hash = PasswordHash.recommended()
bearer = HTTPBearer(auto_error=False)
VALID_STATUSES = {"Open", "In Progress", "Fixed", "Accepted"}
VALID_SEVERITIES = {"None", "Low", "Medium", "High", "Critical"}

def require_secret():
    if len(JWT_SECRET) < 32:
        raise HTTPException(503, "Authentication is not configured. Set JWT_SECRET_KEY (at least 32 characters) in the backend environment.")
def make_token(user):
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": str(user.id), "role": user.role, "iat": now,
                       "exp": now + timedelta(minutes=TOKEN_MINUTES)}, JWT_SECRET, algorithm=JWT_ALGORITHM)
def current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)):
    require_secret()
    if credentials is None:
        raise HTTPException(401, "Sign in is required.", headers={"WWW-Authenticate":"Bearer"})
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user = db.get(User, int(payload["sub"]))
    except (jwt.InvalidTokenError, ValueError, KeyError):
        raise HTTPException(401, "Session is invalid or expired. Please sign in again.")
    if not user or not user.is_active:
        raise HTTPException(401, "Account is unavailable.")
    return user
def require_roles(*roles):
    def check(user: User = Depends(current_user)):
        if user.role not in roles:
            raise HTTPException(403, "Your account role does not permit this action.")
        return user
    return check
def finding_dict(f):
    return {c.name: getattr(f, c.name) for c in f.__table__.columns} | {"asset_name": f.asset.name if f.asset else None}
def user_dict(u):
    return {"id":u.id,"email":u.email,"full_name":u.full_name,"role":u.role,"is_active":u.is_active,"created_at":u.created_at}

@app.get("/api/health")
def health():
    return {"status":"ok","app":"CyberGuard","version":"2.0.0"}

@app.post("/api/auth/bootstrap")
def bootstrap(payload: BootstrapCreate, db: Session = Depends(get_db)):
    require_secret()
    if not BOOTSTRAP_TOKEN or len(BOOTSTRAP_TOKEN) < 20:
        raise HTTPException(503, "Set BOOTSTRAP_ADMIN_TOKEN in the backend environment before creating the first administrator.")
    if not secrets.compare_digest(payload.bootstrap_token, BOOTSTRAP_TOKEN):
        raise HTTPException(403, "Bootstrap token is incorrect.")
    if db.query(User).count():
        raise HTTPException(409, "Initial administrator already exists. Ask an administrator to create accounts.")
    user = User(email=payload.email.lower(), full_name=payload.full_name.strip(),
                password_hash=password_hash.hash(payload.password), role="admin")
    db.add(user); db.commit(); db.refresh(user)
    return {"message":"Administrator created. You can now sign in."}

@app.post("/api/auth/login")
def login(payload: LoginInput, db: Session = Depends(get_db)):
    require_secret()
    user = db.query(User).filter(func.lower(User.email) == payload.email.lower()).first()
    if not user or not user.is_active or not password_hash.verify(payload.password, user.password_hash):
        raise HTTPException(401, "Email or password is incorrect.")
    return {"access_token":make_token(user),"token_type":"bearer","expires_in":TOKEN_MINUTES*60,"user":user_dict(user)}

@app.get("/api/auth/me")
def me(user: User = Depends(current_user)):
    return user_dict(user)

@app.get("/api/users")
def list_users(db: Session = Depends(get_db), user: User = Depends(require_roles("admin"))):
    return [user_dict(u) for u in db.query(User).order_by(User.created_at.desc()).all()]

@app.post("/api/users")
def create_user(payload: UserCreate, db: Session = Depends(get_db), user: User = Depends(require_roles("admin"))):
    email = payload.email.lower()
    if db.query(User).filter(func.lower(User.email) == email).first():
        raise HTTPException(409, "An account with this email already exists.")
    account = User(email=email, full_name=payload.full_name.strip(), password_hash=password_hash.hash(payload.password), role=payload.role)
    db.add(account); db.commit(); db.refresh(account)
    return user_dict(account)

@app.patch("/api/users/{user_id}/active")
def set_user_active(user_id: int, active: bool = Query(...), db: Session = Depends(get_db), user: User = Depends(require_roles("admin"))):
    target = db.get(User, user_id)
    if not target: raise HTTPException(404, "User not found.")
    if target.id == user.id and not active: raise HTTPException(400, "You cannot deactivate your own account.")
    target.is_active = active; db.commit()
    return user_dict(target)

@app.get("/api/dashboard")
def dashboard(db: Session = Depends(get_db), user: User = Depends(current_user)):
    assets = db.query(Asset).count(); findings = db.query(Finding).all()
    open_count = sum(1 for f in findings if f.status == "Open")
    active = sum(1 for f in findings if f.status in ("Open","In Progress"))
    by_severity = {s: sum(1 for f in findings if f.severity == s and f.status != "Fixed") for s in VALID_SEVERITIES}
    return {"assets":assets,"findings":len(findings),"open":open_count,"active":active,
            "critical":by_severity["Critical"],"by_severity":by_severity,
            "recent":[finding_dict(f) for f in sorted(findings,key=lambda x:x.created_at,reverse=True)[:6]]}

@app.get("/api/assets")
def list_assets(db: Session = Depends(get_db), user: User = Depends(current_user)):
    return db.query(Asset).order_by(Asset.created_at.desc()).all()

@app.post("/api/assets", response_model=AssetOut)
def create_asset(payload: AssetCreate, db: Session = Depends(get_db), user: User = Depends(require_roles("admin","analyst"))):
    if not payload.authorization_confirmed:
        raise HTTPException(400, "Confirm ownership or written authorization before registering an assessment target.")
    asset = Asset(**payload.model_dump()); db.add(asset); db.commit(); db.refresh(asset)
    return asset

@app.get("/api/findings")
def list_findings(search: str = "", severity: str = "", status: str = "", db: Session = Depends(get_db), user: User = Depends(current_user)):
    q = db.query(Finding)
    if search: q = q.filter((Finding.title.ilike(f"%{search}%")) | (Finding.cve.ilike(f"%{search}%")))
    if severity: q = q.filter(Finding.severity == severity)
    if status: q = q.filter(Finding.status == status)
    return [finding_dict(f) for f in q.order_by(Finding.created_at.desc()).all()]

@app.post("/api/findings")
def create_finding(payload: FindingCreate, db: Session = Depends(get_db), user: User = Depends(require_roles("admin","analyst"))):
    data = payload.model_dump()
    if data["asset_id"] is not None and not db.get(Asset, data["asset_id"]): raise HTTPException(404, "Asset not found.")
    f = Finding(**data); db.add(f); db.commit(); db.refresh(f)
    return finding_dict(f)

@app.patch("/api/findings/{finding_id}")
def update_finding(finding_id: int, payload: FindingUpdate, db: Session = Depends(get_db), user: User = Depends(require_roles("admin","analyst"))):
    f = db.get(Finding, finding_id)
    if not f: raise HTTPException(404, "Finding not found.")
    for k,v in payload.model_dump(exclude_unset=True).items(): setattr(f,k,v)
    db.commit(); db.refresh(f)
    return finding_dict(f)

@app.delete("/api/findings/{finding_id}")
def delete_finding(finding_id: int, db: Session = Depends(get_db), user: User = Depends(require_roles("admin"))):
    f = db.get(Finding, finding_id)
    if not f: raise HTTPException(404, "Finding not found.")
    db.delete(f); db.commit()
    return {"deleted":True}

@app.post("/api/cvss")
def cvss(payload: dict, user: User = Depends(current_user)):
    vector = payload.get("vector","")
    try:
        score = calculate_cvss(vector)
        return {"score":score,"severity":severity_for(score)}
    except ValueError as e: raise HTTPException(400,str(e))

@app.post("/api/import/{scanner}")
async def import_report(scanner: str, file: UploadFile = File(...), asset_id: int | None = Query(default=None),
                        db: Session = Depends(get_db), user: User = Depends(require_roles("admin","analyst"))):
    if asset_id is not None:
        asset = db.get(Asset, asset_id)
        if not asset: raise HTTPException(404,"Asset not found.")
        if not asset.authorization_confirmed: raise HTTPException(400,"Asset authorization is not confirmed.")
    raw = await file.read(10 * 1024 * 1024 + 1)
    if len(raw) > 10 * 1024 * 1024: raise HTTPException(413,"Report too large; maximum is 10 MB.")
    try:
        if scanner == "nmap": parsed = parse_nmap_xml(raw)
        elif scanner == "zap": parsed = parse_zap_json(raw)
        elif scanner == "trivy": parsed = parse_trivy_json(raw)
        else: raise HTTPException(400,"Supported formats: nmap, zap, trivy.")
    except HTTPException: raise
    except Exception: raise HTTPException(400,"Could not parse this report. Check that it is a valid supported JSON/XML export.")
    if len(parsed) > 5000: raise HTTPException(413,"Report contains too many findings (maximum 5,000).")
    try:
        for item in parsed:
            item["asset_id"] = asset_id
            db.add(Finding(**item))
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(500,"Import could not be saved. No partial import was retained.")
    return {"imported":len(parsed),"scanner":scanner,"message":f"Imported {len(parsed)} findings."}

@app.get("/api/reports/findings.csv")
def findings_csv(db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.query(Finding).all(); output = StringIO(); writer = csv.writer(output)
    writer.writerow(["ID","Title","Severity","CVSS","Status","Source","CVE","Asset","Description","Remediation"])
    for f in rows: writer.writerow([f.id,f.title,f.severity,f.cvss_score,f.status,f.source,f.cve,f.asset.name if f.asset else "",f.description,f.remediation])
    output.seek(0)
    return StreamingResponse(iter([output.getvalue()]),media_type="text/csv",headers={"Content-Disposition":"attachment; filename=cyberguard-findings.csv"})

@app.get("/api/reports/summary.json")
def summary_json(db: Session = Depends(get_db), user: User = Depends(current_user)):
    findings = db.query(Finding).all()
    return {"product":"CyberGuard","assets":db.query(Asset).count(),"findings":[finding_dict(f) for f in findings]}
