from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, JSONResponse
from sqlalchemy.orm import Session
from sqlalchemy import func
from io import StringIO
import csv, json
from .database import Base, engine, get_db
from .models import Asset, Finding
from .schemas import AssetCreate, AssetOut, FindingCreate, FindingUpdate
from .parsers import parse_nmap_xml, parse_zap_json, parse_trivy_json
from .scoring import calculate_cvss, severity_for

Base.metadata.create_all(bind=engine)
app = FastAPI(title="CyberGuard API", version="1.0.0",
              description="Defensive vulnerability management for authorized assets.")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://cyberguard-frontend-h41j.onrender.com",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

VALID_STATUSES = {"Open", "In Progress", "Fixed", "Accepted"}
VALID_SEVERITIES = {"None", "Low", "Medium", "High", "Critical"}

def finding_dict(f):
    return {c.name: getattr(f, c.name) for c in f.__table__.columns} | {"asset_name": f.asset.name if f.asset else None}

@app.get("/api/health")
def health():
    return {"status":"ok","app":"CyberGuard"}

@app.get("/api/dashboard")
def dashboard(db: Session = Depends(get_db)):
    assets = db.query(Asset).count()
    findings = db.query(Finding).all()
    open_count = sum(1 for f in findings if f.status == "Open")
    active = sum(1 for f in findings if f.status in ("Open","In Progress"))
    by_severity = {s: sum(1 for f in findings if f.severity == s and f.status != "Fixed")
                   for s in ("Critical","High","Medium","Low","None")}
    return {"assets":assets,"findings":len(findings),"open":open_count,"active":active,
            "critical":by_severity["Critical"],"by_severity":by_severity,
            "recent":[finding_dict(f) for f in sorted(findings,key=lambda x:x.created_at,reverse=True)[:6]]}

@app.get("/api/assets")
def list_assets(db: Session = Depends(get_db)):
    return db.query(Asset).order_by(Asset.created_at.desc()).all()

@app.post("/api/assets", response_model=AssetOut)
def create_asset(payload: AssetCreate, db: Session = Depends(get_db)):
    if not payload.authorization_confirmed:
        raise HTTPException(400, "Confirm ownership or written authorization before registering an assessment target.")
    asset = Asset(**payload.model_dump())
    db.add(asset); db.commit(); db.refresh(asset)
    return asset

@app.get("/api/findings")
def list_findings(search: str = "", severity: str = "", status: str = "", db: Session = Depends(get_db)):
    q = db.query(Finding)
    if search:
        q = q.filter((Finding.title.ilike(f"%{search}%")) | (Finding.cve.ilike(f"%{search}%")))
    if severity:
        q = q.filter(Finding.severity == severity)
    if status:
        q = q.filter(Finding.status == status)
    return [finding_dict(f) for f in q.order_by(Finding.created_at.desc()).all()]

@app.post("/api/findings")
def create_finding(payload: FindingCreate, db: Session = Depends(get_db)):
    data = payload.model_dump()
    if data["asset_id"] is not None and not db.get(Asset, data["asset_id"]):
        raise HTTPException(404, "Asset not found.")
    if data["status"] not in VALID_STATUSES or data["severity"] not in VALID_SEVERITIES:
        raise HTTPException(400, "Invalid status or severity.")
    f = Finding(**data); db.add(f); db.commit(); db.refresh(f)
    return finding_dict(f)

@app.patch("/api/findings/{finding_id}")
def update_finding(finding_id: int, payload: FindingUpdate, db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if not f: raise HTTPException(404, "Finding not found.")
    data = payload.model_dump(exclude_unset=True)
    if "status" in data and data["status"] not in VALID_STATUSES: raise HTTPException(400,"Invalid status.")
    if "severity" in data and data["severity"] not in VALID_SEVERITIES: raise HTTPException(400,"Invalid severity.")
    for k,v in data.items(): setattr(f,k,v)
    db.commit(); db.refresh(f)
    return finding_dict(f)

@app.delete("/api/findings/{finding_id}")
def delete_finding(finding_id: int, db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if not f: raise HTTPException(404, "Finding not found.")
    db.delete(f); db.commit()
    return {"deleted":True}

@app.post("/api/cvss")
def cvss(payload: dict):
    vector = payload.get("vector","")
    try:
        score = calculate_cvss(vector)
        return {"score":score,"severity":severity_for(score)}
    except ValueError as e:
        raise HTTPException(400,str(e))

@app.post("/api/import/{scanner}")
async def import_report(scanner: str, file: UploadFile = File(...), asset_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    if asset_id is not None:
        asset = db.get(Asset, asset_id)
        if not asset: raise HTTPException(404,"Asset not found.")
        if not asset.authorization_confirmed: raise HTTPException(400,"Asset authorization is not confirmed.")
    raw = await file.read()
    if len(raw) > 10 * 1024 * 1024: raise HTTPException(413,"Report too large; maximum is 10 MB.")
    try:
        if scanner == "nmap": parsed = parse_nmap_xml(raw)
        elif scanner == "zap": parsed = parse_zap_json(raw)
        elif scanner == "trivy": parsed = parse_trivy_json(raw)
        else: raise HTTPException(400,"Supported scanners: nmap, zap, trivy.")
    except HTTPException: raise
    except Exception as e: raise HTTPException(400,f"Could not parse report: {str(e)[:250]}")
    created = []
    for item in parsed:
        item["asset_id"] = asset_id
        f = Finding(**item); db.add(f); created.append(f)
    db.commit()
    return {"imported":len(created),"scanner":scanner,"message":f"Imported {len(created)} findings."}

@app.get("/api/reports/findings.csv")
def findings_csv(db: Session = Depends(get_db)):
    rows = db.query(Finding).all()
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID","Title","Severity","CVSS","Status","Source","CVE","Asset","Description","Remediation"])
    for f in rows:
        writer.writerow([f.id,f.title,f.severity,f.cvss_score,f.status,f.source,f.cve,
                         f.asset.name if f.asset else "",f.description,f.remediation])
    output.seek(0)
    return StreamingResponse(iter([output.getvalue()]),media_type="text/csv",
        headers={"Content-Disposition":"attachment; filename=cyberguard-findings.csv"})

@app.get("/api/reports/summary.json")
def summary_json(db: Session = Depends(get_db)):
    findings = db.query(Finding).all()
    return {"product":"CyberGuard","assets":db.query(Asset).count(),
            "findings":[finding_dict(f) for f in findings]}
