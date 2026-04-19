from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import Optional
from pydantic import BaseModel
from app.database import get_db
from app.models.vulnerability import Vulnerability, VulnStatus
from app.models.scan import Scan
from app.models.target import Target
from app.models.user import User
from app.core.security import get_current_active_user

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])


class VulnStatusUpdate(BaseModel):
    status: VulnStatus


@router.get("/")
def list_vulnerabilities(
    scan_id: Optional[str] = None,
    target_id: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    query = db.query(Vulnerability).join(Target).filter(Target.owner_id == current_user.id)
    if scan_id:
        query = query.filter(Vulnerability.scan_id == scan_id)
    if target_id:
        query = query.filter(Vulnerability.target_id == target_id)
    if severity:
        query = query.filter(Vulnerability.severity == severity)
    if status:
        query = query.filter(Vulnerability.status == status)
    total = query.count()
    vulns = query.order_by(Vulnerability.cvss_score.desc().nullslast(), Vulnerability.first_seen.desc()).offset(offset).limit(limit).all()
    return {"total": total, "items": [_serialize(v) for v in vulns]}


@router.get("/{vuln_id}")
def get_vulnerability(vuln_id: str, db: Session = Depends(get_db),
                      current_user: User = Depends(get_current_active_user)):
    vuln = db.query(Vulnerability).join(Target).filter(
        Vulnerability.id == vuln_id, Target.owner_id == current_user.id
    ).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return _serialize(vuln)


@router.patch("/{vuln_id}/status")
def update_vuln_status(vuln_id: str, req: VulnStatusUpdate,
                        db: Session = Depends(get_db),
                        current_user: User = Depends(get_current_active_user)):
    vuln = db.query(Vulnerability).join(Target).filter(
        Vulnerability.id == vuln_id, Target.owner_id == current_user.id
    ).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    from datetime import datetime
    vuln.status = req.status
    if req.status == VulnStatus.resolved:
        vuln.resolved_at = datetime.utcnow()
    db.commit()
    return {"message": "Status updated", "status": req.status.value}


def _serialize(v: Vulnerability) -> dict:
    return {
        "id": str(v.id),
        "title": v.title,
        "description": v.description,
        "severity": v.severity.value,
        "cvss_score": v.cvss_score,
        "cve_id": v.cve_id,
        "source_engine": v.source_engine,
        "affected_host": v.affected_host,
        "affected_port": v.affected_port,
        "affected_url": v.affected_url,
        "affected_service": v.affected_service,
        "evidence": v.evidence,
        "remediation": v.remediation,
        "ai_fix": v.ai_fix,
        "status": v.status.value,
        "compliance_tags": v.compliance_tags,
        "first_seen": v.first_seen,
        "last_seen": v.last_seen,
        "resolved_at": v.resolved_at,
        "scan_id": str(v.scan_id),
        "target_id": str(v.target_id),
    }
