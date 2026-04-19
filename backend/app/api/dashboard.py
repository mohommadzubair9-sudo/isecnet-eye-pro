from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.database import get_db
from app.models.vulnerability import Vulnerability, Severity, VulnStatus
from app.models.scan import Scan, ScanStatus
from app.models.target import Target
from app.models.alert import Alert, AlertStatus
from app.models.user import User
from app.core.security import get_current_active_user

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/overview")
def get_overview(db: Session = Depends(get_db), current_user: User = Depends(get_current_active_user)):
    target_ids = [t.id for t in db.query(Target.id).filter(Target.owner_id == current_user.id).all()]

    total_targets = len(target_ids)
    total_scans = db.query(Scan).filter(Scan.target_id.in_(target_ids)).count()

    # Vulnerability counts by severity
    vuln_counts = {}
    for sev in Severity:
        count = db.query(func.count(Vulnerability.id)).filter(
            Vulnerability.target_id.in_(target_ids),
            Vulnerability.severity == sev,
            Vulnerability.status == VulnStatus.open,
        ).scalar()
        vuln_counts[sev.value] = count or 0

    total_open_vulns = sum(vuln_counts.values())

    # Latest risk score
    latest_scan = db.query(Scan).filter(
        Scan.target_id.in_(target_ids),
        Scan.status == ScanStatus.completed,
        Scan.risk_score.isnot(None),
    ).order_by(Scan.completed_at.desc()).first()
    risk_score = latest_scan.risk_score if latest_scan else 0

    # Unread alerts
    unread_alerts = db.query(func.count(Alert.id)).filter(Alert.status == AlertStatus.unread).scalar() or 0

    # Top 5 critical vulnerabilities
    top_vulns = db.query(Vulnerability).filter(
        Vulnerability.target_id.in_(target_ids),
        Vulnerability.severity.in_([Severity.critical, Severity.high]),
        Vulnerability.status == VulnStatus.open,
    ).order_by(Vulnerability.cvss_score.desc().nullslast()).limit(5).all()

    # Recent scans
    recent_scans = db.query(Scan).filter(
        Scan.target_id.in_(target_ids)
    ).order_by(Scan.created_at.desc()).limit(5).all()

    return {
        "risk_score": round(risk_score, 1),
        "total_targets": total_targets,
        "total_scans": total_scans,
        "total_open_vulnerabilities": total_open_vulns,
        "unread_alerts": unread_alerts,
        "vulnerability_counts": vuln_counts,
        "top_critical_vulnerabilities": [
            {
                "id": str(v.id),
                "title": v.title,
                "severity": v.severity.value,
                "cvss_score": v.cvss_score,
                "affected_host": v.affected_host,
                "cve_id": v.cve_id,
            }
            for v in top_vulns
        ],
        "recent_scans": [
            {
                "id": str(s.id),
                "status": s.status.value,
                "risk_score": s.risk_score,
                "created_at": s.created_at,
                "completed_at": s.completed_at,
            }
            for s in recent_scans
        ],
    }


@router.get("/compliance")
def get_compliance(db: Session = Depends(get_db), current_user: User = Depends(get_current_active_user)):
    target_ids = [t.id for t in db.query(Target.id).filter(Target.owner_id == current_user.id).all()]

    frameworks = ["RBI", "SEBI", "DPDP", "IRDAI"]
    result = {}

    for fw in frameworks:
        open_count = db.query(func.count(Vulnerability.id)).filter(
            Vulnerability.target_id.in_(target_ids),
            Vulnerability.compliance_tags.contains(fw),
            Vulnerability.status == VulnStatus.open,
        ).scalar() or 0

        resolved_count = db.query(func.count(Vulnerability.id)).filter(
            Vulnerability.target_id.in_(target_ids),
            Vulnerability.compliance_tags.contains(fw),
            Vulnerability.status == VulnStatus.resolved,
        ).scalar() or 0

        total = open_count + resolved_count
        compliance_pct = round((resolved_count / total * 100) if total > 0 else 100, 1)

        result[fw] = {
            "open_issues": open_count,
            "resolved_issues": resolved_count,
            "compliance_percentage": compliance_pct,
            "status": "compliant" if compliance_pct >= 80 else "non_compliant",
        }

    return result
