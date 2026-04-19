from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from pydantic import BaseModel
from app.database import get_db
from app.models.report import Report, ReportType
from app.models.scan import Scan
from app.models.target import Target
from app.models.user import User
from app.core.security import get_current_active_user
from app.services.report_service import generate_report
import os

router = APIRouter(prefix="/api/reports", tags=["reports"])


class ReportCreate(BaseModel):
    scan_id: str
    report_type: ReportType = ReportType.full_vapt


@router.post("/", status_code=201)
def create_report(req: ReportCreate, db: Session = Depends(get_db),
                  current_user: User = Depends(get_current_active_user)):
    scan = db.query(Scan).join(Target).filter(
        Scan.id == req.scan_id, Target.owner_id == current_user.id
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    report = generate_report(db, req.scan_id, req.report_type)
    return _serialize(report)


@router.get("/")
def list_reports(db: Session = Depends(get_db),
                 current_user: User = Depends(get_current_active_user)):
    reports = db.query(Report).join(Scan).join(Target).filter(
        Target.owner_id == current_user.id
    ).order_by(Report.generated_at.desc()).all()
    return [_serialize(r) for r in reports]


@router.get("/{report_id}/download")
def download_report(report_id: str, db: Session = Depends(get_db),
                    current_user: User = Depends(get_current_active_user)):
    report = db.query(Report).join(Scan).join(Target).filter(
        Report.id == report_id, Target.owner_id == current_user.id
    ).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    if not report.file_path or not os.path.exists(report.file_path):
        raise HTTPException(status_code=404, detail="Report file not found")
    return FileResponse(
        report.file_path,
        media_type="application/pdf",
        filename=os.path.basename(report.file_path),
    )


def _serialize(r: Report) -> dict:
    return {
        "id": str(r.id),
        "scan_id": str(r.scan_id),
        "report_type": r.report_type.value,
        "title": r.title,
        "summary": r.summary,
        "generated_at": r.generated_at,
        "download_url": f"/api/reports/{r.id}/download",
    }
