from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import Optional
from pydantic import BaseModel
from app.database import get_db
from app.models.scan import Scan, ScanStatus, ScanEngine
from app.models.target import Target
from app.models.user import User
from app.core.security import get_current_active_user
from app.tasks.scan_tasks import execute_scan

router = APIRouter(prefix="/api/scans", tags=["scans"])


class ScanCreate(BaseModel):
    target_id: str
    engine: ScanEngine = ScanEngine.full


@router.post("/", status_code=201)
def start_scan(req: ScanCreate, db: Session = Depends(get_db),
               current_user: User = Depends(get_current_active_user)):
    target = db.query(Target).filter(Target.id == req.target_id, Target.owner_id == current_user.id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")

    scan = Scan(
        target_id=target.id,
        created_by=current_user.id,
        engine=req.engine,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    # Dispatch to Celery
    task = execute_scan.delay(str(scan.id))
    scan.celery_task_id = task.id
    db.commit()

    return _serialize(scan)


@router.get("/")
def list_scans(target_id: Optional[str] = None, limit: int = 20,
               db: Session = Depends(get_db),
               current_user: User = Depends(get_current_active_user)):
    query = db.query(Scan).join(Target).filter(Target.owner_id == current_user.id)
    if target_id:
        query = query.filter(Scan.target_id == target_id)
    scans = query.order_by(Scan.created_at.desc()).limit(limit).all()
    return [_serialize(s) for s in scans]


@router.get("/{scan_id}")
def get_scan(scan_id: str, db: Session = Depends(get_db),
             current_user: User = Depends(get_current_active_user)):
    scan = db.query(Scan).join(Target).filter(
        Scan.id == scan_id, Target.owner_id == current_user.id
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return _serialize(scan, include_results=True)


@router.post("/{scan_id}/cancel")
def cancel_scan(scan_id: str, db: Session = Depends(get_db),
                current_user: User = Depends(get_current_active_user)):
    scan = db.query(Scan).join(Target).filter(
        Scan.id == scan_id, Target.owner_id == current_user.id
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status == ScanStatus.running and scan.celery_task_id:
        from app.core.celery_app import celery_app
        celery_app.control.revoke(scan.celery_task_id, terminate=True)
    scan.status = ScanStatus.cancelled
    db.commit()
    return {"message": "Scan cancelled"}


def _serialize(s: Scan, include_results: bool = False) -> dict:
    data = {
        "id": str(s.id),
        "target_id": str(s.target_id),
        "engine": s.engine.value,
        "status": s.status.value,
        "risk_score": s.risk_score,
        "started_at": s.started_at,
        "completed_at": s.completed_at,
        "created_at": s.created_at,
        "error_message": s.error_message,
    }
    if include_results:
        data.update({
            "nmap_results": s.nmap_results,
            "sslyze_results": s.sslyze_results,
            "zap_results": s.zap_results,
            "openvas_results": s.openvas_results,
            "wazuh_results": s.wazuh_results,
        })
    return data
