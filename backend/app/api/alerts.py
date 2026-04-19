from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.alert import Alert, AlertStatus
from app.models.user import User
from app.core.security import get_current_active_user
from datetime import datetime

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


@router.get("/")
def list_alerts(status: str = None, limit: int = 50, db: Session = Depends(get_db),
                current_user: User = Depends(get_current_active_user)):
    query = db.query(Alert)
    if status:
        query = query.filter(Alert.status == status)
    alerts = query.order_by(Alert.created_at.desc()).limit(limit).all()
    return [_serialize(a) for a in alerts]


@router.post("/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: str, db: Session = Depends(get_db),
                      current_user: User = Depends(get_current_active_user)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = AlertStatus.read
    alert.acknowledged_at = datetime.utcnow()
    db.commit()
    return {"message": "Alert acknowledged"}


@router.post("/acknowledge-all")
def acknowledge_all(db: Session = Depends(get_db),
                    current_user: User = Depends(get_current_active_user)):
    db.query(Alert).filter(Alert.status == AlertStatus.unread).update({
        "status": AlertStatus.read,
        "acknowledged_at": datetime.utcnow(),
    })
    db.commit()
    return {"message": "All alerts acknowledged"}


def _serialize(a: Alert) -> dict:
    return {
        "id": str(a.id),
        "title": a.title,
        "message": a.message,
        "severity": a.severity.value,
        "status": a.status.value,
        "source": a.source,
        "created_at": a.created_at,
        "acknowledged_at": a.acknowledged_at,
        "vulnerability_id": str(a.vulnerability_id) if a.vulnerability_id else None,
    }
