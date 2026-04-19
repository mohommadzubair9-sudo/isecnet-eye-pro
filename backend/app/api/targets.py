from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List, Optional
from pydantic import BaseModel
from app.database import get_db
from app.models.target import Target, TargetType
from app.models.user import User
from app.core.security import get_current_active_user

router = APIRouter(prefix="/api/targets", tags=["targets"])


class TargetCreate(BaseModel):
    name: str
    value: str
    target_type: TargetType
    description: Optional[str] = None
    scan_schedule: Optional[str] = None


class TargetUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    scan_schedule: Optional[str] = None
    is_active: Optional[bool] = None


@router.get("/")
def list_targets(db: Session = Depends(get_db), current_user: User = Depends(get_current_active_user)):
    targets = db.query(Target).filter(Target.owner_id == current_user.id).all()
    return [_serialize(t) for t in targets]


@router.post("/", status_code=201)
def create_target(req: TargetCreate, db: Session = Depends(get_db),
                  current_user: User = Depends(get_current_active_user)):
    target = Target(
        name=req.name,
        value=req.value,
        target_type=req.target_type,
        description=req.description,
        scan_schedule=req.scan_schedule,
        owner_id=current_user.id,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return _serialize(target)


@router.get("/{target_id}")
def get_target(target_id: str, db: Session = Depends(get_db),
               current_user: User = Depends(get_current_active_user)):
    target = db.query(Target).filter(Target.id == target_id, Target.owner_id == current_user.id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    return _serialize(target)


@router.patch("/{target_id}")
def update_target(target_id: str, req: TargetUpdate, db: Session = Depends(get_db),
                  current_user: User = Depends(get_current_active_user)):
    target = db.query(Target).filter(Target.id == target_id, Target.owner_id == current_user.id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    for field, val in req.dict(exclude_unset=True).items():
        setattr(target, field, val)
    db.commit()
    db.refresh(target)
    return _serialize(target)


@router.delete("/{target_id}", status_code=204)
def delete_target(target_id: str, db: Session = Depends(get_db),
                  current_user: User = Depends(get_current_active_user)):
    target = db.query(Target).filter(Target.id == target_id, Target.owner_id == current_user.id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    db.delete(target)
    db.commit()


def _serialize(t: Target) -> dict:
    return {
        "id": str(t.id),
        "name": t.name,
        "value": t.value,
        "target_type": t.target_type.value,
        "description": t.description,
        "scan_schedule": t.scan_schedule,
        "is_active": t.is_active,
        "last_scanned": t.last_scanned,
        "created_at": t.created_at,
    }
