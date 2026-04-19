from sqlalchemy import Column, String, DateTime, ForeignKey, Enum as SAEnum, Text, JSON, Float
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from app.database import Base
import uuid
import enum
from datetime import datetime


class ScanStatus(str, enum.Enum):
    pending = "pending"
    running = "running"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class ScanEngine(str, enum.Enum):
    nmap = "nmap"
    openvas = "openvas"
    zap = "zap"
    sslyze = "sslyze"
    wazuh = "wazuh"
    full = "full"


class Scan(Base):
    __tablename__ = "scans"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_id = Column(UUID(as_uuid=True), ForeignKey("targets.id"), nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    engine = Column(SAEnum(ScanEngine), nullable=False, default=ScanEngine.full)
    status = Column(SAEnum(ScanStatus), default=ScanStatus.pending)
    celery_task_id = Column(String, nullable=True)

    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Risk score 0-100 computed after scan
    risk_score = Column(Float, nullable=True)

    # Raw results stored as JSON per engine
    nmap_results = Column(JSON, nullable=True)
    openvas_results = Column(JSON, nullable=True)
    zap_results = Column(JSON, nullable=True)
    sslyze_results = Column(JSON, nullable=True)
    wazuh_results = Column(JSON, nullable=True)

    error_message = Column(Text, nullable=True)

    target = relationship("Target", back_populates="scans")
    created_by_user = relationship("User", back_populates="scans")
    vulnerabilities = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")
    report = relationship("Report", back_populates="scan", uselist=False)
