from sqlalchemy import Column, String, DateTime, ForeignKey, Enum as SAEnum, Text, Boolean
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from app.database import Base
import uuid
import enum
from datetime import datetime


class AlertSeverity(str, enum.Enum):
    critical = "critical"
    high = "high"
    warning = "warning"
    info = "info"


class AlertStatus(str, enum.Enum):
    unread = "unread"
    read = "read"
    dismissed = "dismissed"


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vulnerability_id = Column(UUID(as_uuid=True), ForeignKey("vulnerabilities.id"), nullable=True)
    scan_id = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=True)

    title = Column(String, nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(SAEnum(AlertSeverity), nullable=False)
    status = Column(SAEnum(AlertStatus), default=AlertStatus.unread)
    source = Column(String, nullable=True)  # which engine triggered it

    email_sent = Column(Boolean, default=False)
    slack_sent = Column(Boolean, default=False)

    created_at = Column(DateTime, default=datetime.utcnow)
    acknowledged_at = Column(DateTime, nullable=True)

    vulnerability = relationship("Vulnerability", back_populates="alerts")
