from sqlalchemy import Column, String, DateTime, ForeignKey, Enum as SAEnum, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from app.database import Base
import uuid
import enum
from datetime import datetime


class ReportType(str, enum.Enum):
    full_vapt = "full_vapt"
    executive_summary = "executive_summary"
    rbi_compliance = "rbi_compliance"
    sebi_compliance = "sebi_compliance"
    dpdp_compliance = "dpdp_compliance"
    irdai_compliance = "irdai_compliance"


class Report(Base):
    __tablename__ = "reports"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=False)
    report_type = Column(SAEnum(ReportType), default=ReportType.full_vapt)
    file_path = Column(String, nullable=True)
    generated_at = Column(DateTime, default=datetime.utcnow)
    title = Column(String, nullable=False)
    summary = Column(Text, nullable=True)

    scan = relationship("Scan", back_populates="report")
