from datetime import datetime
from uuid import uuid4

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from backend.database import Base


class Finding(Base):
    __tablename__ = "findings"

    id = Column(String, primary_key=True, default=lambda: str(uuid4()))
    scan_id = Column(String, ForeignKey("scans.id"), nullable=False)
    vulnerability_type = Column(String(100), nullable=False)
    cwe_id = Column(String(20), nullable=True)
    severity = Column(String(20), nullable=False)  # critical, high, medium, low, info
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(200), nullable=True)
    confidence = Column(String(20), nullable=False)  # high, medium, low
    source = Column(String(20), nullable=False)  # rule, ai, both
    rule_id = Column(String(200), nullable=True)
    file_path = Column(String(500), nullable=False)
    line_start = Column(Integer, nullable=False)
    line_end = Column(Integer, nullable=False)
    vulnerable_code = Column(Text, nullable=False)
    description = Column(Text, nullable=False)
    attack_scenario = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    poc_code = Column(Text, nullable=True)
    poc_type = Column(String(50), nullable=True)
    is_false_positive = Column(Boolean, default=False)
    cve_template_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="findings")
