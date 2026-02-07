from datetime import datetime
from uuid import uuid4

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from backend.database import Base


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True, default=lambda: str(uuid4()))
    project_id = Column(String, ForeignKey("projects.id"), nullable=False)
    scan_type = Column(String(20), nullable=False)  # hybrid, rules, ai
    status = Column(String(30), default="queued")
    progress_pct = Column(Integer, default=0)
    language = Column(String(30), nullable=True)
    input_type = Column(String(20), nullable=False)  # paste, upload, git_url
    input_ref = Column(Text, nullable=True)
    code_hash = Column(String(64), nullable=True)
    total_files = Column(Integer, default=0)
    total_lines = Column(Integer, default=0)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    project = relationship("Project", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="scan", cascade="all, delete-orphan")
