from datetime import datetime
from pydantic import BaseModel


class FindingResponse(BaseModel):
    id: str
    scan_id: str
    vulnerability_type: str
    cwe_id: str | None
    severity: str
    cvss_score: float | None
    cvss_vector: str | None
    confidence: str
    source: str
    rule_id: str | None
    file_path: str
    line_start: int
    line_end: int
    vulnerable_code: str
    description: str
    attack_scenario: str | None
    remediation: str | None
    poc_code: str | None
    poc_type: str | None
    is_false_positive: bool
    created_at: datetime

    class Config:
        from_attributes = True


class FindingUpdate(BaseModel):
    is_false_positive: bool | None = None
