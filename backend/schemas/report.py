from datetime import datetime
from pydantic import BaseModel


class ReportCreate(BaseModel):
    include_pocs: bool = True
    include_remediation: bool = True


class ReportResponse(BaseModel):
    id: str
    scan_id: str
    file_path: str
    file_size: int | None
    include_pocs: bool
    include_remediation: bool
    generated_at: datetime

    class Config:
        from_attributes = True
