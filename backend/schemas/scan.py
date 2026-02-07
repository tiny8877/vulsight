from datetime import datetime
from pydantic import BaseModel


class CodeInput(BaseModel):
    type: str  # paste, upload, git_url
    content: str  # code text, file path, or git URL
    language: str | None = None  # auto-detect if None


class ScanCreate(BaseModel):
    project_id: str
    scan_type: str = "hybrid"  # hybrid, rules, ai
    code_input: CodeInput


class ScanResponse(BaseModel):
    id: str
    project_id: str
    scan_type: str
    status: str
    progress_pct: int
    language: str | None
    input_type: str
    total_files: int
    total_lines: int
    started_at: datetime | None
    completed_at: datetime | None
    error_message: str | None
    created_at: datetime
    finding_count: int = 0

    class Config:
        from_attributes = True


class ScanStatus(BaseModel):
    id: str
    status: str
    progress_pct: int
    error_message: str | None = None
