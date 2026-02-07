from pathlib import Path
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_name: str = "VulSight"
    app_version: str = "1.0.0"
    debug: bool = False

    # Database
    database_url: str = "sqlite+aiosqlite:///./data/vulsight.db"

    # File storage
    upload_dir: str = "./data/scans"
    report_dir: str = "./data/reports"

    # AI
    anthropic_api_key: str = ""
    ai_model: str = "claude-sonnet-4-20250514"
    ai_max_concurrent: int = 3

    # Semgrep
    semgrep_timeout: int = 60

    # Security
    secret_key: str = "change-me"

    @property
    def base_dir(self) -> Path:
        return Path(__file__).resolve().parent.parent

    @property
    def rules_dir(self) -> Path:
        return Path(__file__).resolve().parent / "engine" / "rules"

    @property
    def report_template_dir(self) -> Path:
        return Path(__file__).resolve().parent / "templates" / "report"

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()
