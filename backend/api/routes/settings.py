import os
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

router = APIRouter()

frontend_dir = Path(__file__).resolve().parent.parent.parent.parent / "frontend"
templates = Jinja2Templates(directory=str(frontend_dir / "templates"))

ENV_PATH = Path(__file__).resolve().parent.parent.parent.parent / ".env"


class SettingsUpdate(BaseModel):
    anthropic_api_key: str = ""
    ai_model: str = "claude-sonnet-4-20250514"
    ai_max_concurrent: int = 3
    semgrep_timeout: int = 60


def _read_env() -> dict[str, str]:
    env_vars = {}
    if ENV_PATH.exists():
        for line in ENV_PATH.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, _, value = line.partition("=")
                env_vars[key.strip()] = value.strip()
    return env_vars


def _write_env(env_vars: dict[str, str]):
    lines = [f"{k}={v}" for k, v in env_vars.items()]
    ENV_PATH.write_text("\n".join(lines) + "\n")


def _mask_key(key: str) -> str:
    if not key or len(key) < 12:
        return "Not Set"
    return key[:8] + "*" * (len(key) - 12) + key[-4:]


@router.get("/settings")
async def settings_page(request: Request):
    env = _read_env()
    return templates.TemplateResponse(
        "settings.html",
        {
            "request": request,
            "api_key_display": _mask_key(env.get("ANTHROPIC_API_KEY", "")),
            "has_key": bool(env.get("ANTHROPIC_API_KEY", "").startswith("sk-")),
            "ai_model": env.get("AI_MODEL", "claude-sonnet-4-20250514"),
            "ai_max_concurrent": env.get("AI_MAX_CONCURRENT", "3"),
            "semgrep_timeout": env.get("SEMGREP_TIMEOUT", "60"),
        },
    )


@router.post("/api/settings")
async def update_settings(data: SettingsUpdate):
    env = _read_env()

    # Only update API key if a new one is provided (not masked)
    if data.anthropic_api_key and not data.anthropic_api_key.startswith("sk-ant-***"):
        env["ANTHROPIC_API_KEY"] = data.anthropic_api_key

    env["DATABASE_URL"] = env.get("DATABASE_URL", "sqlite+aiosqlite:///./data/vulsight.db")
    env["UPLOAD_DIR"] = env.get("UPLOAD_DIR", "./data/scans")
    env["SECRET_KEY"] = env.get("SECRET_KEY", "change-me-to-a-random-secret")
    env["AI_MODEL"] = data.ai_model
    env["AI_MAX_CONCURRENT"] = str(data.ai_max_concurrent)
    env["SEMGREP_TIMEOUT"] = str(data.semgrep_timeout)

    _write_env(env)

    return {"status": "ok", "message": "Settings saved successfully"}
