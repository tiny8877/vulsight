import logging
import re
from pathlib import Path
from uuid import uuid4

from backend.config import settings

logger = logging.getLogger(__name__)

GIT_URL_PATTERN = re.compile(
    r"^https?://[a-zA-Z0-9._\-]+/[a-zA-Z0-9._\-/]+(?:\.git)?$"
)


async def clone_repository(url: str) -> Path:
    if not GIT_URL_PATTERN.match(url):
        raise ValueError(f"Invalid git URL: {url}")

    clone_dir = Path(settings.base_dir) / "data" / "scans" / "repos" / uuid4().hex
    clone_dir.mkdir(parents=True, exist_ok=True)

    import asyncio

    cmd = ["git", "clone", "--depth", "1", "--single-branch", url, str(clone_dir)]
    logger.info(f"Cloning: {' '.join(cmd)}")

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)

    if proc.returncode != 0:
        error = stderr.decode(errors="replace")
        logger.error(f"Git clone failed: {error}")
        raise RuntimeError(f"Git clone failed: {error[:200]}")

    logger.info(f"Cloned {url} to {clone_dir}")
    return clone_dir
