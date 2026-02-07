import hashlib
import logging
import shutil
import zipfile
from pathlib import Path
from uuid import uuid4

from backend.config import settings

logger = logging.getLogger(__name__)

MAX_EXTRACT_SIZE = 50 * 1024 * 1024  # 50 MB


async def save_uploaded_file(content: bytes, filename: str) -> Path:
    upload_dir = Path(settings.base_dir) / "data" / "scans" / "uploads" / uuid4().hex
    upload_dir.mkdir(parents=True, exist_ok=True)

    dest = upload_dir / filename
    dest.write_bytes(content)
    logger.info(f"Saved uploaded file: {dest} ({len(content)} bytes)")
    return dest


async def extract_zip(zip_path: Path) -> Path:
    extract_dir = zip_path.parent / "extracted"
    extract_dir.mkdir(exist_ok=True)

    total_size = 0
    with zipfile.ZipFile(str(zip_path), "r") as zf:
        for info in zf.infolist():
            total_size += info.file_size
            if total_size > MAX_EXTRACT_SIZE:
                raise ValueError("Archive exceeds 50 MB extraction limit")
            # Prevent path traversal
            member_path = Path(info.filename)
            if member_path.is_absolute() or ".." in member_path.parts:
                raise ValueError(f"Unsafe path in archive: {info.filename}")

        zf.extractall(str(extract_dir))

    logger.info(f"Extracted zip to {extract_dir}")
    return extract_dir


def compute_hash(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()


def cleanup_scan_files(scan_id: str):
    tmp_dir = Path(settings.base_dir) / "data" / "scans" / "tmp" / scan_id
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir, ignore_errors=True)
        logger.info(f"Cleaned up temp files for scan {scan_id}")
