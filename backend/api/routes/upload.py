import zipfile
from pathlib import Path
from typing import List
from uuid import uuid4

from fastapi import APIRouter, HTTPException, UploadFile, File
from pydantic import BaseModel

from backend.config import settings

router = APIRouter()

ALLOWED_EXTENSIONS = {
    ".py", ".php", ".js", ".jsx", ".ts", ".tsx", ".rb", ".java",
    ".c", ".cpp", ".h", ".cs", ".go", ".rs", ".swift",
    ".html", ".htm", ".xml", ".json", ".yml", ".yaml",
    ".sql", ".sh", ".bash", ".pl", ".lua",
    ".zip", ".tar", ".gz",
}
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB for zip/folder uploads
MAX_SINGLE_FILE = 10 * 1024 * 1024  # 10 MB per file


@router.post("/file")
async def upload_file(file: UploadFile):
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided")

    ext = Path(file.filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"File type '{ext}' not supported.",
        )

    content = await file.read()
    if len(content) > MAX_SINGLE_FILE:
        raise HTTPException(status_code=400, detail="File exceeds 10 MB limit")

    upload_dir = Path(settings.base_dir) / "data" / "scans" / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)

    dest = upload_dir / f"{uuid4().hex}_{file.filename}"
    dest.write_bytes(content)

    return {"file_path": str(dest), "filename": file.filename, "size": len(content)}


@router.post("/folder")
async def upload_folder(files: List[UploadFile] = File(...)):
    """Upload multiple files (simulates folder upload via webkitdirectory)."""
    if not files:
        raise HTTPException(status_code=400, detail="No files provided")

    project_dir = Path(settings.base_dir) / "data" / "scans" / "uploads" / uuid4().hex
    project_dir.mkdir(parents=True, exist_ok=True)

    total_size = 0
    file_count = 0

    for f in files:
        if not f.filename:
            continue

        content = await f.read()
        total_size += len(content)
        if total_size > MAX_FILE_SIZE:
            raise HTTPException(status_code=400, detail="Total upload exceeds 50 MB limit")

        # Preserve directory structure from webkitdirectory
        rel_path = Path(f.filename)
        # Security: prevent path traversal
        if ".." in rel_path.parts or rel_path.is_absolute():
            continue

        dest = project_dir / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
        file_count += 1

    if file_count == 0:
        raise HTTPException(status_code=400, detail="No valid files found in upload")

    return {
        "folder_path": str(project_dir),
        "file_count": file_count,
        "total_size": total_size,
    }


@router.post("/zip")
async def upload_zip(file: UploadFile):
    """Upload a ZIP file containing a project folder."""
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided")

    ext = Path(file.filename).suffix.lower()
    if ext not in {".zip"}:
        raise HTTPException(status_code=400, detail="Only .zip files are accepted")

    content = await file.read()
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=400, detail="ZIP file exceeds 50 MB limit")

    upload_id = uuid4().hex
    upload_dir = Path(settings.base_dir) / "data" / "scans" / "uploads" / upload_id
    upload_dir.mkdir(parents=True, exist_ok=True)

    zip_path = upload_dir / file.filename
    zip_path.write_bytes(content)

    # Extract ZIP
    extract_dir = upload_dir / "extracted"
    extract_dir.mkdir(exist_ok=True)

    try:
        total_extracted = 0
        with zipfile.ZipFile(str(zip_path), "r") as zf:
            for info in zf.infolist():
                # Security checks
                member_path = Path(info.filename)
                if member_path.is_absolute() or ".." in member_path.parts:
                    continue
                if info.file_size > MAX_FILE_SIZE:
                    continue

                total_extracted += info.file_size
                if total_extracted > MAX_FILE_SIZE:
                    raise HTTPException(status_code=400, detail="Extracted content exceeds 50 MB limit")

                zf.extract(info, str(extract_dir))
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="Invalid ZIP file")

    # Count extracted source files
    source_exts = {".py", ".php", ".js", ".jsx", ".ts", ".tsx", ".rb", ".java", ".c", ".cpp", ".h", ".jsp", ".erb"}
    file_count = sum(1 for p in extract_dir.rglob("*") if p.is_file() and p.suffix.lower() in source_exts)

    # Clean up zip file
    zip_path.unlink(missing_ok=True)

    return {
        "folder_path": str(extract_dir),
        "file_count": file_count,
        "total_size": total_extracted,
    }


class LocalPathInput(BaseModel):
    path: str


@router.post("/local")
async def scan_local_path(data: LocalPathInput):
    """Scan a local folder path on the server."""
    folder = Path(data.path).resolve()

    if not folder.exists():
        raise HTTPException(status_code=400, detail=f"Path does not exist: {data.path}")
    if not folder.is_dir():
        raise HTTPException(status_code=400, detail=f"Path is not a directory: {data.path}")

    # Count source files
    source_exts = {".py", ".php", ".js", ".jsx", ".ts", ".tsx", ".rb", ".java", ".c", ".cpp", ".h", ".jsp", ".erb"}
    file_count = sum(1 for p in folder.rglob("*") if p.is_file() and p.suffix.lower() in source_exts)

    if file_count == 0:
        raise HTTPException(status_code=400, detail="No source code files found in this directory")

    return {
        "folder_path": str(folder),
        "file_count": file_count,
    }


@router.post("/git")
async def clone_repo(url: str):
    from backend.services.git_cloner import clone_repository

    try:
        clone_path = await clone_repository(url)
        return {"clone_path": str(clone_path)}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
