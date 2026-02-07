from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db
from backend.models import Finding, Scan
from backend.schemas import ScanCreate, ScanResponse, ScanStatus

router = APIRouter()


async def _scan_response(scan: Scan, db: AsyncSession) -> ScanResponse:
    finding_count = (
        await db.execute(
            select(func.count(Finding.id)).where(Finding.scan_id == scan.id)
        )
    ).scalar() or 0
    return ScanResponse(
        id=scan.id,
        project_id=scan.project_id,
        scan_type=scan.scan_type,
        status=scan.status,
        progress_pct=scan.progress_pct,
        language=scan.language,
        input_type=scan.input_type,
        total_files=scan.total_files,
        total_lines=scan.total_lines,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        error_message=scan.error_message,
        created_at=scan.created_at,
        finding_count=finding_count,
    )


@router.post("/", response_model=ScanResponse, status_code=201)
async def create_scan(
    data: ScanCreate,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    scan = Scan(
        project_id=data.project_id,
        scan_type=data.scan_type,
        input_type=data.code_input.type,
        input_ref=data.code_input.content,
        language=data.code_input.language,
        status="queued",
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    # Import here to avoid circular imports
    from backend.engine.orchestrator import run_scan

    background_tasks.add_task(run_scan, scan.id)

    return await _scan_response(scan, db)


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: str, db: AsyncSession = Depends(get_db)):
    scan = (
        await db.execute(select(Scan).where(Scan.id == scan_id))
    ).scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return await _scan_response(scan, db)


@router.get("/{scan_id}/status", response_model=ScanStatus)
async def get_scan_status(scan_id: str, db: AsyncSession = Depends(get_db)):
    scan = (
        await db.execute(select(Scan).where(Scan.id == scan_id))
    ).scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanStatus(
        id=scan.id,
        status=scan.status,
        progress_pct=scan.progress_pct,
        error_message=scan.error_message,
    )


@router.get("/project/{project_id}", response_model=list[ScanResponse])
async def list_project_scans(project_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Scan).where(Scan.project_id == project_id).order_by(Scan.created_at.desc())
    )
    scans = result.scalars().all()
    return [await _scan_response(s, db) for s in scans]
