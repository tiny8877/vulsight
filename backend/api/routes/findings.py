from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db
from backend.models import Finding
from backend.schemas import FindingResponse, FindingUpdate

router = APIRouter()


@router.get("/scan/{scan_id}", response_model=list[FindingResponse])
async def list_scan_findings(
    scan_id: str,
    severity: str | None = Query(None),
    source: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
):
    query = select(Finding).where(Finding.scan_id == scan_id)
    if severity:
        query = query.where(Finding.severity == severity)
    if source:
        query = query.where(Finding.source == source)
    query = query.order_by(Finding.severity, Finding.file_path)

    result = await db.execute(query)
    return result.scalars().all()


@router.get("/{finding_id}", response_model=FindingResponse)
async def get_finding(finding_id: str, db: AsyncSession = Depends(get_db)):
    finding = (
        await db.execute(select(Finding).where(Finding.id == finding_id))
    ).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.patch("/{finding_id}", response_model=FindingResponse)
async def update_finding(
    finding_id: str, data: FindingUpdate, db: AsyncSession = Depends(get_db)
):
    finding = (
        await db.execute(select(Finding).where(Finding.id == finding_id))
    ).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    if data.is_false_positive is not None:
        finding.is_false_positive = data.is_false_positive

    await db.commit()
    await db.refresh(finding)
    return finding
