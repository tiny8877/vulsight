from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db
from backend.models import Report, Scan
from backend.schemas import ReportCreate, ReportResponse

router = APIRouter()


@router.post("/scan/{scan_id}", response_model=ReportResponse, status_code=201)
async def generate_report(
    scan_id: str, data: ReportCreate, db: AsyncSession = Depends(get_db)
):
    scan = (
        await db.execute(select(Scan).where(Scan.id == scan_id))
    ).scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status != "completed":
        raise HTTPException(status_code=400, detail="Scan not yet completed")

    from backend.services.report_generator import generate_pdf_report

    report = await generate_pdf_report(
        scan_id=scan_id,
        include_pocs=data.include_pocs,
        include_remediation=data.include_remediation,
        db=db,
    )
    return report


@router.get("/scan/{scan_id}", response_model=list[ReportResponse])
async def list_scan_reports(scan_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Report).where(Report.scan_id == scan_id).order_by(Report.generated_at.desc())
    )
    return result.scalars().all()


@router.get("/{report_id}/download")
async def download_report(report_id: str, db: AsyncSession = Depends(get_db)):
    report = (
        await db.execute(select(Report).where(Report.id == report_id))
    ).scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    return FileResponse(
        path=report.file_path,
        filename=f"vulsight_report_{report.scan_id[:8]}.pdf",
        media_type="application/pdf",
    )
