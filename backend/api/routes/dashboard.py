from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db
from backend.models import Finding, Project, Scan

router = APIRouter()

frontend_dir = Path(__file__).resolve().parent.parent.parent.parent / "frontend"
templates = Jinja2Templates(directory=str(frontend_dir / "templates"))


@router.get("/")
async def dashboard(request: Request, db: AsyncSession = Depends(get_db)):
    project_count = (await db.execute(select(func.count(Project.id)))).scalar() or 0
    scan_count = (await db.execute(select(func.count(Scan.id)))).scalar() or 0
    finding_count = (await db.execute(select(func.count(Finding.id)))).scalar() or 0

    severity_rows = (
        await db.execute(
            select(Finding.severity, func.count(Finding.id)).group_by(Finding.severity)
        )
    ).all()
    severity_stats = {row[0]: row[1] for row in severity_rows}

    recent_scans = (
        await db.execute(
            select(Scan).order_by(Scan.created_at.desc()).limit(10)
        )
    ).scalars().all()

    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "project_count": project_count,
            "scan_count": scan_count,
            "finding_count": finding_count,
            "severity_stats": severity_stats,
            "recent_scans": recent_scans,
        },
    )


@router.get("/scan/new")
async def new_scan_page(request: Request, db: AsyncSession = Depends(get_db)):
    projects = (await db.execute(select(Project).order_by(Project.name))).scalars().all()
    return templates.TemplateResponse(
        "scan_new.html", {"request": request, "projects": projects}
    )


@router.get("/scan/{scan_id}")
async def scan_results_page(scan_id: str, request: Request, db: AsyncSession = Depends(get_db)):
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        return templates.TemplateResponse("404.html", {"request": request}, status_code=404)

    findings = (
        await db.execute(
            select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.severity)
        )
    ).scalars().all()

    return templates.TemplateResponse(
        "scan_results.html",
        {"request": request, "scan": scan, "findings": findings},
    )


@router.get("/findings/{finding_id}")
async def finding_detail_page(finding_id: str, request: Request, db: AsyncSession = Depends(get_db)):
    finding = (
        await db.execute(select(Finding).where(Finding.id == finding_id))
    ).scalar_one_or_none()
    if not finding:
        return templates.TemplateResponse("404.html", {"request": request}, status_code=404)

    return templates.TemplateResponse(
        "finding_detail.html", {"request": request, "finding": finding}
    )


@router.get("/findings/{finding_id}/cve")
async def cve_template_page(finding_id: str, request: Request, db: AsyncSession = Depends(get_db)):
    finding = (
        await db.execute(select(Finding).where(Finding.id == finding_id))
    ).scalar_one_or_none()
    if not finding:
        return templates.TemplateResponse("404.html", {"request": request}, status_code=404)

    return templates.TemplateResponse(
        "cve_template.html", {"request": request, "finding": finding}
    )


@router.get("/projects")
async def projects_page(request: Request, db: AsyncSession = Depends(get_db)):
    projects = (
        await db.execute(select(Project).order_by(Project.created_at.desc()))
    ).scalars().all()
    return templates.TemplateResponse(
        "projects.html", {"request": request, "projects": projects}
    )
