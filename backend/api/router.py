from fastapi import APIRouter

from backend.api.routes import dashboard, projects, scans, findings, reports, cve, upload, settings

api_router = APIRouter()

api_router.include_router(dashboard.router, tags=["dashboard"])
api_router.include_router(settings.router, tags=["settings"])
api_router.include_router(projects.router, prefix="/api/projects", tags=["projects"])
api_router.include_router(scans.router, prefix="/api/scans", tags=["scans"])
api_router.include_router(findings.router, prefix="/api/findings", tags=["findings"])
api_router.include_router(reports.router, prefix="/api/reports", tags=["reports"])
api_router.include_router(cve.router, prefix="/api/cve", tags=["cve"])
api_router.include_router(upload.router, prefix="/api/upload", tags=["upload"])
