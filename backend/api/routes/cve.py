from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db
from backend.models import Finding
from backend.schemas import CVEProjectInfo

router = APIRouter()


@router.post("/findings/{finding_id}/generate")
async def generate_cve_template(
    finding_id: str, info: CVEProjectInfo, db: AsyncSession = Depends(get_db)
):
    finding = (
        await db.execute(select(Finding).where(Finding.id == finding_id))
    ).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    from backend.services.cve_template import build_cve_json

    template = build_cve_json(finding=finding, project_info=info)

    # Save template JSON to finding
    import json

    finding.cve_template_json = json.dumps(template, indent=2)
    await db.commit()

    return JSONResponse(content=template)


@router.get("/findings/{finding_id}")
async def get_cve_template(finding_id: str, db: AsyncSession = Depends(get_db)):
    finding = (
        await db.execute(select(Finding).where(Finding.id == finding_id))
    ).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    if not finding.cve_template_json:
        raise HTTPException(status_code=404, detail="CVE template not generated yet")

    import json

    return JSONResponse(content=json.loads(finding.cve_template_json))
