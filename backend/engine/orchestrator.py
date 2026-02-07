import logging
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import async_session
from backend.engine.ai_scanner import run_ai_scan
from backend.engine.deduplicator import deduplicate
from backend.engine.language_detector import detect_language
from backend.engine.poc_generator import generate_poc
from backend.engine.rule_scanner import RawFinding, run_semgrep
from backend.engine.severity import score_all
from backend.models import Finding, Scan

logger = logging.getLogger(__name__)


async def _update_scan(db: AsyncSession, scan_id: str, **kwargs):
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one()
    for k, v in kwargs.items():
        setattr(scan, k, v)
    await db.commit()


async def _get_code_and_files(scan: Scan) -> list[tuple[str, str]]:
    """Returns list of (file_path, code_content) tuples."""
    if scan.input_type == "paste":
        return [("input.code", scan.input_ref or "")]

    scan_path = Path(scan.input_ref) if scan.input_ref else None
    if not scan_path or not scan_path.exists():
        return []

    if scan_path.is_file():
        return [(str(scan_path), scan_path.read_text(errors="replace"))]

    # Directory (uploaded files or git clone)
    files = []
    for p in scan_path.rglob("*"):
        if p.is_file() and p.suffix in {
            ".php", ".js", ".jsx", ".ts", ".tsx", ".py", ".rb", ".java",
            ".c", ".cpp", ".h", ".jsp", ".erb", ".phtml",
        }:
            try:
                content = p.read_text(errors="replace")
                files.append((str(p), content))
            except Exception:
                continue
    return files


async def run_scan(scan_id: str):
    async with async_session() as db:
        scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        if not scan:
            logger.error(f"Scan {scan_id} not found")
            return

        try:
            await _update_scan(db, scan_id, status="running", started_at=datetime.utcnow(), progress_pct=5)

            # Get code files
            files = await _get_code_and_files(scan)
            if not files:
                await _update_scan(db, scan_id, status="failed", error_message="No code files found")
                return

            total_lines = sum(code.count("\n") + 1 for _, code in files)
            await _update_scan(db, scan_id, total_files=len(files), total_lines=total_lines, progress_pct=10)

            # Detect language
            language = scan.language
            if not language:
                language = detect_language(file_path=files[0][0], code=files[0][1])
            if not language:
                language = "python"  # fallback
            await _update_scan(db, scan_id, language=language, progress_pct=15)

            all_findings: list[RawFinding] = []

            # Rule scanning (semgrep)
            if scan.scan_type in ("hybrid", "rules"):
                await _update_scan(db, scan_id, progress_pct=20)
                if scan.input_type == "paste":
                    # Write paste to temp file for semgrep
                    from backend.config import settings
                    tmp_dir = Path(settings.base_dir) / "data" / "scans" / "tmp" / scan_id
                    tmp_dir.mkdir(parents=True, exist_ok=True)
                    ext_map = {"php": ".php", "javascript": ".js", "python": ".py", "ruby": ".rb", "java": ".java"}
                    ext = ext_map.get(language, ".txt")
                    tmp_file = tmp_dir / f"input{ext}"
                    tmp_file.write_text(files[0][1])
                    rule_findings = await run_semgrep(str(tmp_dir), language)
                else:
                    rule_findings = await run_semgrep(scan.input_ref, language)

                all_findings.extend(rule_findings)
                await _update_scan(db, scan_id, progress_pct=40)

            # AI scanning
            ai_findings: list[RawFinding] = []
            if scan.scan_type in ("hybrid", "ai"):
                await _update_scan(db, scan_id, progress_pct=45)
                for i, (fpath, code) in enumerate(files):
                    pct = 45 + int((i / max(len(files), 1)) * 30)
                    await _update_scan(db, scan_id, progress_pct=pct)
                    chunk_findings = await run_ai_scan(code, language, fpath)
                    ai_findings.extend(chunk_findings)

                await _update_scan(db, scan_id, progress_pct=75)

            # Deduplicate
            if scan.scan_type == "hybrid":
                merged = deduplicate(
                    [f for f in all_findings if f.source == "rule"],
                    ai_findings,
                )
            elif scan.scan_type == "rules":
                merged = all_findings
            else:
                merged = ai_findings

            # Score severity / CVSS
            merged = score_all(merged)
            await _update_scan(db, scan_id, progress_pct=80)

            # Generate POCs for high/critical findings
            for i, f in enumerate(merged):
                if f.severity in ("critical", "high") and not f.metadata.get("skip_poc"):
                    poc_code, poc_type = await generate_poc(f)
                    f.metadata["poc_code"] = poc_code
                    f.metadata["poc_type"] = poc_type

            await _update_scan(db, scan_id, progress_pct=90)

            # Save findings to database
            for f in merged:
                db_finding = Finding(
                    scan_id=scan_id,
                    vulnerability_type=f.vulnerability_type,
                    cwe_id=f.cwe_id,
                    severity=f.severity,
                    cvss_score=f.metadata.get("cvss_score"),
                    cvss_vector=f.metadata.get("cvss_vector"),
                    confidence=f.confidence,
                    source=f.source,
                    rule_id=f.rule_id,
                    file_path=f.file_path,
                    line_start=f.line_start,
                    line_end=f.line_end,
                    vulnerable_code=f.vulnerable_code,
                    description=f.description,
                    attack_scenario=f.attack_scenario,
                    remediation=f.remediation,
                    poc_code=f.metadata.get("poc_code"),
                    poc_type=f.metadata.get("poc_type"),
                )
                db.add(db_finding)

            await db.commit()

            await _update_scan(
                db, scan_id,
                status="completed",
                completed_at=datetime.utcnow(),
                progress_pct=100,
            )
            logger.info(f"Scan {scan_id} completed with {len(merged)} findings")

        except Exception as e:
            logger.exception(f"Scan {scan_id} failed: {e}")
            await _update_scan(
                db, scan_id,
                status="failed",
                error_message=str(e),
                completed_at=datetime.utcnow(),
            )
