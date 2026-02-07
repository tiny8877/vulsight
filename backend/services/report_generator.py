import logging
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.models import Finding, Report, Scan

logger = logging.getLogger(__name__)


async def generate_pdf_report(
    scan_id: str,
    include_pocs: bool = True,
    include_remediation: bool = True,
    db: AsyncSession = None,
) -> Report:
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one()
    findings = (
        await db.execute(
            select(Finding)
            .where(Finding.scan_id == scan_id)
            .order_by(Finding.severity, Finding.file_path)
        )
    ).scalars().all()

    # Build HTML
    html = _build_report_html(scan, findings, include_pocs, include_remediation)

    # Generate PDF
    report_dir = Path(settings.base_dir) / "data" / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = report_dir / f"vulsight_report_{scan_id[:8]}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"

    try:
        from weasyprint import HTML

        HTML(string=html).write_pdf(str(pdf_path))
    except ImportError:
        logger.error("weasyprint not installed. Saving as HTML instead.")
        pdf_path = pdf_path.with_suffix(".html")
        pdf_path.write_text(html)

    file_size = pdf_path.stat().st_size

    report = Report(
        scan_id=scan_id,
        file_path=str(pdf_path),
        file_size=file_size,
        include_pocs=include_pocs,
        include_remediation=include_remediation,
    )
    db.add(report)
    await db.commit()
    await db.refresh(report)

    logger.info(f"Report generated: {pdf_path} ({file_size} bytes)")
    return report


SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#6b7280",
}


def _build_report_html(
    scan: Scan,
    findings: list[Finding],
    include_pocs: bool,
    include_remediation: bool,
) -> str:
    severity_counts = {}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    findings_html = ""
    for i, f in enumerate(findings, 1):
        color = SEVERITY_COLORS.get(f.severity, "#6b7280")
        findings_html += f"""
        <div class="finding">
            <h3>#{i} — {_esc(f.vulnerability_type)}
                <span class="badge" style="background:{color}">{f.severity.upper()}</span>
            </h3>
            <table class="meta">
                <tr><td><strong>CWE:</strong></td><td>{_esc(f.cwe_id or 'N/A')}</td>
                    <td><strong>CVSS:</strong></td><td>{f.cvss_score or 'N/A'}</td></tr>
                <tr><td><strong>File:</strong></td><td>{_esc(f.file_path)}</td>
                    <td><strong>Lines:</strong></td><td>{f.line_start}-{f.line_end}</td></tr>
                <tr><td><strong>Source:</strong></td><td>{f.source}</td>
                    <td><strong>Confidence:</strong></td><td>{f.confidence}</td></tr>
            </table>
            <h4>Description</h4>
            <p>{_esc(f.description)}</p>
            <h4>Vulnerable Code</h4>
            <pre><code>{_esc(f.vulnerable_code)}</code></pre>
        """
        if f.attack_scenario:
            findings_html += f"""
            <h4>Attack Scenario</h4>
            <p>{_esc(f.attack_scenario)}</p>
            """
        if include_remediation and f.remediation:
            findings_html += f"""
            <h4>Remediation</h4>
            <p>{_esc(f.remediation)}</p>
            """
        if include_pocs and f.poc_code:
            findings_html += f"""
            <h4>Proof of Concept ({_esc(f.poc_type or 'code')})</h4>
            <pre><code>{_esc(f.poc_code)}</code></pre>
            """
        findings_html += "</div>"

    summary_rows = ""
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = severity_counts.get(sev, 0)
        if count:
            color = SEVERITY_COLORS.get(sev, "#6b7280")
            summary_rows += f'<tr><td><span class="badge" style="background:{color}">{sev.upper()}</span></td><td>{count}</td></tr>'

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>VulSight Security Report</title>
<style>
    body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 40px; color: #1f2937; line-height: 1.6; }}
    h1 {{ color: #111827; border-bottom: 3px solid #3b82f6; padding-bottom: 10px; }}
    h2 {{ color: #1f2937; margin-top: 30px; }}
    .badge {{ color: white; padding: 2px 10px; border-radius: 4px; font-size: 0.8em; font-weight: bold; }}
    .finding {{ border: 1px solid #e5e7eb; border-radius: 8px; padding: 20px; margin: 20px 0; page-break-inside: avoid; }}
    .meta {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
    .meta td {{ padding: 4px 12px; border: 1px solid #f3f4f6; }}
    pre {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; overflow-x: auto; font-size: 0.85em; }}
    table {{ border-collapse: collapse; }}
    th, td {{ padding: 8px 12px; text-align: left; }}
    .header {{ text-align: center; margin-bottom: 30px; }}
    .summary {{ margin: 20px 0; }}
</style>
</head>
<body>
    <div class="header">
        <h1>VulSight Security Scan Report</h1>
        <p>Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}</p>
    </div>

    <h2>Scan Summary</h2>
    <table class="summary">
        <tr><td><strong>Scan ID:</strong></td><td>{scan.id[:8]}...</td></tr>
        <tr><td><strong>Language:</strong></td><td>{_esc(scan.language or 'N/A')}</td></tr>
        <tr><td><strong>Scan Type:</strong></td><td>{_esc(scan.scan_type)}</td></tr>
        <tr><td><strong>Files Scanned:</strong></td><td>{scan.total_files}</td></tr>
        <tr><td><strong>Lines Scanned:</strong></td><td>{scan.total_lines}</td></tr>
        <tr><td><strong>Total Findings:</strong></td><td>{len(findings)}</td></tr>
    </table>

    <h2>Severity Breakdown</h2>
    <table>
        <tr><th>Severity</th><th>Count</th></tr>
        {summary_rows}
    </table>

    <h2>Findings</h2>
    {findings_html if findings else '<p>No vulnerabilities found.</p>'}

    <div style="margin-top:40px; border-top:1px solid #e5e7eb; padding-top:10px; font-size:0.8em; color:#9ca3af;">
        Generated by VulSight — AI-Powered Source Code Vulnerability Scanner
    </div>
</body>
</html>"""
    return html


def _esc(text: str) -> str:
    if not text:
        return ""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
