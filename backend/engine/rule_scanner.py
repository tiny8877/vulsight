import asyncio
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

from backend.config import settings

logger = logging.getLogger(__name__)


@dataclass
class RawFinding:
    vulnerability_type: str
    cwe_id: str | None
    severity: str
    confidence: str
    source: str  # "rule", "ai", "both"
    rule_id: str | None
    file_path: str
    line_start: int
    line_end: int
    vulnerable_code: str
    description: str
    attack_scenario: str | None = None
    remediation: str | None = None
    metadata: dict = field(default_factory=dict)


SEVERITY_MAP = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
}


async def run_semgrep(scan_dir: str, language: str) -> list[RawFinding]:
    rules_dir = Path(settings.rules_dir) / language
    if not rules_dir.exists():
        logger.warning(f"No rules found for language: {language} at {rules_dir}")
        return []

    cmd = [
        "semgrep",
        "scan",
        "--config", str(rules_dir),
        "--json",
        "--no-git-ignore",
        "--timeout", str(settings.semgrep_timeout),
        scan_dir,
    ]

    logger.info(f"Running semgrep: {' '.join(cmd)}")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=settings.semgrep_timeout + 30
        )
    except asyncio.TimeoutError:
        logger.error("Semgrep timed out")
        return []
    except FileNotFoundError:
        logger.error("Semgrep not installed. Install with: pip install semgrep")
        return []

    if stderr:
        logger.debug(f"Semgrep stderr: {stderr.decode(errors='replace')[:500]}")

    try:
        data = json.loads(stdout.decode())
    except json.JSONDecodeError:
        logger.error(f"Failed to parse semgrep output")
        return []

    findings: list[RawFinding] = []
    for result in data.get("results", []):
        extra = result.get("extra", {})
        metadata = extra.get("metadata", {})

        severity_raw = extra.get("severity", "WARNING")
        severity = SEVERITY_MAP.get(severity_raw, "medium")

        vuln_type = metadata.get("vulnerability_type", result.get("check_id", "unknown"))
        cwe = metadata.get("cwe", [])
        cwe_id = cwe[0] if isinstance(cwe, list) and cwe else (cwe if isinstance(cwe, str) else None)

        findings.append(
            RawFinding(
                vulnerability_type=vuln_type,
                cwe_id=cwe_id,
                severity=severity,
                confidence="high",
                source="rule",
                rule_id=result.get("check_id"),
                file_path=result.get("path", ""),
                line_start=result.get("start", {}).get("line", 0),
                line_end=result.get("end", {}).get("line", 0),
                vulnerable_code=extra.get("lines", ""),
                description=extra.get("message", ""),
                remediation=metadata.get("remediation"),
            )
        )

    logger.info(f"Semgrep found {len(findings)} findings")
    return findings
