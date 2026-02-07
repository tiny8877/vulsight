import logging
from backend.engine.rule_scanner import RawFinding

logger = logging.getLogger(__name__)

LINE_RANGE_TOLERANCE = 5


def _group_key(f: RawFinding) -> str:
    return f"{f.file_path}::{f.vulnerability_type.lower()}"


def _lines_overlap(a: RawFinding, b: RawFinding) -> bool:
    return (
        a.line_start <= b.line_end + LINE_RANGE_TOLERANCE
        and b.line_start <= a.line_end + LINE_RANGE_TOLERANCE
    )


def _merge_pair(rule_finding: RawFinding, ai_finding: RawFinding) -> RawFinding:
    return RawFinding(
        vulnerability_type=rule_finding.vulnerability_type,
        cwe_id=rule_finding.cwe_id or ai_finding.cwe_id,
        severity=_higher_severity(rule_finding.severity, ai_finding.severity),
        confidence="high",
        source="both",
        rule_id=rule_finding.rule_id,
        file_path=rule_finding.file_path,
        line_start=min(rule_finding.line_start, ai_finding.line_start),
        line_end=max(rule_finding.line_end, ai_finding.line_end),
        vulnerable_code=rule_finding.vulnerable_code or ai_finding.vulnerable_code,
        description=f"{rule_finding.description}\n\n[AI Analysis] {ai_finding.description}",
        attack_scenario=ai_finding.attack_scenario or rule_finding.attack_scenario,
        remediation=ai_finding.remediation or rule_finding.remediation,
    )


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _higher_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.get(a, 0) >= SEVERITY_ORDER.get(b, 0) else b


def deduplicate(
    rule_findings: list[RawFinding], ai_findings: list[RawFinding]
) -> list[RawFinding]:
    rule_groups: dict[str, list[RawFinding]] = {}
    for f in rule_findings:
        key = _group_key(f)
        rule_groups.setdefault(key, []).append(f)

    merged: list[RawFinding] = []
    matched_ai: set[int] = set()

    for i, ai_f in enumerate(ai_findings):
        key = _group_key(ai_f)
        if key in rule_groups:
            for rule_f in rule_groups[key]:
                if _lines_overlap(rule_f, ai_f):
                    merged.append(_merge_pair(rule_f, ai_f))
                    matched_ai.add(i)
                    rule_groups[key].remove(rule_f)
                    break

    # Add unmatched rule findings
    for group in rule_groups.values():
        merged.extend(group)

    # Add unmatched AI findings
    for i, ai_f in enumerate(ai_findings):
        if i not in matched_ai:
            merged.append(ai_f)

    logger.info(
        f"Deduplication: {len(rule_findings)} rule + {len(ai_findings)} AI "
        f"-> {len(merged)} unique findings"
    )
    return merged
