from datetime import datetime, timezone

from backend.models import Finding
from backend.schemas import CVEProjectInfo


def build_cve_json(finding: Finding, project_info: CVEProjectInfo) -> dict:
    """Build a CVE JSON 5.x template from a finding."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    severity_to_cvss = {
        "critical": "CRITICAL",
        "high": "HIGH",
        "medium": "MEDIUM",
        "low": "LOW",
        "info": "LOW",
    }

    template = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.0",
        "cveMetadata": {
            "cveId": "CVE-YYYY-XXXXX",
            "assignerOrgId": project_info.assigner_org_id or "REPLACE_WITH_ORG_ID",
            "assignerShortName": project_info.assigner_short_name or "REPLACE",
            "state": "PUBLISHED",
            "dateReserved": now,
            "datePublished": now,
            "dateUpdated": now,
        },
        "containers": {
            "cna": {
                "providerMetadata": {
                    "orgId": project_info.assigner_org_id or "REPLACE_WITH_ORG_ID",
                    "shortName": project_info.assigner_short_name or "REPLACE",
                    "dateUpdated": now,
                },
                "title": f"{finding.vulnerability_type} in {project_info.product}",
                "descriptions": [
                    {
                        "lang": "en",
                        "value": finding.description,
                    }
                ],
                "affected": [
                    {
                        "vendor": project_info.vendor,
                        "product": project_info.product,
                        "versions": [
                            {
                                "version": "0",
                                "lessThanOrEqual": project_info.version,
                                "status": "affected",
                                "versionType": "custom",
                            }
                        ],
                    }
                ],
                "problemTypes": [
                    {
                        "descriptions": [
                            {
                                "lang": "en",
                                "type": "CWE",
                                "cweId": finding.cwe_id or "CWE-UNKNOWN",
                                "description": finding.vulnerability_type,
                            }
                        ]
                    }
                ],
                "impacts": [
                    {
                        "capecId": "",
                        "descriptions": [
                            {
                                "lang": "en",
                                "value": finding.attack_scenario or finding.description,
                            }
                        ],
                    }
                ],
                "metrics": [],
                "references": [],
                "credits": [],
            }
        },
    }

    # Add CVSS metrics if available
    if finding.cvss_vector and finding.cvss_score:
        template["containers"]["cna"]["metrics"].append(
            {
                "format": "CVSS",
                "scenarios": [
                    {
                        "lang": "en",
                        "value": "GENERAL",
                    }
                ],
                "cvssV3_1": {
                    "version": "3.1",
                    "vectorString": finding.cvss_vector,
                    "baseScore": finding.cvss_score,
                    "baseSeverity": severity_to_cvss.get(finding.severity, "MEDIUM"),
                },
            }
        )

    # Add repo reference if available
    if project_info.repo_url:
        template["containers"]["cna"]["references"].append(
            {
                "url": project_info.repo_url,
                "name": "Source Repository",
                "tags": ["vendor-advisory"],
            }
        )

    return template
