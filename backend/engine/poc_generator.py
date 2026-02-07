import json
import logging

import anthropic

from backend.config import settings
from backend.engine.rule_scanner import RawFinding

logger = logging.getLogger(__name__)

POC_PROMPT = """You are an expert penetration tester. Generate a proof-of-concept (POC) exploit for the following vulnerability.

VULNERABILITY TYPE: {vuln_type}
CWE: {cwe_id}
SEVERITY: {severity}
FILE: {file_path}
LINES: {line_start}-{line_end}

VULNERABLE CODE:
```
{vulnerable_code}
```

DESCRIPTION: {description}

Generate a working POC that demonstrates this vulnerability can be exploited. The POC should be:
1. Safe to run in a test environment
2. Clear and well-commented
3. Demonstrate the impact

Respond with JSON:
{{
  "poc_type": "curl|python|javascript|php|ruby|http_request",
  "poc_code": "the complete POC code",
  "poc_description": "brief explanation of what the POC does"
}}

Respond ONLY with the JSON object."""


async def generate_poc(finding: RawFinding) -> tuple[str | None, str | None]:
    if not settings.anthropic_api_key:
        logger.warning("No API key, skipping POC generation")
        return None, None

    client = anthropic.AsyncAnthropic(api_key=settings.anthropic_api_key)

    prompt = POC_PROMPT.format(
        vuln_type=finding.vulnerability_type,
        cwe_id=finding.cwe_id or "N/A",
        severity=finding.severity,
        file_path=finding.file_path,
        line_start=finding.line_start,
        line_end=finding.line_end,
        vulnerable_code=finding.vulnerable_code,
        description=finding.description,
    )

    try:
        response = await client.messages.create(
            model=settings.ai_model,
            max_tokens=2048,
            messages=[{"role": "user", "content": prompt}],
        )
    except Exception as e:
        logger.error(f"POC generation failed: {e}")
        return None, None

    text = response.content[0].text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1]
        if text.endswith("```"):
            text = text[:-3]
        text = text.strip()

    try:
        data = json.loads(text)
        return data.get("poc_code"), data.get("poc_type")
    except json.JSONDecodeError:
        logger.warning("Failed to parse POC response as JSON")
        return text, "raw"
