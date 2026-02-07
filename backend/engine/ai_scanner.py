import asyncio
import json
import logging

import anthropic

from backend.config import settings
from backend.engine.rule_scanner import RawFinding

logger = logging.getLogger(__name__)

CHUNK_SIZE = 300
CHUNK_OVERLAP = 50

SCAN_PROMPT = """You are an expert security code auditor. Analyze the following {language} source code for security vulnerabilities.

FILE: {file_path}
LINES: {start_line}-{end_line}

```{language}
{code}
```

Find ALL security vulnerabilities including but not limited to:
- SQL Injection (CWE-89)
- Cross-Site Scripting / XSS (CWE-79)
- Command Injection (CWE-78)
- Path Traversal (CWE-22)
- Remote Code Execution (CWE-94)
- Server-Side Request Forgery / SSRF (CWE-918)
- Insecure Deserialization (CWE-502)
- XML External Entity / XXE (CWE-611)
- Server-Side Template Injection / SSTI (CWE-1336)
- Prototype Pollution
- NoSQL Injection
- LDAP Injection
- Authentication/Authorization flaws
- Sensitive data exposure
- Hardcoded credentials

For EACH vulnerability found, respond with a JSON array. Each element must have:
{{
  "vulnerability_type": "type name",
  "cwe_id": "CWE-XXX",
  "severity": "critical|high|medium|low|info",
  "confidence": "high|medium|low",
  "line_start": <int>,
  "line_end": <int>,
  "vulnerable_code": "the exact vulnerable code snippet",
  "description": "detailed description of the vulnerability",
  "attack_scenario": "how an attacker could exploit this",
  "remediation": "how to fix it"
}}

If no vulnerabilities are found, respond with an empty array: []

IMPORTANT: Only report REAL vulnerabilities. Do not report best-practice issues or code style problems.
Respond ONLY with the JSON array, no other text."""


def chunk_code(code: str) -> list[tuple[int, int, str]]:
    lines = code.split("\n")
    if len(lines) <= CHUNK_SIZE:
        return [(1, len(lines), code)]

    chunks = []
    start = 0
    while start < len(lines):
        end = min(start + CHUNK_SIZE, len(lines))
        chunk_lines = lines[start:end]
        chunks.append((start + 1, end, "\n".join(chunk_lines)))
        start += CHUNK_SIZE - CHUNK_OVERLAP
    return chunks


async def scan_chunk(
    client: anthropic.AsyncAnthropic,
    code: str,
    language: str,
    file_path: str,
    start_line: int,
    end_line: int,
    semaphore: asyncio.Semaphore,
) -> list[RawFinding]:
    prompt = SCAN_PROMPT.format(
        language=language,
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        code=code,
    )

    async with semaphore:
        try:
            response = await client.messages.create(
                model=settings.ai_model,
                max_tokens=4096,
                messages=[{"role": "user", "content": prompt}],
            )
        except Exception as e:
            logger.error(f"AI scan error for {file_path}:{start_line}-{end_line}: {e}")
            return []

    text = response.content[0].text.strip()

    # Extract JSON from response (handle markdown code blocks)
    if text.startswith("```"):
        text = text.split("\n", 1)[1]
        if text.endswith("```"):
            text = text[:-3]
        text = text.strip()

    try:
        results = json.loads(text)
    except json.JSONDecodeError:
        logger.warning(f"Failed to parse AI response as JSON for {file_path}:{start_line}-{end_line}")
        return []

    if not isinstance(results, list):
        return []

    findings: list[RawFinding] = []
    for r in results:
        findings.append(
            RawFinding(
                vulnerability_type=r.get("vulnerability_type", "unknown"),
                cwe_id=r.get("cwe_id"),
                severity=r.get("severity", "medium"),
                confidence=r.get("confidence", "medium"),
                source="ai",
                rule_id=None,
                file_path=file_path,
                line_start=r.get("line_start", start_line),
                line_end=r.get("line_end", end_line),
                vulnerable_code=r.get("vulnerable_code", ""),
                description=r.get("description", ""),
                attack_scenario=r.get("attack_scenario"),
                remediation=r.get("remediation"),
            )
        )

    return findings


async def run_ai_scan(
    code: str, language: str, file_path: str = "input.code"
) -> list[RawFinding]:
    if not settings.anthropic_api_key:
        logger.warning("No Anthropic API key configured, skipping AI scan")
        return []

    client = anthropic.AsyncAnthropic(api_key=settings.anthropic_api_key)
    semaphore = asyncio.Semaphore(settings.ai_max_concurrent)

    chunks = chunk_code(code)
    logger.info(f"AI scanning {file_path}: {len(chunks)} chunks")

    tasks = [
        scan_chunk(client, chunk_code_text, language, file_path, start, end, semaphore)
        for start, end, chunk_code_text in chunks
    ]

    results = await asyncio.gather(*tasks)
    all_findings: list[RawFinding] = []
    for chunk_findings in results:
        all_findings.extend(chunk_findings)

    logger.info(f"AI scan found {len(all_findings)} findings in {file_path}")
    return all_findings
