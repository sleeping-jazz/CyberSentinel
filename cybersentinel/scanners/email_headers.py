from __future__ import annotations

import re

from cybersentinel.models import Finding, ScanResult


_HEADER_LINE = re.compile(r"^(?P<name>[A-Za-z0-9-]+)\s*:\s*(?P<value>.*)$")


def scan_email_headers(raw: str) -> ScanResult:
    """
    Very lightweight parsing:
    - Detect presence of Authentication-Results
    - Check for SPF/DKIM/DMARC tokens

    Input can be a pasted block of headers.
    """
    findings: list[Finding] = []

    lines = [line.rstrip("\n") for line in raw.splitlines()]
    headers: dict[str, list[str]] = {}
    current_name: str | None = None
    for line in lines:
        if not line.strip():
            continue
        if line[:1].isspace() and current_name:
            headers[current_name][-1] += " " + line.strip()
            continue
        match = _HEADER_LINE.match(line)
        if match:
            current_name = match.group("name").lower()
            headers.setdefault(current_name, []).append(match.group("value").strip())

    auth_results = " ".join(headers.get("authentication-results", []))
    if not auth_results:
        findings.append(
            Finding(
                code="eh_missing_auth_results",
                severity="medium",
                message="Missing Authentication-Results; harder to validate SPF/DKIM/DMARC outcomes.",
            )
        )
        # Still attempt to infer from Received-SPF etc.
        joined = " ".join(sum(headers.values(), []))
    else:
        joined = auth_results

    tokens = joined.lower()
    if "spf=" not in tokens and "received-spf" not in headers:
        findings.append(
            Finding(
                code="eh_missing_spf",
                severity="high",
                message="No SPF result detected in headers (or missing Authentication-Results).",
            )
        )
    if "dkim=" not in tokens:
        findings.append(
            Finding(
                code="eh_missing_dkim",
                severity="high",
                message="No DKIM result detected in headers (or missing Authentication-Results).",
            )
        )
    if "dmarc=" not in tokens:
        findings.append(
            Finding(
                code="eh_missing_dmarc",
                severity="medium",
                message="No DMARC result detected in headers (or missing Authentication-Results).",
            )
        )

    from_header = " ".join(headers.get("from", []))
    if from_header and ("@" in from_header) and ("<" not in from_header):
        findings.append(
            Finding(
                code="eh_from_unstructured",
                severity="low",
                message="From header is unstructured; consider parsing and validating display name/address.",
            )
        )

    risk_score = _score_from_findings(findings)
    verdict = _verdict_from_score(risk_score)
    return ScanResult(target="email_headers", risk_score=risk_score, verdict=verdict, findings=findings)


def _score_from_findings(findings: list[Finding]) -> int:
    points = 0
    for f in findings:
        points += {"info": 0, "low": 5, "medium": 15, "high": 30}[f.severity]
    return max(0, min(100, points))


def _verdict_from_score(score: int) -> str:
    if score >= 70:
        return "malicious"
    if score >= 35:
        return "suspicious"
    return "benign"

