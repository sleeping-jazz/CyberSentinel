from __future__ import annotations

import math
import re

from cybersentinel.models import Finding, ScanResult


_COMMON_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("contains_year", re.compile(r"(19|20)\d{2}")),
    ("keyboard_walk", re.compile(r"(qwerty|asdf|zxcv|12345|11111)", re.IGNORECASE)),
    ("simple_substitution", re.compile(r"[@$!](?=\w)", re.IGNORECASE)),
]


def _estimate_charset_size(password: str) -> int:
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"[0-9]", password):
        size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        size += 33
    return max(size, 1)


def check_password(password: str) -> ScanResult:
    findings: list[Finding] = []

    if len(password) < 12:
        findings.append(
            Finding(code="pw_too_short", severity="high", message="Password length < 12 characters.")
        )
    elif len(password) < 16:
        findings.append(
            Finding(code="pw_ok_length", severity="low", message="Consider length ≥ 16 for better safety.")
        )

    charset = _estimate_charset_size(password)
    entropy_bits = len(password) * math.log2(charset)
    if entropy_bits < 50:
        findings.append(
            Finding(
                code="pw_low_entropy",
                severity="high",
                message=f"Estimated entropy is low (~{entropy_bits:.1f} bits).",
            )
        )
    elif entropy_bits < 70:
        findings.append(
            Finding(
                code="pw_medium_entropy",
                severity="medium",
                message=f"Estimated entropy is moderate (~{entropy_bits:.1f} bits).",
            )
        )
    else:
        findings.append(
            Finding(
                code="pw_good_entropy",
                severity="info",
                message=f"Estimated entropy is good (~{entropy_bits:.1f} bits).",
            )
        )

    for code, pattern in _COMMON_PATTERNS:
        if pattern.search(password):
            findings.append(
                Finding(
                    code=f"pw_{code}",
                    severity="medium",
                    message="Password matches a common weak pattern.",
                )
            )

    # Very small blacklist for demo (expand in hackathon if desired)
    if password.lower() in {"password", "password123", "letmein", "admin", "welcome"}:
        findings.append(
            Finding(code="pw_blacklisted", severity="high", message="Password is in a common blacklist.")
        )

    risk_score = _score_from_findings(findings)
    verdict = _verdict_from_score(risk_score)
    return ScanResult(target="password", risk_score=risk_score, verdict=verdict, findings=findings)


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

