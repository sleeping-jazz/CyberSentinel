from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlparse

from cybersentinel.models import Finding, ScanResult


_SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "top",
    "xyz",
    "click",
    "country",
    "gq",
    "work",
    "cam",
}

_BRAND_WORDS = {"paypal", "microsoft", "google", "apple", "amazon", "bank", "login", "verify"}


def scan_url(url: str) -> ScanResult:
    findings: list[Finding] = []
    parsed = urlparse(url if "://" in url else f"http://{url}")

    if parsed.scheme not in {"http", "https"}:
        findings.append(
            Finding(
                code="url_non_http_scheme",
                severity="high",
                message=f"Non-HTTP scheme detected: {parsed.scheme!r}.",
            )
        )

    hostname = (parsed.hostname or "").strip(".").lower()
    if not hostname:
        findings.append(Finding(code="url_no_host", severity="high", message="URL has no hostname."))
        return ScanResult(target=url, risk_score=100, verdict="malicious", findings=findings)

    if _is_ip_literal(hostname):
        findings.append(
            Finding(
                code="url_ip_literal",
                severity="high",
                message="Hostname is an IP literal; common in phishing/malware staging.",
            )
        )

    if parsed.username or parsed.password:
        findings.append(
            Finding(
                code="url_userinfo",
                severity="medium",
                message="URL includes userinfo (username:password@); often abused for confusion.",
            )
        )

    if "@" in parsed.netloc:
        findings.append(
            Finding(
                code="url_at_symbol",
                severity="medium",
                message="Netloc contains '@'; can be used to hide the real host from users.",
            )
        )

    if len(hostname) > 55:
        findings.append(
            Finding(
                code="url_long_host",
                severity="medium",
                message="Very long hostname; may indicate obfuscation.",
            )
        )

    labels = hostname.split(".")
    if len(labels) >= 3:
        findings.append(
            Finding(
                code="url_many_subdomains",
                severity="low",
                message="Many subdomains; sometimes used for lookalike attacks.",
            )
        )

    tld = labels[-1] if labels else ""
    if tld in _SUSPICIOUS_TLDS:
        findings.append(
            Finding(
                code="url_suspicious_tld",
                severity="medium",
                message=f"Suspicious/abused TLD: .{tld}",
            )
        )

    puny = hostname.startswith("xn--") or any(part.startswith("xn--") for part in labels)
    if puny:
        findings.append(
            Finding(
                code="url_punycode",
                severity="high",
                message="Punycode present; potential homograph attack.",
            )
        )

    if _has_mixed_scripts(hostname):
        findings.append(
            Finding(
                code="url_mixed_scripts",
                severity="high",
                message="Hostname appears to mix scripts (Latin/Cyrillic/etc.); possible homograph.",
            )
        )

    if re.search(r"[-_]{2,}", hostname):
        findings.append(
            Finding(code="url_weird_delims", severity="low", message="Repeated delimiters in hostname.")
        )

    path = parsed.path or ""
    if re.search(r"(login|verify|update|secure|account)", path, re.IGNORECASE):
        findings.append(
            Finding(
                code="url_sensitive_path_words",
                severity="low",
                message="Path contains sensitive action words (login/verify/update/etc.).",
            )
        )

    if any(word in hostname for word in _BRAND_WORDS) and tld not in {"com", "net", "org"}:
        findings.append(
            Finding(
                code="url_brand_in_nonstandard_tld",
                severity="medium",
                message="Brand-like words found with non-standard TLD; common phishing pattern.",
            )
        )

    risk_score = _score_from_findings(findings)
    verdict = _verdict_from_score(risk_score)
    return ScanResult(target=url, risk_score=risk_score, verdict=verdict, findings=findings)


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _has_mixed_scripts(hostname: str) -> bool:
    scripts: set[str] = set()
    for ch in hostname:
        if ch in ".-":
            continue
        name = unicodedata.name(ch, "")
        if not name:
            continue
        # Rough script buckets for demo purposes
        if "CYRILLIC" in name:
            scripts.add("cyrillic")
        elif "GREEK" in name:
            scripts.add("greek")
        elif "LATIN" in name:
            scripts.add("latin")
        elif "HIRAGANA" in name or "KATAKANA" in name or "CJK" in name:
            scripts.add("cjk")
        else:
            scripts.add("other")
        if len(scripts) >= 2:
            return True
    return False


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

