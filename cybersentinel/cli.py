from __future__ import annotations

from pathlib import Path
import json

import typer

from cybersentinel.scanners.email_headers import scan_email_headers
from cybersentinel.scanners.passwords import check_password
from cybersentinel.scanners.url_risk import scan_url

app = typer.Typer(add_completion=False, help="CyberSentinel: hackathon-ready cybersecurity demo.")


def _print(result) -> None:
    typer.echo(json.dumps(result.model_dump(), indent=2))


@app.command("scan-url")
def scan_url_cmd(url: str):
    """Scan a URL for phishing-ish heuristic risk."""
    _print(scan_url(url))


@app.command("check-password")
def check_password_cmd(password: str):
    """Check a password against policy/heuristics (demo)."""
    _print(check_password(password))


@app.command("scan-email-headers")
def scan_headers_cmd(path: Path):
    """Scan raw email headers from a text file."""
    raw = path.read_text(encoding="utf-8", errors="replace")
    _print(scan_email_headers(raw))

