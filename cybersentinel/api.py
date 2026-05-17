from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel, Field

from cybersentinel.scanners.email_headers import scan_email_headers
from cybersentinel.scanners.passwords import check_password
from cybersentinel.scanners.url_risk import scan_url

app = FastAPI(title="CyberSentinel API", version="0.1.0")


class UrlRequest(BaseModel):
    url: str = Field(min_length=1)


class PasswordRequest(BaseModel):
    password: str = Field(min_length=1)


class HeadersRequest(BaseModel):
    raw_headers: str = Field(min_length=1)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scan/url")
def scan_url_route(req: UrlRequest):
    return scan_url(req.url)


@app.post("/scan/password")
def scan_password_route(req: PasswordRequest):
    return check_password(req.password)


@app.post("/scan/email-headers")
def scan_email_headers_route(req: HeadersRequest):
    return scan_email_headers(req.raw_headers)

