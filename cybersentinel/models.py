from __future__ import annotations

from pydantic import BaseModel, Field


class Finding(BaseModel):
    code: str
    severity: str = Field(pattern="^(info|low|medium|high)$")
    message: str


class ScanResult(BaseModel):
    target: str
    risk_score: int = Field(ge=0, le=100)
    verdict: str = Field(pattern="^(benign|suspicious|malicious)$")
    findings: list[Finding]

