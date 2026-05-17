$ErrorActionPreference = "Stop"

Write-Host "== CyberSentinel demo =="

Write-Host "`n1) URL scan (lookalike):"
cybersentinel scan-url "http://paypaI.com/login"

Write-Host "`n2) URL scan (benign-ish):"
cybersentinel scan-url "https://example.com/"

Write-Host "`n3) Password check:"
cybersentinel check-password "password123"

Write-Host "`n4) Email headers scan:"
cybersentinel scan-email-headers ".\samples\email_headers.txt"

Write-Host "`n5) API (start separately):"
Write-Host "   uvicorn cybersentinel.api:app --reload --port 8000"
Write-Host "   curl -Method POST http://localhost:8000/scan/url -ContentType application/json -Body '{""url"":""http://paypaI.com/login""}'"

