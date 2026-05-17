# CyberSentinel (Hackathon Starter)

CyberSentinel is a small, demo-friendly cybersecurity project that you can ship in a hackathon weekend:

- **URL risk scanning** (heuristics for phishing / lookalikes / suspicious patterns)
- **Email header quick checks** (basic SPF/DKIM/DMARC presence parsing from raw headers)
- **Password strength checks** (policy + entropy-ish heuristics)
- **API + CLI** so you can demo via terminal *and* a simple web call

## Quickstart

### 1) Create a virtualenv and install dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

### 2) Run the CLI

```powershell
cybersentinel scan-url "http://paypaI.com/login"
cybersentinel check-password "CorrectHorseBatteryStaple!"
cybersentinel scan-email-headers .\samples\email_headers.txt
```

### 3) Run the API

```powershell
uvicorn cybersentinel.api:app --reload --port 8000
```

Try:

```powershell
curl -Method POST "http://localhost:8000/scan/url" -ContentType "application/json" -Body "{\"url\":\"http://paypaI.com/login\"}"
```

## Demo idea (2–3 minutes)

1. Scan a few URLs (legit + lookalike) and show risk reasons.
2. Paste “suspicious” email headers and show missing authentication signals.
3. Show a password check and explain what to fix.
4. Call the API endpoint from curl/Postman to prove it’s productizable.

## Project structure

- `cybersentinel/` library + API
- `tests/` pytest tests for core rules
- `samples/` demo inputs you can expand

## Hackathon extension ideas

- Add a small **React UI** that calls the API.
- Add **IOC enrichment** (VirusTotal / URLhaus / AbuseIPDB) behind optional API keys.
- Add **browser automation** to screenshot and diff brand lookalike pages.
- Add **report generation** to PDF/HTML and a “share link”.

## Disclaimer

This project ships **heuristics** for educational/demo purposes; it is not a substitute for a production-grade detection pipeline.

