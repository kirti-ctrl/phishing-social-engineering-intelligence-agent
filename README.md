# AI-Based Phishing & Social Engineering Intelligence Agent with Tool Integration

A local-first, explainable cybersecurity dashboard for email/message triage and suspicious URL pattern analysis. It uses transparent heuristic rules, optional threat-intelligence tools, a Pydantic validation boundary, an allowlisted tool registry, transient API retries, and SQLite-backed history with CSV/JSON export.

> **Safety and scope:** Analysis is passive. The app does not open URLs, follow redirects, resolve DNS, fetch attachments, or execute supplied content. A live provider lookup is an external disclosure and is only performed when the analyst explicitly opts in. Do not send sensitive, private, or internal URLs to public providers.

## Features

- Email and message analysis for urgency, credential requests, payment manipulation, impersonation cues, and embedded URLs.
- URL pattern checks for IP hosts, `@` authority syntax, punycode, deep subdomains, selected high-abuse TLDs, shorteners, sensitive paths, long URLs, and HTTP.
- Explainable 0–100 heuristic risk score with LOW, MEDIUM, HIGH, and CRITICAL bands.
- Optional URLhaus, VirusTotal, PhishTank, and AbuseIPDB lookups. Results identify live, fallback, unavailable, or failed states; local fallback is never presented as a live clean result.
- `TOOL_REGISTRY` dispatch constrained by `ALLOWED_TOOLS`.
- Bounded retry for temporary provider failures; provider failures are isolated from local analysis.
- Pydantic input validation, SQLite logging, and CSV/JSON history downloads.
- Streamlit cybersecurity dashboard with provider status, analysis history, and risk visualization.

The explanation layer is local and rule-based; it is deliberately not represented as a trained machine-learning model. Indicators and explanations are generated from the visible rule set, and results are decision support—not a guarantee that a message is safe or malicious.

## Requirements

- Python 3.10+
- Windows, macOS, or Linux
- Internet access is only needed to install packages and, if opted in, query live providers.

## Setup (Windows PowerShell)

```powershell
cd "C:\Users\KIRTI\Desktop\AI based Phishing and social engineering intellingence agent"
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Add API keys to `.env` only for providers you intend to use. Keep `.env` private; it is ignored by Git. Blank API keys are supported. URLhaus works without a key, subject to availability and your explicit lookup consent.

## Run

```powershell
streamlit run app.py
```

Streamlit prints a local address, usually `http://localhost:8501`.

## Tests

```powershell
pytest -q
```

Tests use mocked HTTP responses and do not contact threat-intelligence services.

## Tool allowlist

The built-in registry keys are `urlhaus_lookup`, `virustotal_lookup`, `phishtank_lookup`, and `abuseipdb_lookup`. `ALLOWED_TOOLS` can disable one or more by omission; setting a name that is not in the built-in registry never adds a tool.

## Risk interpretation

Local rule points are capped at 100. A confirmed match from an enabled live intelligence provider contributes 35 points and appears as a separate sourced indicator. Scores below 25 are LOW, 25–54 MEDIUM, 55–79 HIGH, and 80–100 CRITICAL. A lack of indicators or provider matches is not proof that content is safe.

## Data and privacy

Analysis history is stored locally in `data/analysis_history.db` by default. Change `DATABASE_PATH` to select another location. No content is sent externally unless the analyst consents on the analysis form. URLhaus receives the hostname; VirusTotal receives the domain or literal IP; PhishTank receives the full URL; AbuseIPDB is queried only for a literal IP. The app does not resolve a hostname to obtain an IP.
# phishing-social-engineering-intelligence-agent
An explainable, local-first cybersecurity dashboard for analyzing suspicious emails, messages, and URLs. Scores risk, highlights indicators, and optionally checks threat-intelligence APIs—with explicit sharing consent and no link opening or DNS resolution. Built with Python, Streamlit, and Pydantic.
