"""Allowlisted, opt-in threat-intelligence integrations with safe fallbacks."""

from __future__ import annotations

import ipaddress
import time
from typing import Any, Callable
from urllib.parse import urlsplit

import requests

from .config import Settings, get_settings
from .schemas import ProviderResult

USER_AGENT = "PhishingIntelligenceAgent/1.0 (defensive-analysis)"


def _request_with_retry(method: str, url: str, settings: Settings, **kwargs: Any) -> requests.Response:
    kwargs.setdefault("timeout", settings.request_timeout)
    headers = kwargs.pop("headers", {})
    headers.setdefault("User-Agent", USER_AGENT)
    for attempt in range(settings.max_retries + 1):
        try:
            response = requests.request(method, url, headers=headers, **kwargs)
            if response.status_code in {429, 500, 502, 503, 504} and attempt < settings.max_retries:
                time.sleep(0.25 * (2**attempt))
                continue
            response.raise_for_status()
            return response
        except requests.RequestException:
            if attempt >= settings.max_retries:
                raise
            time.sleep(0.25 * (2**attempt))
    raise RuntimeError("Request retry loop ended unexpectedly.")


def _mock(provider: str, reason: str) -> ProviderResult:
    return ProviderResult(
        provider=provider,
        status="mock",
        summary=f"Local fallback only: {reason}. No live reputation result was obtained.",
        details={"data_source": "local_fallback", "malicious_match": False},
    )


def _error(provider: str, message: str) -> ProviderResult:
    return ProviderResult(
        provider=provider,
        status="mock",
        summary=f"Live lookup failed ({message}); local fallback used. No live reputation result was obtained.",
        details={
            "data_source": "local_fallback",
            "fallback_reason": message,
            "live_lookup_failed": True,
            "malicious_match": False,
        },
    )


def urlhaus_lookup(target: str, settings: Settings) -> ProviderResult:
    host = (urlsplit(target if "://" in target else f"https://{target}").hostname or "").lower()
    if not host:
        return _mock("URLhaus", "no valid host was provided")
    try:
        response = _request_with_retry("POST", "https://urlhaus-api.abuse.ch/v1/host/", settings, data={"host": host})
        data = response.json()
        count = int(data.get("url_count", 0) or 0)
        found = data.get("query_status") == "ok" and count > 0
        return ProviderResult(
            provider="URLhaus",
            status="live",
            summary=f"Live URLhaus host lookup returned {count} listed URL(s)." if found else "Live URLhaus lookup returned no listed URLs for this host.",
            details={"data_source": "URLhaus API", "malicious_match": found, "listed_url_count": count},
        )
    except (requests.RequestException, ValueError, TypeError) as exc:
        return _error("URLhaus", type(exc).__name__)


def virustotal_lookup(target: str, settings: Settings) -> ProviderResult:
    if not settings.virustotal_api_key:
        return _mock("VirusTotal", "VIRUSTOTAL_API_KEY is not configured")
    parsed = urlsplit(target if "://" in target else f"https://{target}")
    host = parsed.hostname or ""
    try:
        ipaddress.ip_address(host)
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{host}"
    except ValueError:
        endpoint = f"https://www.virustotal.com/api/v3/domains/{host}"
    try:
        response = _request_with_retry("GET", endpoint, settings, headers={"x-apikey": settings.virustotal_api_key})
        stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        return ProviderResult(
            provider="VirusTotal",
            status="live",
            summary=f"Live VirusTotal reputation: {malicious} malicious and {suspicious} suspicious engine verdict(s).",
            details={"data_source": "VirusTotal API", "malicious_match": malicious > 0, "malicious_engines": malicious, "suspicious_engines": suspicious},
        )
    except (requests.RequestException, ValueError, TypeError) as exc:
        return _error("VirusTotal", type(exc).__name__)


def phishtank_lookup(target: str, settings: Settings) -> ProviderResult:
    if not settings.phishtank_api_key:
        return _mock("PhishTank", "PHISHTANK_API_KEY is not configured")
    try:
        response = _request_with_retry(
            "POST",
            "https://checkurl.phishtank.com/checkurl/",
            settings,
            data={"url": target, "format": "json", "app_key": settings.phishtank_api_key},
        )
        data = response.json().get("results", {})
        found = data.get("in_database") is True and data.get("valid") is True
        return ProviderResult(
            provider="PhishTank",
            status="live",
            summary="Live PhishTank reports this URL as a verified phishing URL." if found else "Live PhishTank returned no verified phishing match.",
            details={"data_source": "PhishTank API", "malicious_match": found},
        )
    except (requests.RequestException, ValueError, TypeError) as exc:
        return _error("PhishTank", type(exc).__name__)


def abuseipdb_lookup(target: str, settings: Settings) -> ProviderResult:
    if not settings.abuseipdb_api_key:
        return _mock("AbuseIPDB", "ABUSEIPDB_API_KEY is not configured")
    host = urlsplit(target if "://" in target else f"https://{target}").hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return _mock("AbuseIPDB", "the supplied URL does not use a literal IP address; DNS is not resolved")
    try:
        response = _request_with_retry(
            "GET",
            "https://api.abuseipdb.com/api/v2/check",
            settings,
            params={"ipAddress": host, "maxAgeInDays": "90"},
            headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
        )
        data = response.json().get("data", {})
        score = int(data.get("abuseConfidenceScore", 0) or 0)
        return ProviderResult(
            provider="AbuseIPDB",
            status="live",
            summary=f"Live AbuseIPDB abuse-confidence score: {score}/100.",
            details={"data_source": "AbuseIPDB API", "malicious_match": score >= 50, "abuse_confidence_score": score},
        )
    except (requests.RequestException, ValueError, TypeError) as exc:
        return _error("AbuseIPDB", type(exc).__name__)


Tool = Callable[[str, Settings], ProviderResult]
TOOL_REGISTRY: dict[str, Tool] = {
    "urlhaus_lookup": urlhaus_lookup,
    "virustotal_lookup": virustotal_lookup,
    "phishtank_lookup": phishtank_lookup,
    "abuseipdb_lookup": abuseipdb_lookup,
}


def run_intelligence(target: str, consent: bool, settings: Settings | None = None) -> list[ProviderResult]:
    """Run configured lookups only after explicit user consent."""
    current = settings or get_settings()
    if not consent:
        return [
            ProviderResult(
                provider=name.removesuffix("_lookup").replace("urlhaus", "URLhaus").replace("virustotal", "VirusTotal").replace("phishtank", "PhishTank").replace("abuseipdb", "AbuseIPDB"),
                status="unavailable",
                summary="Not queried. External sharing was not enabled.",
                details={"data_source": "not_queried"},
            )
            for name in sorted(TOOL_REGISTRY)
        ]
    results: list[ProviderResult] = []
    for name in sorted(TOOL_REGISTRY):
        if name not in current.allowed_tools:
            results.append(_mock(name, "tool is not in the ALLOWED_TOOLS allowlist"))
            continue
        try:
            results.append(TOOL_REGISTRY[name](target, current))
        except (requests.RequestException, ValueError, TypeError) as exc:
            results.append(_error(name, type(exc).__name__))
    return results
