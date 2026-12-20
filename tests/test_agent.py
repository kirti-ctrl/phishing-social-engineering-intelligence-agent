from __future__ import annotations

from unittest.mock import Mock

import pytest
import requests
from pydantic import ValidationError

from phishing_agent.analyzer import analyze
from phishing_agent.config import Settings, TOOL_NAMES
from phishing_agent.schemas import AnalysisMode, AnalysisRequest, RiskLevel
from phishing_agent.storage import list_results, save_result
from phishing_agent.tools import run_intelligence, urlhaus_lookup


def settings(**overrides: object) -> Settings:
    values = {
        "virustotal_api_key": "",
        "phishtank_api_key": "",
        "abuseipdb_api_key": "",
        "allowed_tools": TOOL_NAMES,
        "database_path": ":memory:",
        "request_timeout": 0.1,
        "max_retries": 2,
    }
    values.update(overrides)
    return Settings(**values)


def test_email_analysis_explains_social_engineering_indicators() -> None:
    result = analyze(
        AnalysisRequest(
            mode=AnalysisMode.EMAIL,
            content="URGENT: Verify your account password now at http://192.0.2.4/login",
        )
    )

    assert result.risk_score > 0
    assert result.risk_level in {RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL}
    assert {"urgency", "credential_request", "embedded_link", "ip_host"} <= {
        item.code for item in result.indicators
    }


def test_url_input_rejects_non_http_schemes() -> None:
    with pytest.raises(ValidationError, match="Only HTTP and HTTPS"):
        AnalysisRequest(mode=AnalysisMode.URL, content="ftp://files.example")


def test_url_input_rejects_embedded_credentials() -> None:
    with pytest.raises(ValidationError, match="embedded username or password"):
        AnalysisRequest(mode=AnalysisMode.URL, content="https://analyst:secret@example.com")


def test_empty_input_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AnalysisRequest(mode=AnalysisMode.EMAIL, content="  ")


def test_external_lookups_are_not_called_without_consent(monkeypatch: pytest.MonkeyPatch) -> None:
    request = Mock(side_effect=AssertionError("network must not be used"))
    monkeypatch.setattr("phishing_agent.tools.requests.request", request)

    results = run_intelligence("https://example.com/path", consent=False, settings=settings())

    assert request.call_count == 0
    assert results
    assert {item.status for item in results} == {"unavailable"}


def test_missing_api_keys_produce_explicit_local_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    request = Mock(side_effect=AssertionError("providers without keys should not be queried"))
    monkeypatch.setattr("phishing_agent.tools.requests.request", request)

    result = run_intelligence(
        "https://example.com",
        consent=True,
        settings=settings(allowed_tools=frozenset({"virustotal_lookup"})),
    )
    by_name = {item.provider: item for item in result}

    assert by_name["VirusTotal"].status == "mock"
    assert by_name["VirusTotal"].details["data_source"] == "local_fallback"
    assert request.call_count == 0


def test_urlhaus_live_match_is_attributed_to_the_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    response = Mock()
    response.json.return_value = {"query_status": "ok", "url_count": 2}
    response.raise_for_status.return_value = None
    request = Mock(return_value=response)
    monkeypatch.setattr("phishing_agent.tools.requests.request", request)

    result = urlhaus_lookup("https://bad.example/login", settings())

    assert result.status == "live"
    assert result.details["data_source"] == "URLhaus API"
    assert result.details["malicious_match"] is True
    assert result.details["listed_url_count"] == 2
    assert request.call_args.kwargs["data"] == {"host": "bad.example"}


def test_analysis_history_persists_structured_result(tmp_path) -> None:
    result = analyze(AnalysisRequest(mode=AnalysisMode.EMAIL, content="Please review this message."))
    database = str(tmp_path / "history.db")

    save_result(result, database)
    history = list_results(database)

    assert len(history) == 1
    assert history[0].analysis_id == result.analysis_id
    assert history[0].risk_level == RiskLevel.LOW


def test_retry_failure_falls_back_without_claiming_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    request = Mock(side_effect=requests.Timeout("simulated timeout"))
    monkeypatch.setattr("phishing_agent.tools.requests.request", request)

    result = urlhaus_lookup("https://example.com", settings())

    assert request.call_count == 3
    assert result.status == "mock"
    assert result.details["live_lookup_failed"] is True
    assert result.details["malicious_match"] is False
    assert "No live reputation result" in result.summary
