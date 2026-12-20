"""Validated input and analysis result models."""

from __future__ import annotations

from enum import Enum
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class AnalysisMode(str, Enum):
    EMAIL = "email"
    URL = "url"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AnalysisRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    mode: AnalysisMode
    content: str = Field(min_length=1, max_length=20_000)

    @field_validator("content")
    @classmethod
    def reject_empty_content(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Provide some email, message, or URL content to analyze.")
        return value

    @model_validator(mode="after")
    def validate_url_mode(self) -> "AnalysisRequest":
        if self.mode == AnalysisMode.URL:
            candidate = self.content.strip()
            parsed = urlsplit(candidate if "://" in candidate else f"https://{candidate}")
            if not parsed.hostname:
                raise ValueError("Enter a valid URL or domain name.")
            if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
                raise ValueError("Only HTTP and HTTPS URL patterns can be analyzed.")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("Remove embedded username or password credentials before analysis.")
            try:
                parsed.port
            except ValueError as exc:
                raise ValueError("The URL contains an invalid port.") from exc
        return self


class Indicator(BaseModel):
    code: str
    title: str
    explanation: str
    points: int = Field(ge=0, le=100)
    evidence: str = ""


class ProviderResult(BaseModel):
    provider: str
    status: Literal["live", "mock", "unavailable", "error"]
    summary: str
    details: dict[str, str | int | bool] = Field(default_factory=dict)


class AnalysisResult(BaseModel):
    analysis_id: str
    created_at: str
    mode: AnalysisMode
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    verdict: str
    summary: str
    indicators: list[Indicator]
    intelligence: list[ProviderResult] = Field(default_factory=list)
    source: Literal["local_rules", "local_rules_and_live_intelligence"]
