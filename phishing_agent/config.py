"""Environment-backed configuration for the analysis agent."""

from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    """Application settings; secrets are read only on the server side."""

    virustotal_api_key: str
    phishtank_api_key: str
    abuseipdb_api_key: str
    allowed_tools: frozenset[str]
    database_path: str
    request_timeout: float
    max_retries: int


TOOL_NAMES = frozenset(
    {"urlhaus_lookup", "virustotal_lookup", "phishtank_lookup", "abuseipdb_lookup"}
)


def get_settings() -> Settings:
    configured_tools = os.getenv("ALLOWED_TOOLS", ",".join(sorted(TOOL_NAMES)))
    requested_tools = frozenset(
        name.strip() for name in configured_tools.split(",") if name.strip()
    )
    return Settings(
        virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
        phishtank_api_key=os.getenv("PHISHTANK_API_KEY", "").strip(),
        abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY", "").strip(),
        allowed_tools=requested_tools & TOOL_NAMES,
        database_path=os.getenv("DATABASE_PATH", "data/analysis_history.db"),
        request_timeout=5.0,
        max_retries=2,
    )
