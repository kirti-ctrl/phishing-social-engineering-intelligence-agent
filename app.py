"""Streamlit dashboard for the local-first phishing intelligence agent."""

from __future__ import annotations

import html

import pandas as pd
import streamlit as st

from phishing_agent.analyzer import _extract_urls, analyze
from phishing_agent.config import get_settings
from phishing_agent.schemas import AnalysisMode, AnalysisRequest, AnalysisResult, Indicator, RiskLevel
from phishing_agent.storage import list_results, save_result
from phishing_agent.tools import run_intelligence

st.set_page_config(
    page_title="Sentinel | Phishing Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

PALETTE = {"LOW": "#22c55e", "MEDIUM": "#eab308", "HIGH": "#f97316", "CRITICAL": "#ef4444"}
settings = get_settings()

st.markdown(
    """
    <style>
    :root { --ink:#e7edf7; --muted:#93a4ba; --panel:#111c2c; --edge:#203047; --cyan:#42d7d0; }
    .stApp { background: radial-gradient(ellipse at 75% -20%, #19314a 0, #0a1220 48%, #080e18 100%); color:var(--ink); font-family:Inter,'Segoe UI',sans-serif; }
    h1,h2,h3 { font-family:Inter,'Segoe UI',sans-serif !important; color:#f1f5fb !important; }
    [data-testid="stSidebar"] { background:#0b1422; border-right:1px solid var(--edge); }
    [data-testid="stMetric"] { background:linear-gradient(145deg,#142238,#101a29); border:1px solid var(--edge); padding:17px 20px; border-radius:14px; }
    [data-testid="stMetricLabel"] { color:var(--muted) !important; }
    [data-testid="stMetricValue"] { color:#f2f7ff !important; }
    .hero { border:1px solid #263a52; border-radius:18px; padding:24px 28px; background:linear-gradient(110deg,rgba(20,43,65,.92),rgba(14,26,42,.75)); margin-bottom:22px; }
    .eyebrow { color:#42d7d0; text-transform:uppercase; letter-spacing:.15em; font-size:.75rem; font-weight:700; }
    .muted { color:#9aabc0; }
    .risk-card { border:1px solid #26364a; border-radius:14px; padding:18px 20px; background:#101a29; margin:8px 0 14px; }
    .indicator { border-left:3px solid #f97316; background:#111c2c; border-radius:4px 12px 12px 4px; padding:14px 16px; margin:10px 0; }
    .indicator-title { font-weight:700; color:#f1f5fb; margin-bottom:4px; }
    .indicator-copy { color:#aab8ca; font-size:.94rem; }
    div.stButton > button[kind="primary"] { background:#16a5a4; border:0; color:#06131c; font-weight:700; }
    </style>
    """,
    unsafe_allow_html=True,
)

with st.sidebar:
    st.markdown("## 🛡️ Sentinel")
    st.caption("PHISHING INTELLIGENCE AGENT")
    page = st.radio(
        "Navigate",
        ["Overview", "Email analysis", "URL analysis", "Threat intelligence", "Analysis history"],
        label_visibility="collapsed",
        key="navigation",
    )
    st.divider()
    st.markdown("**API connectivity**")
    st.caption("Local heuristic engine · Ready")
    api_states = [
        ("URLhaus", "No API key"),
        ("VirusTotal", "Configured" if settings.virustotal_api_key else "API key not set"),
        ("PhishTank", "Configured" if settings.phishtank_api_key else "API key not set"),
        ("AbuseIPDB", "Configured" if settings.abuseipdb_api_key else "API key not set"),
    ]
    for provider, state in api_states:
        st.markdown(f"<div class='muted' style='font-size:.84rem'>● &nbsp;{provider} <span style='float:right'>{state}</span></div>", unsafe_allow_html=True)
    st.divider()
    st.caption("URLs are analyzed as text only. No link is opened, resolved, or followed.")

st.markdown(
    "<div class='hero'><div class='eyebrow'>Defensive threat analysis</div>"
    "<h1 style='margin:7px 0 5px'>Phishing & Social Engineering Intelligence</h1>"
    "<div class='muted'>Explainable, local-first analysis for suspicious messages and links.</div></div>",
    unsafe_allow_html=True,
)


def _risk_color(level: RiskLevel) -> str:
    return PALETTE[level.value]


def _render_result(result: AnalysisResult) -> None:
    color = _risk_color(result.risk_level)
    left, right = st.columns([1.1, 2.4], gap="large")
    with left:
        st.markdown(
            f"<div class='risk-card'><div class='eyebrow'>Risk assessment</div>"
            f"<div style='font:700 3.2rem Inter,Segoe UI,sans-serif;color:{color};line-height:1.2'>{result.risk_score}<span style='font-size:1.1rem;color:#91a2b8'> / 100</span></div>"
            f"<div style='color:{color};font-weight:700;letter-spacing:.08em'>{result.risk_level.value}</div>"
            f"<p class='muted'>{result.summary}</p></div>",
            unsafe_allow_html=True,
        )
        st.progress(result.risk_score / 100, text=f"{result.risk_level.value} threat level")
        st.caption("Risk score is a heuristic signal, not proof of maliciousness.")
    with right:
        st.subheader("What we found")
        if not result.indicators:
            st.info("No strong indicators found in the configured rules. This does not guarantee safety.")
        for item in result.indicators:
            evidence = f"<br><span class='muted'>Evidence: {html.escape(item.evidence)}</span>" if item.evidence else ""
            st.markdown(
                f"<div class='indicator'><div class='indicator-title'>{html.escape(item.title)} <span style='color:#f97316;font-size:.8rem'>+{item.points}</span></div>"
                f"<div class='indicator-copy'>{html.escape(item.explanation)}{evidence}</div></div>",
                unsafe_allow_html=True,
            )
    st.subheader("Threat intelligence")
    st.caption("Live results are separated from local fallback data. A fallback is not a clean bill of health.")
    if not result.intelligence:
        st.info("Threat-intelligence providers were not queried.")
    cols = st.columns(2)
    for index, intel in enumerate(result.intelligence):
        badge_color = {"live": "#22c55e", "mock": "#eab308", "error": "#f97316", "unavailable": "#91a2b8"}[intel.status]
        with cols[index % 2]:
            st.markdown(
                f"<div class='risk-card'><b>{html.escape(intel.provider)}</b> <span style='color:{badge_color};float:right'>{intel.status.upper()}</span>"
                f"<p class='muted' style='margin:10px 0 0'>{html.escape(intel.summary)}</p></div>",
                unsafe_allow_html=True,
            )


def _analyze_form(mode: AnalysisMode) -> None:
    is_email = mode == AnalysisMode.EMAIL
    st.subheader("Analyze an email or message" if is_email else "Inspect a URL or domain")
    st.caption(
        "Paste the message text, including headers if available. Avoid including real passwords, one-time codes, or private personal data."
        if is_email
        else "Pattern checks are performed locally. The link will not be opened or followed."
    )
    with st.form(f"analysis_{mode.value}"):
        content = st.text_area(
            "Message content" if is_email else "URL or domain",
            height=210 if is_email else 100,
            placeholder="Paste suspicious content here..." if is_email else "https://example.com/sign-in",
            max_chars=20_000,
        )
        external_consent = st.checkbox(
            "I consent to sharing this URL/domain with the enabled threat-intelligence providers.",
            value=False,
            help="The complete URL may be sent to PhishTank when configured. Other providers receive the host or domain. No provider is contacted without this selection.",
        )
        submitted = st.form_submit_button("Run analysis", type="primary", use_container_width=True)
    if submitted:
        try:
            request = AnalysisRequest(mode=mode, content=content)
            result = analyze(request)
            target = request.content if mode == AnalysisMode.URL else next(iter(_extract_urls(request.content)), "")
            if target:
                # The consent option is the sole gate for sending any indicator externally.
                result.intelligence = run_intelligence(target, external_consent, settings)
                matched = [p for p in result.intelligence if p.status == "live" and p.details.get("malicious_match") is True]
                for provider in matched:
                    result.indicators.append(
                        Indicator(
                            code=f"intel_{provider.provider.lower()}",
                            title=f"Threat-intelligence match: {provider.provider}",
                            explanation=provider.summary,
                            points=35,
                            evidence=f"Live result from {provider.details.get('data_source', provider.provider)}",
                        )
                    )
                if matched:
                    result.risk_score = min(100, result.risk_score + 35 * len(matched))
                    result.risk_level = (
                        RiskLevel.CRITICAL if result.risk_score >= 80 else
                        RiskLevel.HIGH if result.risk_score >= 55 else
                        RiskLevel.MEDIUM if result.risk_score >= 25 else RiskLevel.LOW
                    )
                    result.verdict = "Suspicious indicators and live intelligence match"
                if any(provider.status == "live" for provider in result.intelligence):
                    result.source = "local_rules_and_live_intelligence"
            save_result(result, settings.database_path)
            st.session_state["current_result"] = result
            st.success("Analysis complete and saved to local history.")
        except Exception as exc:
            st.error(f"Could not complete analysis safely: {type(exc).__name__}: {exc}")
    result = st.session_state.get("current_result")
    if result:
        st.divider()
        _render_result(result)


if page == "Overview":
    history = []
    history_error = None
    try:
        history = list_results(settings.database_path, 200)
    except Exception as exc:
        history_error = f"{type(exc).__name__}: {exc}"
    total = len(history)
    high_count = sum(item.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL} for item in history)
    average = round(sum(item.risk_score for item in history) / total) if total else 0
    c1, c2, c3 = st.columns(3)
    c1.metric("Analyses recorded", total)
    c2.metric("High / critical", high_count)
    c3.metric("Average risk score", average)
    if history_error:
        st.error(f"History could not be loaded: {history_error}")
    st.subheader("Start an investigation")
    a, b = st.columns(2)
    with a:
        st.markdown("### ✉️ Email & message triage")
        st.write("Identify urgency, credential requests, payment manipulation, and embedded links.")
        if st.button("Analyze a message →", use_container_width=True):
            st.session_state["navigation"] = "Email analysis"
            st.rerun()
    with b:
        st.markdown("### 🔗 URL pattern analysis")
        st.write("Inspect domains and URL structure without resolving or opening the destination.")
        if st.button("Inspect a URL →", use_container_width=True):
            st.session_state["navigation"] = "URL analysis"
            st.rerun()
    st.markdown(
        "<div class='risk-card'><b>How to interpret results</b><p class='muted'>"
        "Scores are based on transparent local rules and optional live provider matches. A low score is not a guarantee of safety; "
        "a suspicious pattern is not proof of maliciousness. Verify requests through a known, independent channel.</p></div>",
        unsafe_allow_html=True,
    )
elif page == "Email analysis":
    _analyze_form(AnalysisMode.EMAIL)
elif page == "URL analysis":
    _analyze_form(AnalysisMode.URL)
elif page == "Threat intelligence":
    st.subheader("Provider configuration & privacy")
    st.write("External lookups are disabled unless you explicitly check the consent box in an analysis form.")
    st.warning("PhishTank receives the complete submitted URL when enabled. Other provider lookups use a domain or literal IP. Never submit sensitive/private URLs.")
    st.markdown("| Provider | Credentials | Data sent |\n|---|---|---|\n| URLhaus | No key | Hostname |\n| VirusTotal | `VIRUSTOTAL_API_KEY` | Domain or literal IP |\n| PhishTank | `PHISHTANK_API_KEY` | Complete URL |\n| AbuseIPDB | `ABUSEIPDB_API_KEY` | Literal IP only; no DNS resolution |")
    st.caption("Keys are loaded from the server-side .env file and are never rendered into the browser interface.")
elif page == "Analysis history":
    st.subheader("Analysis history")
    try:
        history = list_results(settings.database_path, 500)
        if history:
            frame = pd.DataFrame(
                [
                    {
                        "Time (UTC)": item.created_at,
                        "Type": item.mode.value.title(),
                        "Risk": item.risk_level.value,
                        "Score": item.risk_score,
                        "Verdict": item.verdict,
                        "Indicators": len(item.indicators),
                        "Analysis ID": item.analysis_id,
                    }
                    for item in history
                ]
            )
            st.dataframe(frame, use_container_width=True, hide_index=True)
            col1, col2 = st.columns(2)
            col1.download_button("Download CSV", frame.to_csv(index=False).encode("utf-8"), "analysis-history.csv", "text/csv", use_container_width=True)
            json_data = "[\n" + ",\n".join(item.model_dump_json(indent=2) for item in history) + "\n]"
            col2.download_button("Download JSON", json_data.encode("utf-8"), "analysis-history.json", "application/json", use_container_width=True)
        else:
            st.info("No analyses recorded yet. Start an email or URL analysis to populate this view.")
    except Exception as exc:
        st.error(f"History is unavailable: {type(exc).__name__}: {exc}")
