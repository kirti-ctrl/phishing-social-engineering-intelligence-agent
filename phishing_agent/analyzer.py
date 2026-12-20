"""Explainable, local-first analysis of untrusted email and URL text."""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

from .schemas import AnalysisMode, AnalysisRequest, AnalysisResult, Indicator, RiskLevel

URL_PATTERN = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+|(?<![@\w.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>\"']*)?")
URGENCY_TERMS = (
    "urgent", "immediately", "within 24 hours", "act now", "final warning",
    "account suspended", "limited time", "unusual activity",
)
CREDENTIAL_TERMS = ("password", "sign in", "log in", "verify your account", "credentials", "one-time code", "mfa code")
PAYMENT_TERMS = ("gift card", "wire transfer", "cryptocurrency", "crypto wallet", "payment details", "bank details")
IMPERSONATION_TERMS = ("ceo", "payroll", "it support", "help desk", "administrator", "human resources")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "rebrand.ly"}
RISKY_TLDS = {"zip", "mov", "click", "top", "work", "country", "gq", "tk", "xyz"}


def _indicator(code: str, title: str, explanation: str, points: int, evidence: str = "") -> Indicator:
    return Indicator(code=code, title=title, explanation=explanation, points=points, evidence=evidence[:180])


def _extract_urls(text: str) -> list[str]:
    found = []
    for match in URL_PATTERN.findall(text):
        candidate = match.rstrip(".,;:!?)]}")
        if candidate.startswith("www."):
            candidate = f"https://{candidate}"
        elif "://" not in candidate:
            candidate = f"https://{candidate}"
        if candidate not in found:
            found.append(candidate)
    return found[:20]


def _url_indicators(url: str) -> list[Indicator]:
    parsed = urlsplit(url if "://" in url else f"https://{url}")
    host = (parsed.hostname or "").lower().rstrip(".")
    indicators: list[Indicator] = []
    if not host:
        return indicators
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        indicators.append(_indicator("ip_host", "IP address used as host", "The link uses a raw IP address instead of a recognizable domain. This can obscure the operator's identity.", 24, host))
    if "@" in parsed.netloc:
        indicators.append(_indicator("at_in_authority", "Misleading @ in URL", "An @ symbol in the URL authority can make text before it look like the real destination.", 28, parsed.netloc))
    if host.startswith("xn--") or ".xn--" in host:
        indicators.append(_indicator("punycode", "Internationalized domain encoding", "The domain contains punycode. This is not proof of abuse, but homograph lookalikes can use visually similar characters.", 18, host))
    labels = host.split(".")
    if len(labels) >= 5:
        indicators.append(_indicator("many_subdomains", "Unusually deep subdomain", "Many domain labels can make the registered domain harder to notice. Verify the actual organization-controlled domain.", 12, host))
    if labels[-1] in RISKY_TLDS:
        indicators.append(_indicator("uncommon_tld", "TLD often seen in suspicious links", "This top-level domain is frequently seen in disposable or deceptive links; the TLD alone does not establish maliciousness.", 10, f".{labels[-1]}"))
    if host in SHORTENERS:
        indicators.append(_indicator("url_shortener", "Shortened destination", "A URL shortener hides the final destination. This tool deliberately does not follow or open it.", 18, host))
    decoded_path = unquote(parsed.path).lower()
    decoded_query = unquote(parsed.query).lower()
    sensitive_terms = ("login", "verify", "password", "secure", "billing", "wallet", "account")
    term = next((term for term in sensitive_terms if term in decoded_path or term in decoded_query), None)
    if term:
        indicators.append(_indicator("sensitive_path", "Sensitive action in URL path", "The URL path or query mentions an account or credential-related action. Inspect the domain independently before interacting.", 12, term))
    if len(url) > 160:
        indicators.append(_indicator("long_url", "Unusually long URL", "A long URL may hide a destination or tracking parameters. Length by itself is not evidence of maliciousness.", 8, f"{len(url)} characters"))
    if parsed.scheme.lower() != "https":
        indicators.append(_indicator("unencrypted_scheme", "HTTP rather than HTTPS", "The URL does not specify HTTPS, so a connection would not provide normal transport encryption. It was not opened.", 8, parsed.scheme))
    return indicators


def _email_indicators(text: str) -> list[Indicator]:
    lowered = text.lower()
    indicators: list[Indicator] = []
    for terms, code, title, explanation, points in (
        (URGENCY_TERMS, "urgency", "Pressure or urgency", "The message applies time pressure or threatens account consequences. Attackers use urgency to discourage independent verification.", 14),
        (CREDENTIAL_TERMS, "credential_request", "Credential or verification-code request", "The message discusses passwords, sign-in, or verification codes. Never share credentials or one-time codes in response to an unsolicited message.", 22),
        (PAYMENT_TERMS, "payment_request", "Unusual payment request", "The message mentions a high-risk payment method or financial details. Verify payment changes through a trusted, separate channel.", 22),
        (IMPERSONATION_TERMS, "authority_impersonation", "Possible authority impersonation", "The message references a role commonly impersonated in social engineering. This wording alone does not confirm impersonation.", 10),
    ):
        matched = next((term for term in terms if term in lowered), None)
        if matched:
            indicators.append(_indicator(code, title, explanation, points, matched))
    urls = _extract_urls(text)
    if urls:
        indicators.append(_indicator("embedded_link", "Link included in message", "The message contains a URL. Check its registered domain and context; this analyzer does not visit the link.", min(12, 4 + 2 * len(urls)), ", ".join(urls[:2])))
        for url in urls:
            indicators.extend(_url_indicators(url))
    if re.search(r"(?im)^\s*(from|reply-to)\s*:", text) and re.search(r"(?im)^\s*(from|reply-to)\s*:\s*[^@\s]+@(?:gmail|outlook|yahoo)\.", text):
        indicators.append(_indicator("free_mail_sender", "Free-mail sender on business-style header", "A consumer email provider appears in a From or Reply-To header. This can be legitimate, but is unusual for many organizational notices.", 8))
    return indicators


def _risk_level(score: int) -> RiskLevel:
    if score >= 80:
        return RiskLevel.CRITICAL
    if score >= 55:
        return RiskLevel.HIGH
    if score >= 25:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def analyze(request: AnalysisRequest) -> AnalysisResult:
    """Score indicators without opening URLs, resolving domains, or running files."""
    indicators = _url_indicators(request.content) if request.mode == AnalysisMode.URL else _email_indicators(request.content)
    score = min(100, sum(item.points for item in indicators))
    level = _risk_level(score)
    summary = (
        f"Found {len(indicators)} indicator(s) in the supplied text."
        if indicators
        else "No configured suspicious patterns were found. This does not guarantee the content is safe."
    )
    return AnalysisResult(
        analysis_id=str(uuid.uuid4()),
        created_at=datetime.now(timezone.utc).isoformat(),
        mode=request.mode,
        risk_score=score,
        risk_level=level,
        verdict="Suspicious indicators found" if indicators else "No strong indicators found",
        summary=summary,
        indicators=indicators,
        source="local_rules",
    )
