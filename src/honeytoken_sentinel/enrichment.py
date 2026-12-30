"""Telemetry enrichment and automated/AI-agent actor classification."""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime

from honeytoken_sentinel.models import (
    ActorClassification,
    Honeytoken,
    Severity,
    TokenType,
    TriggerEvent,
)

AI_AGENT_UA_PATTERNS = re.compile(
    r"(langchain|autogpt|crewai|openai|anthropic|claude|mcp-client|agentic|"
    r"python-httpx|httpx|aiohttp|playwright|puppeteer|headlesschrome|selenium)",
    re.IGNORECASE,
)

SCANNER_UA_PATTERNS = re.compile(
    r"(nuclei|sqlmap|nikto|gobuster|ffuf|feroxbuster|dirbuster|masscan|"
    r"nmap|zgrab|curl/|wget/|python-requests|go-http-client|burp|zap)",
    re.IGNORECASE,
)

BROWSER_UA_PATTERNS = re.compile(
    r"(mozilla/5\.0.*(chrome|firefox|safari|edg)/)",
    re.IGNORECASE,
)

SENSITIVE_HEADER_KEYS = {"authorization", "x-api-key", "cookie", "proxy-authorization"}


def sanitize_headers(raw_headers: dict[str, str]) -> dict[str, str]:
    """Normalize header keys and redact secret values while preserving scheme/prefix."""
    cleaned: dict[str, str] = {}
    for k, v in raw_headers.items():
        key = k.lower()
        if key in SENSITIVE_HEADER_KEYS:
            parts = v.split(" ", 1)
            if len(parts) == 2 and len(parts[1]) > 8:
                cleaned[key] = f"{parts[0]} {parts[1][:6]}...[redacted]"
            elif len(v) > 8:
                cleaned[key] = f"{v[:6]}...[redacted]"
            else:
                cleaned[key] = "[redacted]"
        else:
            cleaned[key] = v[:512]
    return cleaned


def extract_client_ip(
    client_host: str | None,
    headers: dict[str, str],
    trust_proxy_headers: bool = True,
) -> tuple[str, str | None]:
    """Return (source_ip, raw_forwarded_for)."""
    lowered = {k.lower(): v for k, v in headers.items()}
    forwarded = lowered.get("x-forwarded-for")
    if trust_proxy_headers and forwarded:
        first_hop = forwarded.split(",")[0].strip()
        if first_hop:
            return first_hop, forwarded
    if trust_proxy_headers and lowered.get("x-real-ip"):
        return lowered["x-real-ip"].strip(), forwarded
    return client_host or "unknown", forwarded


def classify_actor(
    user_agent: str,
    headers: dict[str, str],
    recent_events_from_ip: list[TriggerEvent],
    current_token_id: str,
) -> tuple[ActorClassification, float, list[str]]:
    """Score automation likelihood and classify actor (AI agent, scanner, human, unknown)."""
    lowered = {k.lower(): v for k, v in headers.items()}
    score = 0.0
    reasons: list[str] = []
    ai_signal = False
    scanner_signal = False

    if not user_agent.strip():
        score += 0.35
        reasons.append("missing_user_agent")
    elif AI_AGENT_UA_PATTERNS.search(user_agent):
        score += 0.55
        ai_signal = True
        reasons.append(f"ai_or_automation_ua:{user_agent[:60]}")
    elif SCANNER_UA_PATTERNS.search(user_agent):
        score += 0.50
        scanner_signal = True
        reasons.append(f"scanner_or_cli_ua:{user_agent[:60]}")

    # Check browser-typical headers
    has_accept_lang = "accept-language" in lowered
    has_sec_fetch = any(k.startswith("sec-fetch-") for k in lowered)
    if not has_accept_lang and not has_sec_fetch:
        score += 0.15
        reasons.append("missing_browser_headers")

    # Machine-speed burst / multi-token traversal within 60s
    recent_count = len(recent_events_from_ip)
    distinct_tokens = {e.token_id for e in recent_events_from_ip} | {current_token_id}
    if len(distinct_tokens) >= 2:
        score += 0.30
        ai_signal = True
        reasons.append(f"multi_token_traversal:{len(distinct_tokens)}_tokens_in_60s")
    if recent_count >= 3:
        score += 0.25
        reasons.append(f"high_velocity_burst:{recent_count + 1}_hits_in_60s")

    score = round(min(score, 1.0), 2)

    if ai_signal and score >= 0.55:
        return ActorClassification.AUTONOMOUS_AI_AGENT, score, reasons
    if scanner_signal or score >= 0.50:
        return ActorClassification.AUTOMATED_SCANNER, score, reasons
    if BROWSER_UA_PATTERNS.search(user_agent) and (has_accept_lang or has_sec_fetch):
        reasons.append("standard_browser_fingerprint")
        return ActorClassification.HUMAN_INTERACTIVE, score, reasons
    return ActorClassification.UNKNOWN, score, reasons


def determine_severity(
    token_type: TokenType,
    actor: ActorClassification,
    automation_score: float,
) -> Severity:
    """Assign incident severity based on asset sensitivity and actor behavior."""
    if token_type in {TokenType.SSH_KEY, TokenType.ENV_SECRET}:
        return Severity.CRITICAL
    if actor == ActorClassification.AUTONOMOUS_AI_AGENT or automation_score >= 0.8:
        return Severity.CRITICAL
    if token_type == TokenType.DECOY_API:
        return Severity.HIGH
    return Severity.MEDIUM


def build_trigger_event(
    *,
    token: Honeytoken,
    source_ip: str,
    forwarded_for: str | None,
    user_agent: str,
    http_method: str,
    request_path: str,
    query_params: dict[str, str],
    raw_headers: dict[str, str],
    body_snippet: str,
    recent_events_from_ip: list[TriggerEvent],
) -> TriggerEvent:
    """Create a fully enriched TriggerEvent for a honeytoken activation."""
    sanitized = sanitize_headers(raw_headers)
    actor, score, reasons = classify_actor(
        user_agent=user_agent,
        headers=raw_headers,
        recent_events_from_ip=recent_events_from_ip,
        current_token_id=token.token_id,
    )
    severity = determine_severity(token.token_type, actor, score)

    return TriggerEvent(
        event_id=f"evt_{secrets.token_hex(8)}",
        token_id=token.token_id,
        token_name=token.name,
        token_type=token.token_type,
        triggered_at=datetime.now(UTC),
        source_ip=source_ip,
        forwarded_for=forwarded_for,
        user_agent=user_agent[:512],
        http_method=http_method.upper(),
        request_path=request_path[:512],
        query_params=query_params,
        headers=sanitized,
        body_snippet=body_snippet[:512],
        actor_classification=actor,
        automation_score=score,
        classification_reasons=reasons,
        severity=severity,
        mitre_techniques=token.mitre_techniques,
    )
