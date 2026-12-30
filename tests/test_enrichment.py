"""Tests for telemetry enrichment and actor classification heuristics."""

from honeytoken_sentinel.enrichment import (
    classify_actor,
    determine_severity,
    extract_client_ip,
    sanitize_headers,
)
from honeytoken_sentinel.models import (
    ActorClassification,
    Severity,
    TokenType,
    TriggerEvent,
)


def test_extract_client_ip_prefers_forwarded_for() -> None:
    ip, fwd = extract_client_ip(
        "10.0.0.1",
        {"X-Forwarded-For": "198.51.100.20, 10.0.0.1"},
        trust_proxy_headers=True,
    )
    assert ip == "198.51.100.20"
    assert fwd == "198.51.100.20, 10.0.0.1"


def test_extract_client_ip_ignores_proxy_when_untrusted() -> None:
    ip, _ = extract_client_ip(
        "10.0.0.1",
        {"X-Forwarded-For": "198.51.100.20"},
        trust_proxy_headers=False,
    )
    assert ip == "10.0.0.1"


def test_sanitize_headers_redacts_secrets() -> None:
    sanitized = sanitize_headers(
        {
            "Authorization": "Bearer snt_live_supersecretvalue12345",
            "User-Agent": "curl/8.4.0",
        }
    )
    assert sanitized["authorization"].startswith("Bearer snt_li...[redacted]")
    assert "supersecretvalue" not in sanitized["authorization"]
    assert sanitized["user-agent"] == "curl/8.4.0"


def test_classify_autonomous_ai_agent() -> None:
    actor, score, reasons = classify_actor(
        user_agent="python-httpx/0.27.2 LangChain-ReconAgent/1.0",
        headers={"Host": "sentinel.local"},
        recent_events_from_ip=[],
        current_token_id="ht_1",
    )
    assert actor == ActorClassification.AUTONOMOUS_AI_AGENT
    assert score >= 0.7
    assert any("ai_or_automation_ua" in r for r in reasons)


def test_classify_automated_scanner() -> None:
    actor, score, _ = classify_actor(
        user_agent="Nuclei - Open-source project",
        headers={"Host": "sentinel.local"},
        recent_events_from_ip=[],
        current_token_id="ht_1",
    )
    assert actor == ActorClassification.AUTOMATED_SCANNER
    assert score >= 0.5


def test_classify_human_browser() -> None:
    actor, score, reasons = classify_actor(
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        headers={"Accept-Language": "en-US,en;q=0.9", "Sec-Fetch-Mode": "navigate"},
        recent_events_from_ip=[],
        current_token_id="ht_1",
    )
    assert actor == ActorClassification.HUMAN_INTERACTIVE
    assert score < 0.3
    assert "standard_browser_fingerprint" in reasons


def test_multi_token_burst_escalates_to_ai_agent() -> None:
    prior = TriggerEvent(
        event_id="evt_prior",
        token_id="ht_other",
        token_name="other",
        token_type=TokenType.TRACKING_URL,
        source_ip="198.51.100.42",
    )
    actor, score, reasons = classify_actor(
        user_agent="curl/8.5.0",
        headers={},
        recent_events_from_ip=[prior],
        current_token_id="ht_current",
    )
    assert actor == ActorClassification.AUTONOMOUS_AI_AGENT
    assert score >= 0.8
    assert any("multi_token_traversal" in r for r in reasons)


def test_severity_escalation() -> None:
    assert (
        determine_severity(TokenType.SSH_KEY, ActorClassification.UNKNOWN, 0.1)
        == Severity.CRITICAL
    )
    assert (
        determine_severity(TokenType.TRACKING_URL, ActorClassification.HUMAN_INTERACTIVE, 0.0)
        == Severity.MEDIUM
    )
    assert (
        determine_severity(TokenType.TRACKING_URL, ActorClassification.AUTONOMOUS_AI_AGENT, 0.85)
        == Severity.CRITICAL
    )
