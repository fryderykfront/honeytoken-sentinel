"""Tests for multi-sink alert formatting, HMAC signing, retries, and delivery audit logs."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from honeytoken_sentinel.alerting import (
    AlertDispatcher,
    build_sink_payload,
    compute_hmac_signature,
)
from honeytoken_sentinel.config import Settings
from honeytoken_sentinel.models import (
    ActorClassification,
    MitreTechnique,
    Severity,
    TokenType,
    TriggerEvent,
)
from honeytoken_sentinel.storage import SentinelRepository


def _sample_event() -> TriggerEvent:
    return TriggerEvent(
        event_id="evt_test001",
        token_id="ht_test001",
        token_name="prod-env-decoy",
        token_type=TokenType.ENV_SECRET,
        source_ip="198.51.100.42",
        user_agent="python-httpx/0.27.2 LangChain",
        http_method="GET",
        request_path="/decoy/api/ht_test001/v1/secrets",
        actor_classification=ActorClassification.AUTONOMOUS_AI_AGENT,
        automation_score=0.9,
        severity=Severity.CRITICAL,
        mitre_techniques=[
            MitreTechnique(
                technique_id="T1552.001",
                tactic="Credential Access",
                name="Credentials In Files",
            )
        ],
    )


def test_sink_payload_formats() -> None:
    ev = _sample_event()
    slack = build_sink_payload("slack", ev)
    assert "blocks" in slack
    assert "CRITICAL" in slack["text"]

    discord = build_sink_payload("discord", ev)
    assert "embeds" in discord
    assert discord["embeds"][0]["color"] == 0xDC2626

    n8n = build_sink_payload("n8n", ev)
    assert n8n["soar"]["auto_contain"] is True
    assert n8n["attacker"]["ip"] == "198.51.100.42"

    generic = build_sink_payload("webhook", ev)
    assert generic["alert_type"] == "honeytoken_triggered"
    assert generic["event"]["event_id"] == "evt_test001"


def test_dispatcher_sends_all_sinks_and_signs_hmac(tmp_path: Path) -> None:
    repo = SentinelRepository(tmp_path / "test.db")
    # Save parent token + event to satisfy FK constraints
    from honeytoken_sentinel.generator import generate_honeytoken
    from honeytoken_sentinel.models import CreateTokenRequest

    tok = generate_honeytoken(
        CreateTokenRequest(name="prod-env-decoy", token_type=TokenType.ENV_SECRET),
        base_url="http://localhost:8080",
    )
    repo.save_token(tok)
    ev = _sample_event().model_copy(update={"token_id": tok.token_id})
    repo.save_trigger_event(ev)

    received: list[tuple[str, str | None, bytes]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        received.append(
            (
                req.headers.get("x-sentinel-sink", ""),
                req.headers.get("x-sentinel-signature"),
                req.content,
            )
        )
        return httpx.Response(200, json={"ok": True})

    settings = Settings(
        db_path=tmp_path / "test.db",
        webhook_signing_secret="super-secret",
        generic_webhook_url="https://example.test/webhook",
        slack_webhook_url="https://example.test/slack",
        discord_webhook_url="https://example.test/discord",
        n8n_webhook_url="https://example.test/n8n",
    )

    async def _run() -> list:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            dispatcher = AlertDispatcher(settings, repo, http_client=client)
            return await dispatcher.dispatch(ev)

    deliveries = asyncio.run(_run())
    assert len(deliveries) == 4
    assert all(d.status == "delivered" for d in deliveries)
    assert len(received) == 4

    for sink, sig, body in received:
        json.loads(body.decode("utf-8"))
        if sink in {"webhook", "n8n"}:
            assert sig == compute_hmac_signature("super-secret", body)
        else:
            assert sig is None


def test_dispatcher_retries_and_records_failure(tmp_path: Path) -> None:
    repo = SentinelRepository(tmp_path / "retry.db")
    from honeytoken_sentinel.generator import generate_honeytoken
    from honeytoken_sentinel.models import CreateTokenRequest

    tok = generate_honeytoken(
        CreateTokenRequest(name="retry-test", token_type=TokenType.TRACKING_URL),
        base_url="http://localhost:8080",
    )
    repo.save_token(tok)
    ev = _sample_event().model_copy(update={"token_id": tok.token_id})
    repo.save_trigger_event(ev)

    attempts = 0

    def failing_handler(_req: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(503, text="Service Unavailable")

    settings = Settings(
        db_path=tmp_path / "retry.db",
        generic_webhook_url="https://example.test/down",
        alert_max_retries=1,
    )

    async def _run() -> list:
        async with httpx.AsyncClient(transport=httpx.MockTransport(failing_handler)) as client:
            dispatcher = AlertDispatcher(settings, repo, http_client=client)
            return await dispatcher.dispatch(ev)

    deliveries = asyncio.run(_run())
    assert len(deliveries) == 1
    assert deliveries[0].status == "failed"
    assert deliveries[0].http_status == 503
    assert deliveries[0].attempts == 2
    assert attempts == 2
