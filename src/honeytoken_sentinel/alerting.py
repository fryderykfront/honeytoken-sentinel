"""Multi-sink async alert dispatcher (Generic HMAC Webhook, Slack, Discord, n8n SOAR)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

import httpx

from honeytoken_sentinel.config import Settings
from honeytoken_sentinel.models import AlertDelivery, Severity, TokenType, TriggerEvent
from honeytoken_sentinel.storage import SentinelRepository

DISCORD_COLORS: dict[Severity, int] = {
    Severity.CRITICAL: 0xDC2626,  # Red
    Severity.HIGH: 0xEA580C,  # Orange
    Severity.MEDIUM: 0xD97706,  # Amber
    Severity.LOW: 0x2563EB,  # Blue
}


def compute_hmac_signature(secret: str, payload_bytes: bytes) -> str:
    """Compute hex HMAC-SHA256 signature for webhook authenticity verification."""
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def recommended_soar_actions(event: TriggerEvent) -> list[str]:
    """Suggest automated SOAR actions for downstream n8n or playbooks."""
    actions = ["log_to_siem", "notify_soc_channel"]
    if event.automation_score >= 0.65 or event.severity == Severity.CRITICAL:
        actions.append("block_source_ip_temporary")
    if event.token_type == TokenType.ENV_SECRET:
        actions.append("audit_repo_and_host_for_secret_exfiltration")
    elif event.token_type == TokenType.SSH_KEY:
        actions.append("isolate_host_and_revoke_ssh_sessions")
    elif event.token_type == TokenType.DECOY_API:
        actions.append("rate_limit_and_sinkhole_source_ip")
    return actions


def format_generic_webhook(event: TriggerEvent) -> dict[str, Any]:
    """Format canonical JSON alert payload for generic webhooks."""
    return {
        "schema_version": "1.0",
        "alert_type": "honeytoken_triggered",
        "event": event.model_dump(mode="json"),
        "recommended_actions": recommended_soar_actions(event),
    }


def format_slack_payload(event: TriggerEvent) -> dict[str, Any]:
    """Format Slack Block Kit message payload."""
    mitre_str = ", ".join(f"{m.technique_id} ({m.tactic})" for m in event.mitre_techniques) or "N/A"
    header = f"[{event.severity.value.upper()}] Honeytoken Triggered: {event.token_name}"
    return {
        "text": header,
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": header[:150]}},
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Token Type:*\n`{event.token_type.value}`"},
                    {"type": "mrkdwn", "text": f"*Source IP:*\n`{event.source_ip}`"},
                    {
                        "type": "mrkdwn",
                        "text": f"*Actor:*\n`{event.actor_classification.value}` "
                        f"(score: {event.automation_score})",
                    },
                    {"type": "mrkdwn", "text": f"*MITRE ATT&CK:*\n{mitre_str}"},
                ],
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"Path: `{event.http_method} {event.request_path}` | "
                        f"UA: `{event.user_agent or 'empty'}` | Event: `{event.event_id}`",
                    }
                ],
            },
        ],
    }


def format_discord_payload(event: TriggerEvent) -> dict[str, Any]:
    """Format Discord webhook embed payload."""
    mitre_str = ", ".join(f"{m.technique_id} ({m.name})" for m in event.mitre_techniques) or "N/A"
    title = f"[{event.severity.value.upper()}] Honeytoken Triggered: {event.token_name}"
    return {
        "username": "Honeytoken Sentinel",
        "embeds": [
            {
                "title": title,
                "color": DISCORD_COLORS.get(event.severity, 0xEA580C),
                "timestamp": event.triggered_at.isoformat(),
                "fields": [
                    {"name": "Token Type", "value": event.token_type.value, "inline": True},
                    {"name": "Source IP", "value": event.source_ip, "inline": True},
                    {
                        "name": "Actor Classification",
                        "value": f"{event.actor_classification.value} ({event.automation_score})",
                        "inline": True,
                    },
                    {
                        "name": "Request",
                        "value": f"`{event.http_method} {event.request_path}`",
                        "inline": False,
                    },
                    {
                        "name": "User-Agent",
                        "value": f"`{event.user_agent or 'empty'}`",
                        "inline": False,
                    },
                    {"name": "MITRE ATT&CK", "value": mitre_str, "inline": False},
                ],
                "footer": {"text": f"Event ID: {event.event_id}"},
            }
        ],
    }


def format_n8n_payload(event: TriggerEvent) -> dict[str, Any]:
    """Format SOAR-oriented JSON payload tailored for n8n Webhook trigger nodes."""
    return {
        "source": "honeytoken-sentinel",
        "event_id": event.event_id,
        "token_id": event.token_id,
        "token_name": event.token_name,
        "token_type": event.token_type.value,
        "severity": event.severity.value,
        "triggered_at": event.triggered_at.isoformat(),
        "attacker": {
            "ip": event.source_ip,
            "forwarded_for": event.forwarded_for,
            "user_agent": event.user_agent,
            "actor_classification": event.actor_classification.value,
            "automation_score": event.automation_score,
            "classification_reasons": event.classification_reasons,
        },
        "request": {
            "method": event.http_method,
            "path": event.request_path,
            "query_params": event.query_params,
            "headers": event.headers,
        },
        "mitre_attack": [m.model_dump() for m in event.mitre_techniques],
        "soar": {
            "auto_contain": event.severity == Severity.CRITICAL or event.automation_score >= 0.7,
            "recommended_actions": recommended_soar_actions(event),
        },
    }


def build_sink_payload(sink_type: str, event: TriggerEvent) -> dict[str, Any]:
    """Select the appropriate formatter for the target sink."""
    if sink_type == "slack":
        return format_slack_payload(event)
    if sink_type == "discord":
        return format_discord_payload(event)
    if sink_type == "n8n":
        return format_n8n_payload(event)
    return format_generic_webhook(event)


class AlertDispatcher:
    """Dispatches enriched trigger events to all configured alert sinks with retries."""

    def __init__(
        self,
        settings: Settings,
        repo: SentinelRepository,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.repo = repo
        self._external_client = http_client

    async def _send_one(
        self,
        client: httpx.AsyncClient,
        event: TriggerEvent,
        sink_type: str,
        target_url: str,
    ) -> AlertDelivery:
        payload = build_sink_payload(sink_type, event)
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Honeytoken-Sentinel/0.1.0",
            "X-Sentinel-Event-Id": event.event_id,
            "X-Sentinel-Sink": sink_type,
        }
        if sink_type in {"webhook", "n8n"}:
            headers["X-Sentinel-Signature"] = compute_hmac_signature(
                self.settings.webhook_signing_secret, body_bytes
            )

        start = time.perf_counter()
        last_status: int | None = None
        last_error: str | None = None
        max_attempts = max(1, self.settings.alert_max_retries + 1)

        for attempt in range(1, max_attempts + 1):
            try:
                resp = await client.post(
                    target_url,
                    content=body_bytes,
                    headers=headers,
                    timeout=self.settings.alert_timeout_seconds,
                )
                last_status = resp.status_code
                if 200 <= resp.status_code < 300:
                    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
                    delivery = AlertDelivery(
                        delivery_id=f"dlv_{secrets.token_hex(8)}",
                        event_id=event.event_id,
                        sink_type=sink_type,
                        target_url=target_url,
                        status="delivered",
                        http_status=resp.status_code,
                        latency_ms=elapsed_ms,
                        attempts=attempt,
                    )
                    return self.repo.save_delivery(delivery)
                last_error = f"HTTP {resp.status_code}: {resp.text[:200]}"
            except Exception as exc:  # noqa: BLE001
                last_error = f"{type(exc).__name__}: {exc}"

            if attempt < max_attempts:
                await asyncio.sleep(0.15 * attempt)

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        delivery = AlertDelivery(
            delivery_id=f"dlv_{secrets.token_hex(8)}",
            event_id=event.event_id,
            sink_type=sink_type,
            target_url=target_url,
            status="failed",
            http_status=last_status,
            latency_ms=elapsed_ms,
            attempts=max_attempts,
            error_message=last_error,
        )
        return self.repo.save_delivery(delivery)

    async def dispatch(self, event: TriggerEvent) -> list[AlertDelivery]:
        """Dispatch an event to all configured sinks concurrently and record latency."""
        sinks = self.settings.configured_sinks()
        if not sinks:
            return []

        start = time.perf_counter()
        if self._external_client is not None:
            results = await asyncio.gather(
                *(self._send_one(self._external_client, event, st, url) for st, url in sinks)
            )
        else:
            async with httpx.AsyncClient() as client:
                results = await asyncio.gather(
                    *(self._send_one(client, event, st, url) for st, url in sinks)
                )

        total_latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        self.repo.update_event_latency(event.event_id, total_latency_ms)
        event.alert_latency_ms = total_latency_ms
        return list(results)
