"""Pydantic data models for honeytokens, trigger events, enrichment, and alerts."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class TokenType(StrEnum):
    """Supported canary token types."""

    ENV_SECRET = "env_secret"
    DECOY_API = "decoy_api"
    SSH_KEY = "ssh_key"
    TRACKING_URL = "tracking_url"


class Severity(StrEnum):
    """Alert severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ActorClassification(StrEnum):
    """Heuristic actor classification for triggered events."""

    AUTONOMOUS_AI_AGENT = "autonomous_ai_agent"
    AUTOMATED_SCANNER = "automated_scanner"
    HUMAN_INTERACTIVE = "human_interactive"
    UNKNOWN = "unknown"


class MitreTechnique(BaseModel):
    """MITRE ATT&CK technique reference."""

    technique_id: str
    tactic: str
    name: str


class CreateTokenRequest(BaseModel):
    """Request body for generating a new honeytoken."""

    name: str = Field(..., min_length=1, max_length=120, examples=["prod-backup-env"])
    token_type: TokenType
    memo: str = Field(
        default="",
        max_length=500,
        description="Placement note (e.g., '/srv/app/.env' or 'internal Confluence runbook').",
    )
    tags: list[str] = Field(default_factory=list)
    redirect_url: str | None = Field(
        default=None,
        description="Optional redirect target for tracking_url tokens.",
    )
    service_name: str = Field(
        default="internal-billing-api",
        description="Logical service name embedded in decoy .env / API / SSH artifacts.",
    )


class Honeytoken(BaseModel):
    """Persisted honeytoken record."""

    token_id: str
    name: str
    token_type: TokenType
    secret_value: str
    decoy_url: str
    memo: str = ""
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    artifact_filename: str
    artifact_content: str
    mitre_techniques: list[MitreTechnique] = Field(default_factory=list)
    active: bool = True
    trigger_count: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_triggered_at: datetime | None = None


class HoneytokenSummary(BaseModel):
    """Lightweight representation for listing tokens."""

    token_id: str
    name: str
    token_type: TokenType
    decoy_url: str
    memo: str
    tags: list[str]
    active: bool
    trigger_count: int
    created_at: datetime
    last_triggered_at: datetime | None


class TriggerEvent(BaseModel):
    """Enriched security telemetry captured when a honeytoken is touched."""

    event_id: str
    token_id: str
    token_name: str
    token_type: TokenType
    triggered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source_ip: str
    forwarded_for: str | None = None
    user_agent: str = ""
    http_method: str = "GET"
    request_path: str = ""
    query_params: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    body_snippet: str = ""
    actor_classification: ActorClassification = ActorClassification.UNKNOWN
    automation_score: float = Field(default=0.0, ge=0.0, le=1.0)
    classification_reasons: list[str] = Field(default_factory=list)
    severity: Severity = Severity.HIGH
    mitre_techniques: list[MitreTechnique] = Field(default_factory=list)
    alert_latency_ms: float | None = None


class AlertDelivery(BaseModel):
    """Audit record for an alert dispatch attempt to a downstream sink."""

    delivery_id: str
    event_id: str
    sink_type: str
    target_url: str
    status: str  # "delivered" | "failed" | "skipped"
    http_status: int | None = None
    latency_ms: float = 0.0
    attempts: int = 1
    error_message: str | None = None
    delivered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SecretUseIngestRequest(BaseModel):
    """Payload for reporting out-of-band decoy credential usage (e.g., fake AWS/OpenAI key)."""

    secret_value: str | None = None
    token_id: str | None = None
    source_ip: str = "unknown"
    user_agent: str = ""
    action: str = "credential_use"
    extra: dict[str, Any] = Field(default_factory=dict)


class SshAuthIngestRequest(BaseModel):
    """Payload for reporting SSH decoy key usage (e.g., from sshd ForceCommand or syslog hook)."""

    fingerprint: str | None = None
    token_id: str | None = None
    source_ip: str = "unknown"
    username: str = "root"
    client_banner: str = ""
    command: str = ""


class SentinelStats(BaseModel):
    """Aggregate operational metrics for dashboards and evaluation reports."""

    total_tokens: int
    active_tokens: int
    total_triggers: int
    triggers_by_token_type: dict[str, int]
    triggers_by_actor: dict[str, int]
    triggers_by_severity: dict[str, int]
    unique_source_ips: int
    alert_deliveries_total: int
    alert_deliveries_succeeded: int
    avg_alert_latency_ms: float
