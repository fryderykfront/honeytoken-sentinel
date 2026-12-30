"""Application configuration via environment variables."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for Honeytoken Sentinel."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Honeytoken Sentinel"
    base_url: str = Field(
        default="http://localhost:8080",
        description="External base URL embedded in generated decoy URLs and artifacts.",
    )
    db_path: Path = Field(
        default=Path("data/sentinel.db"),
        description="SQLite database file path.",
    )
    admin_api_key: str = Field(
        default="sentinel-dev-key-change-me",
        description="API key required in X-API-Key header for administrative endpoints.",
    )
    webhook_signing_secret: str = Field(
        default="sentinel-hmac-secret-change-me",
        description="HMAC-SHA256 secret used to sign outgoing generic webhook payloads.",
    )

    # Alert destination URLs (all optional; multiple sinks can be active simultaneously)
    generic_webhook_url: str | None = None
    slack_webhook_url: str | None = None
    discord_webhook_url: str | None = None
    n8n_webhook_url: str | None = None

    alert_timeout_seconds: float = 5.0
    alert_max_retries: int = 2
    trust_proxy_headers: bool = True

    def configured_sinks(self) -> list[tuple[str, str]]:
        """Return list of (sink_type, url) pairs currently enabled."""
        sinks: list[tuple[str, str]] = []
        if self.generic_webhook_url:
            sinks.append(("webhook", self.generic_webhook_url))
        if self.slack_webhook_url:
            sinks.append(("slack", self.slack_webhook_url))
        if self.discord_webhook_url:
            sinks.append(("discord", self.discord_webhook_url))
        if self.n8n_webhook_url:
            sinks.append(("n8n", self.n8n_webhook_url))
        return sinks
