"""SQLite persistence layer for honeytokens, trigger events, and alert deliveries."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from honeytoken_sentinel.models import (
    ActorClassification,
    AlertDelivery,
    Honeytoken,
    MitreTechnique,
    SentinelStats,
    Severity,
    TokenType,
    TriggerEvent,
)

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS honeytokens (
    token_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_type TEXT NOT NULL,
    secret_value TEXT NOT NULL,
    decoy_url TEXT NOT NULL,
    memo TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    artifact_filename TEXT NOT NULL,
    artifact_content TEXT NOT NULL,
    mitre_json TEXT NOT NULL DEFAULT '[]',
    active INTEGER NOT NULL DEFAULT 1,
    trigger_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_triggered_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_honeytokens_secret ON honeytokens(secret_value);
CREATE INDEX IF NOT EXISTS idx_honeytokens_type ON honeytokens(token_type);

CREATE TABLE IF NOT EXISTS trigger_events (
    event_id TEXT PRIMARY KEY,
    token_id TEXT NOT NULL,
    token_name TEXT NOT NULL,
    token_type TEXT NOT NULL,
    triggered_at TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    forwarded_for TEXT,
    user_agent TEXT NOT NULL DEFAULT '',
    http_method TEXT NOT NULL DEFAULT 'GET',
    request_path TEXT NOT NULL DEFAULT '',
    query_params_json TEXT NOT NULL DEFAULT '{}',
    headers_json TEXT NOT NULL DEFAULT '{}',
    body_snippet TEXT NOT NULL DEFAULT '',
    actor_classification TEXT NOT NULL,
    automation_score REAL NOT NULL DEFAULT 0.0,
    classification_reasons_json TEXT NOT NULL DEFAULT '[]',
    severity TEXT NOT NULL,
    mitre_json TEXT NOT NULL DEFAULT '[]',
    alert_latency_ms REAL,
    FOREIGN KEY (token_id) REFERENCES honeytokens(token_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_token_id ON trigger_events(token_id);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON trigger_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_triggered_at ON trigger_events(triggered_at DESC);

CREATE TABLE IF NOT EXISTS alert_deliveries (
    delivery_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    sink_type TEXT NOT NULL,
    target_url TEXT NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    latency_ms REAL NOT NULL DEFAULT 0.0,
    attempts INTEGER NOT NULL DEFAULT 1,
    error_message TEXT,
    delivered_at TEXT NOT NULL,
    FOREIGN KEY (event_id) REFERENCES trigger_events(event_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_deliveries_event_id ON alert_deliveries(event_id);
"""


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


class SentinelRepository:
    """Thread-safe SQLite repository for Honeytoken Sentinel."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    # ---- Honeytokens ----

    def save_token(self, token: Honeytoken) -> Honeytoken:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO honeytokens (
                    token_id, name, token_type, secret_value, decoy_url, memo,
                    tags_json, metadata_json, artifact_filename, artifact_content,
                    mitre_json, active, trigger_count, created_at, last_triggered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token.token_id,
                    token.name,
                    token.token_type.value,
                    token.secret_value,
                    token.decoy_url,
                    token.memo,
                    json.dumps(token.tags),
                    json.dumps(token.metadata),
                    token.artifact_filename,
                    token.artifact_content,
                    json.dumps([m.model_dump() for m in token.mitre_techniques]),
                    1 if token.active else 0,
                    token.trigger_count,
                    token.created_at.isoformat(),
                    token.last_triggered_at.isoformat() if token.last_triggered_at else None,
                ),
            )
        return token

    def _row_to_token(self, row: sqlite3.Row) -> Honeytoken:
        return Honeytoken(
            token_id=row["token_id"],
            name=row["name"],
            token_type=TokenType(row["token_type"]),
            secret_value=row["secret_value"],
            decoy_url=row["decoy_url"],
            memo=row["memo"],
            tags=json.loads(row["tags_json"]),
            metadata=json.loads(row["metadata_json"]),
            artifact_filename=row["artifact_filename"],
            artifact_content=row["artifact_content"],
            mitre_techniques=[MitreTechnique(**m) for m in json.loads(row["mitre_json"])],
            active=bool(row["active"]),
            trigger_count=row["trigger_count"],
            created_at=_parse_dt(row["created_at"]) or datetime.now(UTC),
            last_triggered_at=_parse_dt(row["last_triggered_at"]),
        )

    def get_token(self, token_id: str) -> Honeytoken | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM honeytokens WHERE token_id = ?", (token_id,)
            ).fetchone()
        return self._row_to_token(row) if row else None

    def find_token_by_secret(self, secret_value: str) -> Honeytoken | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM honeytokens WHERE secret_value = ? AND active = 1",
                (secret_value,),
            ).fetchone()
        return self._row_to_token(row) if row else None

    def find_token_by_fingerprint(self, fingerprint: str) -> Honeytoken | None:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM honeytokens WHERE token_type = ? AND active = 1",
                (TokenType.SSH_KEY.value,),
            ).fetchall()
        for row in rows:
            token = self._row_to_token(row)
            if token.metadata.get("ssh_fingerprint") == fingerprint:
                return token
        return None

    def list_tokens(
        self, token_type: TokenType | None = None, active_only: bool = False
    ) -> list[Honeytoken]:
        query = "SELECT * FROM honeytokens WHERE 1=1"
        params: list[str | int] = []
        if token_type is not None:
            query += " AND token_type = ?"
            params.append(token_type.value)
        if active_only:
            query += " AND active = 1"
        query += " ORDER BY created_at DESC"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_token(r) for r in rows]

    def deactivate_token(self, token_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE honeytokens SET active = 0 WHERE token_id = ?", (token_id,)
            )
            return cur.rowcount > 0

    def delete_token(self, token_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM honeytokens WHERE token_id = ?", (token_id,))
            return cur.rowcount > 0

    # ---- Trigger Events ----

    def save_trigger_event(self, event: TriggerEvent) -> TriggerEvent:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO trigger_events (
                    event_id, token_id, token_name, token_type, triggered_at,
                    source_ip, forwarded_for, user_agent, http_method, request_path,
                    query_params_json, headers_json, body_snippet,
                    actor_classification, automation_score, classification_reasons_json,
                    severity, mitre_json, alert_latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.token_id,
                    event.token_name,
                    event.token_type.value,
                    event.triggered_at.isoformat(),
                    event.source_ip,
                    event.forwarded_for,
                    event.user_agent,
                    event.http_method,
                    event.request_path,
                    json.dumps(event.query_params),
                    json.dumps(event.headers),
                    event.body_snippet,
                    event.actor_classification.value,
                    event.automation_score,
                    json.dumps(event.classification_reasons),
                    event.severity.value,
                    json.dumps([m.model_dump() for m in event.mitre_techniques]),
                    event.alert_latency_ms,
                ),
            )
            conn.execute(
                """
                UPDATE honeytokens
                SET trigger_count = trigger_count + 1,
                    last_triggered_at = ?
                WHERE token_id = ?
                """,
                (event.triggered_at.isoformat(), event.token_id),
            )
        return event

    def update_event_latency(self, event_id: str, latency_ms: float) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE trigger_events SET alert_latency_ms = ? WHERE event_id = ?",
                (latency_ms, event_id),
            )

    def _row_to_event(self, row: sqlite3.Row) -> TriggerEvent:
        return TriggerEvent(
            event_id=row["event_id"],
            token_id=row["token_id"],
            token_name=row["token_name"],
            token_type=TokenType(row["token_type"]),
            triggered_at=_parse_dt(row["triggered_at"]) or datetime.now(UTC),
            source_ip=row["source_ip"],
            forwarded_for=row["forwarded_for"],
            user_agent=row["user_agent"],
            http_method=row["http_method"],
            request_path=row["request_path"],
            query_params=json.loads(row["query_params_json"]),
            headers=json.loads(row["headers_json"]),
            body_snippet=row["body_snippet"],
            actor_classification=ActorClassification(row["actor_classification"]),
            automation_score=row["automation_score"],
            classification_reasons=json.loads(row["classification_reasons_json"]),
            severity=Severity(row["severity"]),
            mitre_techniques=[MitreTechnique(**m) for m in json.loads(row["mitre_json"])],
            alert_latency_ms=row["alert_latency_ms"],
        )

    def list_events(
        self,
        token_id: str | None = None,
        source_ip: str | None = None,
        limit: int = 100,
    ) -> list[TriggerEvent]:
        query = "SELECT * FROM trigger_events WHERE 1=1"
        params: list[str | int] = []
        if token_id:
            query += " AND token_id = ?"
            params.append(token_id)
        if source_ip:
            query += " AND source_ip = ?"
            params.append(source_ip)
        query += " ORDER BY triggered_at DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_event(r) for r in rows]

    def recent_events_for_ip(self, source_ip: str, window_seconds: int = 60) -> list[TriggerEvent]:
        """Return recent trigger events from a given IP for burst/multi-token correlation."""
        events = self.list_events(source_ip=source_ip, limit=50)
        now = datetime.now(UTC)
        return [e for e in events if (now - e.triggered_at).total_seconds() <= window_seconds]

    # ---- Alert Deliveries ----

    def save_delivery(self, delivery: AlertDelivery) -> AlertDelivery:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO alert_deliveries (
                    delivery_id, event_id, sink_type, target_url, status,
                    http_status, latency_ms, attempts, error_message, delivered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    delivery.delivery_id,
                    delivery.event_id,
                    delivery.sink_type,
                    delivery.target_url,
                    delivery.status,
                    delivery.http_status,
                    delivery.latency_ms,
                    delivery.attempts,
                    delivery.error_message,
                    delivery.delivered_at.isoformat(),
                ),
            )
        return delivery

    def list_deliveries(
        self, event_id: str | None = None, limit: int = 100
    ) -> list[AlertDelivery]:
        query = "SELECT * FROM alert_deliveries WHERE 1=1"
        params: list[str | int] = []
        if event_id:
            query += " AND event_id = ?"
            params.append(event_id)
        query += " ORDER BY delivered_at DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [
            AlertDelivery(
                delivery_id=r["delivery_id"],
                event_id=r["event_id"],
                sink_type=r["sink_type"],
                target_url=r["target_url"],
                status=r["status"],
                http_status=r["http_status"],
                latency_ms=r["latency_ms"],
                attempts=r["attempts"],
                error_message=r["error_message"],
                delivered_at=_parse_dt(r["delivered_at"]) or datetime.now(UTC),
            )
            for r in rows
        ]

    # ---- Aggregate Stats ----

    def get_stats(self) -> SentinelStats:
        with self._connect() as conn:
            total_tokens = conn.execute("SELECT COUNT(*) FROM honeytokens").fetchone()[0]
            active_tokens = conn.execute(
                "SELECT COUNT(*) FROM honeytokens WHERE active = 1"
            ).fetchone()[0]
            total_triggers = conn.execute("SELECT COUNT(*) FROM trigger_events").fetchone()[0]
            unique_ips = conn.execute(
                "SELECT COUNT(DISTINCT source_ip) FROM trigger_events"
            ).fetchone()[0]

            by_type = {
                r[0]: r[1]
                for r in conn.execute(
                    "SELECT token_type, COUNT(*) FROM trigger_events GROUP BY token_type"
                ).fetchall()
            }
            by_actor = {
                r[0]: r[1]
                for r in conn.execute(
                    "SELECT actor_classification, COUNT(*) FROM trigger_events "
                    "GROUP BY actor_classification"
                ).fetchall()
            }
            by_severity = {
                r[0]: r[1]
                for r in conn.execute(
                    "SELECT severity, COUNT(*) FROM trigger_events GROUP BY severity"
                ).fetchall()
            }

            deliveries_total = conn.execute("SELECT COUNT(*) FROM alert_deliveries").fetchone()[0]
            deliveries_ok = conn.execute(
                "SELECT COUNT(*) FROM alert_deliveries WHERE status = 'delivered'"
            ).fetchone()[0]
            avg_lat_row = conn.execute(
                "SELECT AVG(alert_latency_ms) FROM trigger_events "
                "WHERE alert_latency_ms IS NOT NULL"
            ).fetchone()[0]

        return SentinelStats(
            total_tokens=total_tokens,
            active_tokens=active_tokens,
            total_triggers=total_triggers,
            triggers_by_token_type=by_type,
            triggers_by_actor=by_actor,
            triggers_by_severity=by_severity,
            unique_source_ips=unique_ips,
            alert_deliveries_total=deliveries_total,
            alert_deliveries_succeeded=deliveries_ok,
            avg_alert_latency_ms=round(float(avg_lat_row or 0.0), 2),
        )
