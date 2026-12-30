"""FastAPI integration tests covering admin CRUD, auth, decoy traps, and out-of-band ingest."""

from __future__ import annotations

from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from honeytoken_sentinel.app import TRANSPARENT_GIF_BYTES, create_app
from honeytoken_sentinel.config import Settings


def _make_client(tmp_path: Path) -> tuple[TestClient, list[dict]]:
    sent_alerts: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sent_alerts.append({"sink": req.headers.get("x-sentinel-sink"), "url": str(req.url)})
        return httpx.Response(200, json={"ok": True})

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    settings = Settings(
        db_path=tmp_path / "api_test.db",
        admin_api_key="test-key",
        generic_webhook_url="https://sink.test/hook",
        n8n_webhook_url="https://sink.test/n8n",
    )
    app = create_app(settings=settings, http_client=mock_http)
    return TestClient(app), sent_alerts


def test_health_and_auth_guard(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # Admin endpoints reject missing/wrong API key
    assert client.get("/api/v1/tokens").status_code == 401
    assert client.get("/api/v1/tokens", headers={"X-API-Key": "wrong"}).status_code == 401


def test_token_lifecycle_and_artifact_download(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    headers = {"X-API-Key": "test-key"}

    resp = client.post(
        "/api/v1/tokens",
        json={"name": "staging-env", "token_type": "env_secret", "memo": "staging"},
        headers=headers,
    )
    assert resp.status_code == 201
    token = resp.json()
    token_id = token["token_id"]

    listed = client.get("/api/v1/tokens", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 1

    artifact = client.get(f"/api/v1/tokens/{token_id}/artifact", headers=headers)
    assert artifact.status_code == 200
    assert "AWS_ACCESS_KEY_ID=" in artifact.text

    deact = client.delete(f"/api/v1/tokens/{token_id}", headers=headers)
    assert deact.status_code == 200
    assert deact.json()["status"] == "deactivated"


def test_tracking_pixel_and_decoy_api_traps(tmp_path: Path) -> None:
    client, sent_alerts = _make_client(tmp_path)
    headers = {"X-API-Key": "test-key"}

    # Create tracking URL token
    track = client.post(
        "/api/v1/tokens",
        json={"name": "wiki-pixel", "token_type": "tracking_url"},
        headers=headers,
    ).json()

    # Trigger tracking pixel
    pixel_resp = client.get(
        f"/t/{track['token_id']}/diagram.png",
        headers={
            "X-Forwarded-For": "198.51.100.99",
            "User-Agent": "python-httpx/0.27.2",
        },
    )
    assert pixel_resp.status_code == 200
    assert pixel_resp.headers["content-type"] == "image/gif"
    assert pixel_resp.content == TRANSPARENT_GIF_BYTES
    assert len(sent_alerts) == 2  # webhook + n8n

    # Create decoy API token and trigger it with and without Authorization header
    api_tok = client.post(
        "/api/v1/tokens",
        json={"name": "admin-decoy", "token_type": "decoy_api"},
        headers=headers,
    ).json()

    unauth = client.get(
        f"/decoy/api/{api_tok['token_id']}/v1/users",
        headers={"X-Forwarded-For": "198.51.100.99", "User-Agent": "Nuclei"},
    )
    assert unauth.status_code == 401

    authed = client.get(
        f"/decoy/api/{api_tok['token_id']}/v1/users",
        headers={
            "X-Forwarded-For": "198.51.100.99",
            "User-Agent": "python-httpx/0.27.2",
            "Authorization": f"Bearer {api_tok['secret_value']}",
        },
    )
    assert authed.status_code == 403

    stats = client.get("/api/v1/stats", headers=headers).json()
    assert stats["total_triggers"] == 3
    assert stats["alert_deliveries_succeeded"] == 6


def test_ssh_and_secret_ingest_endpoints(tmp_path: Path) -> None:
    client, sent_alerts = _make_client(tmp_path)
    headers = {"X-API-Key": "test-key"}

    ssh_tok = client.post(
        "/api/v1/tokens",
        json={"name": "prod-ssh", "token_type": "ssh_key"},
        headers=headers,
    ).json()
    env_tok = client.post(
        "/api/v1/tokens",
        json={"name": "prod-env", "token_type": "env_secret"},
        headers=headers,
    ).json()

    ssh_res = client.post(
        "/ingest/ssh-auth",
        json={
            "fingerprint": ssh_tok["secret_value"],
            "source_ip": "203.0.113.55",
            "username": "root",
            "command": "id",
        },
    )
    assert ssh_res.status_code == 200
    assert ssh_res.json()["severity"] == "critical"

    env_res = client.post(
        "/ingest/secret-use",
        json={
            "secret_value": env_tok["secret_value"],
            "source_ip": "203.0.113.55",
            "user_agent": "aws-cli/2.15",
            "action": "s3:ListBuckets",
        },
    )
    assert env_res.status_code == 200
    assert env_res.json()["severity"] == "critical"
    assert len(sent_alerts) == 4
