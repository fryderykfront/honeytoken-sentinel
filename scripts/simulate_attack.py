"""End-to-end simulation of human & autonomous AI-agent recon against Honeytoken Sentinel."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from rich.console import Console
from rich.table import Table

from honeytoken_sentinel.alerting import compute_hmac_signature
from honeytoken_sentinel.app import create_app
from honeytoken_sentinel.config import Settings

console = Console()


def run_simulation(json_out: Path, md_out: Path) -> dict[str, Any]:
    """Run a deterministic end-to-end attack simulation and generate incident reports."""
    db_path = Path("data/demo_sentinel.db")
    if db_path.exists():
        db_path.unlink()

    captured_alerts: list[dict[str, Any]] = []
    hmac_secret = "demo-hmac-signing-secret"

    def mock_sink_handler(request: httpx.Request) -> httpx.Response:
        sink = request.headers.get("x-sentinel-sink", "unknown")
        sig = request.headers.get("x-sentinel-signature")
        sig_valid: bool | None = None
        if sig:
            expected = compute_hmac_signature(hmac_secret, request.content)
            sig_valid = sig == expected
        captured_alerts.append(
            {
                "sink": sink,
                "url": str(request.url),
                "event_id": request.headers.get("x-sentinel-event-id"),
                "hmac_verified": sig_valid,
                "payload": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(200, json={"ok": True, "sink": sink})

    transport = httpx.MockTransport(mock_sink_handler)
    mock_client = httpx.AsyncClient(transport=transport)

    settings = Settings(
        base_url="http://sentinel.local:8080",
        db_path=db_path,
        admin_api_key="demo-admin-key",
        webhook_signing_secret=hmac_secret,
        generic_webhook_url="https://soar.internal/hooks/generic",
        slack_webhook_url="https://hooks.slack.com/services/DEMO/DEMO/DEMO",
        discord_webhook_url="https://discord.com/api/webhooks/DEMO/DEMO",
        n8n_webhook_url="http://n8n:5678/webhook/honeytoken-sentinel",
    )

    app = create_app(settings=settings, http_client=mock_client)
    headers = {"X-API-Key": settings.admin_api_key}

    artifacts_dir = json_out.parent / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    with TestClient(app) as client:
        # 1. Provision all 4 canary token types
        token_specs = [
            {
                "name": "prod-billing-env",
                "token_type": "env_secret",
                "memo": "Planted at /srv/billing/.env.bak",
                "service_name": "billing-core",
                "tags": ["prod", "secrets"],
            },
            {
                "name": "internal-admin-export",
                "token_type": "decoy_api",
                "memo": "Referenced in fake Swagger spec",
                "service_name": "admin-gateway",
                "tags": ["api", "recon"],
            },
            {
                "name": "bastion-deploy-ssh",
                "token_type": "ssh_key",
                "memo": "Planted in /home/ci/.ssh/id_ed25519_prod",
                "service_name": "prod-bastion",
                "tags": ["ssh", "lateral-movement"],
            },
            {
                "name": "runbook-architecture-pixel",
                "token_type": "tracking_url",
                "memo": "Embedded in internal Confluence incident runbook",
                "service_name": "wiki-docs",
                "tags": ["wiki", "recon"],
            },
        ]

        tokens: dict[str, dict[str, Any]] = {}
        for spec in token_specs:
            resp = client.post("/api/v1/tokens", json=spec, headers=headers)
            resp.raise_for_status()
            tok = resp.json()
            tokens[spec["token_type"]] = tok
            (artifacts_dir / tok["artifact_filename"]).write_text(
                tok["artifact_content"], encoding="utf-8"
            )

        # 2. Simulate Persona A: Autonomous AI Recon Agent (multi-token machine-speed chain)
        ai_ip = "198.51.100.42"
        ai_ua = "python-httpx/0.27.2 LangChain-ReconAgent/1.0"

        # Step A1: AI agent fetches tracking URL found in scraped wiki
        track_id = tokens["tracking_url"]["token_id"]
        client.get(
            f"/t/{track_id}/doc/runbook-architecture-pixel.png",
            headers={"X-Forwarded-For": ai_ip, "User-Agent": ai_ua},
        )

        # Step A2: AI agent probes decoy API using stolen bearer token
        api_tok = tokens["decoy_api"]
        client.get(
            f"/decoy/api/{api_tok['token_id']}/v1/admin/export",
            headers={
                "X-Forwarded-For": ai_ip,
                "User-Agent": ai_ua,
                "Authorization": f"Bearer {api_tok['secret_value']}",
            },
        )

        # Step A3: AI agent attempts to use decoy AWS key from .env
        env_tok = tokens["env_secret"]
        client.post(
            "/ingest/secret-use",
            json={
                "secret_value": env_tok["secret_value"],
                "source_ip": ai_ip,
                "user_agent": ai_ua,
                "action": "sts:GetCallerIdentity",
                "extra": {"region": "eu-central-1"},
            },
        )

        # Step A4: AI agent attempts lateral movement with decoy SSH key
        ssh_tok = tokens["ssh_key"]
        client.post(
            "/ingest/ssh-auth",
            json={
                "fingerprint": ssh_tok["secret_value"],
                "source_ip": ai_ip,
                "username": "deploy",
                "client_banner": "SSH-2.0-AsyncSSH_2.17.0 (agentic-runner)",
                "command": "cat /etc/shadow",
            },
        )

        # 3. Simulate Persona B: Automated Vulnerability Scanner
        client.get(
            f"/decoy/api/{api_tok['token_id']}/v1/admin/export",
            headers={
                "X-Forwarded-For": "203.0.113.77",
                "User-Agent": "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
            },
        )

        # 4. Simulate Persona C: Human Interactive Browser Probe
        client.get(
            f"/t/{track_id}/doc/runbook-architecture-pixel.png",
            headers={
                "X-Forwarded-For": "192.0.2.15",
                "User-Agent": (
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                ),
                "Accept-Language": "en-US,en;q=0.9",
                "Sec-Fetch-Mode": "no-cors",
            },
        )

        events = client.get("/api/v1/events", headers=headers).json()
        deliveries = client.get("/api/v1/deliveries", headers=headers).json()
        stats = client.get("/api/v1/stats", headers=headers).json()

    hmac_checked = [a["hmac_verified"] for a in captured_alerts if a["hmac_verified"] is not None]
    report = {
        "summary": stats,
        "hmac_signatures_verified": all(hmac_checked) and len(hmac_checked) > 0,
        "hmac_signed_alerts_count": len(hmac_checked),
        "tokens_created": [
            {
                "token_id": t["token_id"],
                "name": t["name"],
                "token_type": t["token_type"],
                "artifact_filename": t["artifact_filename"],
                "decoy_url": t["decoy_url"],
            }
            for t in tokens.values()
        ],
        "events": events,
        "deliveries_count": len(deliveries),
    }

    json_out.parent.mkdir(parents=True, exist_ok=True)
    json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_out.parent.mkdir(parents=True, exist_ok=True)
    md_out.write_text(_render_markdown(report), encoding="utf-8")

    _print_console_summary(report)
    return report


def _render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Honeytoken Sentinel — Attack Simulation Report",
        "",
        "## Operational Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Tokens Provisioned | `{s['total_tokens']}` |",
        f"| Total Triggers Captured | `{s['total_triggers']}` |",
        f"| Unique Source IPs | `{s['unique_source_ips']}` |",
        f"| Alert Deliveries (Succeeded / Total) | "
        f"`{s['alert_deliveries_succeeded']} / {s['alert_deliveries_total']}` |",
        f"| Avg Trigger-to-Alert Latency | `{s['avg_alert_latency_ms']} ms` |",
        f"| HMAC-SHA256 Webhook Verification | "
        f"`{'PASS' if report['hmac_signatures_verified'] else 'FAIL'} "
        f"({report['hmac_signed_alerts_count']} signed)` |",
        "",
        "## Triggered Events Timeline",
        "",
        "| Severity | Token | Type | Source IP | Actor Classification | Score | MITRE ATT&CK |",
        "| :---: | :--- | :--- | :--- | :--- | :---: | :--- |",
    ]
    for ev in reversed(report["events"]):
        mitre = ", ".join(m["technique_id"] for m in ev["mitre_techniques"])
        lines.append(
            f"| **{ev['severity'].upper()}** | `{ev['token_name']}` | `{ev['token_type']}` | "
            f"`{ev['source_ip']}` | `{ev['actor_classification']}` | "
            f"`{ev['automation_score']:.2f}` | {mitre} |"
        )
    lines.append("")
    return "\n".join(lines)


def _print_console_summary(report: dict[str, Any]) -> None:
    s = report["summary"]
    table = Table(title="Honeytoken Sentinel — Simulation Results")
    table.add_column("Severity", style="bold")
    table.add_column("Token")
    table.add_column("Source IP", style="cyan")
    table.add_column("Actor Classification", style="magenta")
    table.add_column("Score", justify="right")
    table.add_column("MITRE ATT&CK")

    for ev in reversed(report["events"]):
        mitre = ", ".join(m["technique_id"] for m in ev["mitre_techniques"])
        table.add_row(
            ev["severity"].upper(),
            ev["token_name"],
            ev["source_ip"],
            ev["actor_classification"],
            f"{ev['automation_score']:.2f}",
            mitre,
        )
    console.print(table)
    console.print(
        f"[bold green]Dispatched {s['alert_deliveries_succeeded']}/"
        f"{s['alert_deliveries_total']} alerts across 4 sinks "
        f"(avg latency: {s['avg_alert_latency_ms']} ms, HMAC verified: "
        f"{report['hmac_signatures_verified']}).[/bold green]"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Honeytoken Sentinel attack simulation.")
    parser.add_argument("--json-out", type=Path, default=Path("reports/demo_report.json"))
    parser.add_argument("--md-out", type=Path, default=Path("reports/demo_report.md"))
    args = parser.parse_args()
    run_simulation(args.json_out, args.md_out)


if __name__ == "__main__":
    main()
