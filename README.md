# Honeytoken Sentinel

Lightweight Dockerized microservice that generates decoy credentials and assets (`.env` secrets, decoy API endpoints, fake SSH keys, and tracking URLs) and fires real-time enriched alerts whenever a human attacker or autonomous AI recon agent touches them.

Built to address machine-speed automated reconnaissance and credential harvesting, with built-in MITRE ATT&CK mapping, actor classification heuristics (AI agent vs. scanner vs. interactive browser), HMAC-signed webhooks, Slack/Discord notifications, and an importable **n8n SOAR** auto-containment workflow.

---

## Architecture

```mermaid
flowchart LR
    subgraph Attacker["Attacker / Autonomous AI Agent"]
        A1["Scrapes .env / Wiki / Repo"]
        A2["Probes Decoy API / SSH / URL"]
        A1 --> A2
    end

    subgraph Sentinel["Honeytoken Sentinel (FastAPI + SQLite)"]
        T["Trap & Ingest Layer\n(/t/*, /decoy/api/*, /ingest/*)"]
        E["Telemetry Enrichment\n(IP, Headers, AI-Agent Classifier, MITRE)"]
        DB[("SQLite (WAL)\nTokens, Events, Deliveries")]
        D["Async Alert Dispatcher\n(Retries + HMAC-SHA256)"]
        ADM["Admin API & CLI\n(X-API-Key Protected)"]

        T --> E
        E --> DB
        E --> D
        D --> DB
        ADM --> DB
    end

    subgraph Sinks["Alert & SOAR Sinks"]
        S1["Generic Webhook (HMAC)"]
        S2["Slack Block Kit"]
        S3["Discord Embed"]
        S4["n8n SOAR Playbook\n(Auto-Block IP / Ticket)"]
    end

    A2 --> T
    D --> S1
    D --> S2
    D --> S3
    D --> S4
```

---

## Supported Canary Token Types

| Token Type | Decoy Artifact Generated | Trigger Mechanism | MITRE ATT&CK Mapping |
| :--- | :--- | :--- | :--- |
| `env_secret` | Realistic `.env` file (`AWS_ACCESS_KEY_ID`, `OPENAI_API_KEY`, `DATABASE_URL`, internal API URL) | Decoy API callback or `POST /ingest/secret-use` | `T1552.001` (Credentials In Files), `T1078.004` (Cloud Accounts) |
| `decoy_api` | Internal admin endpoint + `Bearer snt_live_*` token snippet | Any HTTP request to `/decoy/api/{token_id}/*` (returns realistic `401`/`403` JSON) | `T1595.002` (Active Scanning), `T1087` (Account Discovery) |
| `ssh_key` | OpenSSH Ed25519 decoy private key + `authorized_keys` `ForceCommand` hook | `POST /ingest/ssh-auth` triggered by `sshd` hook / syslog forwarder | `T1552.004` (Private Keys), `T1021.004` (Remote Services: SSH) |
| `tracking_url` | 1×1 transparent GIF pixel & Markdown/HTML embed URL (optional 302 redirect) | Any `GET`/`POST`/`HEAD` to `/t/{token_id}/*` | `T1593` (Search Open Websites), `T1083` (File & Directory Discovery) |

---

## Quickstart

### 1. Local One-Command Demo (No External Services Needed)

Runs an end-to-end simulation provisioning all 4 canary types, replaying an **Autonomous AI Recon Agent** (multi-token burst), a **Nuclei scanner**, and a **human browser**, verifying HMAC-SHA256 webhook signatures, and generating JSON + Markdown incident reports in `reports/`:

```bash
make install
make demo
```

Generated outputs:
- `reports/demo_report.md` — Markdown incident timeline & operational metrics
- `reports/demo_report.json` — Full structured telemetry & delivery report
- `reports/artifacts/` — Sample decoy `.env`, SSH key, API snippet, and tracking pixel files

### 2. Run the Microservice Locally

```bash
export SENTINEL_ADMIN_API_KEY="my-secret-admin-key"
export SENTINEL_SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
export SENTINEL_N8N_WEBHOOK_URL="http://localhost:5678/webhook/honeytoken-sentinel"

make serve
```

### 3. Run with Docker Compose (Optional n8n SOAR Profile)

```bash
# Core microservice only (http://localhost:8080)
docker compose up --build

# Microservice + n8n SOAR container (http://localhost:5678)
docker compose --profile soar up --build
```

Import [`n8n/sentinel_soar_workflow.json`](n8n/sentinel_soar_workflow.json) in n8n to automatically branch on `soar.auto_contain` (block attacker IP + notify SOC).

---

## CLI & API Usage

### CLI (`sentinel`)

```bash
# Generate a decoy .env file and save the artifact to ./decoys
uv run sentinel generate -n prod-billing-env -t env_secret -m "/srv/app/.env" -o ./decoys

# List active honeytokens
uv run sentinel list

# View recent trigger events
uv run sentinel events --limit 20

# View aggregate metrics
uv run sentinel stats
```

### REST API Highlights

All `/api/v1/*` endpoints require the `X-API-Key` header (`SENTINEL_ADMIN_API_KEY`):

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Unauthenticated healthcheck & active sink list |
| `POST /api/v1/tokens` | Generate & persist a new canary token |
| `GET /api/v1/tokens` | List honeytokens (filterable by `token_type`, `active_only`) |
| `GET /api/v1/tokens/{id}/artifact` | Download ready-to-plant decoy artifact file |
| `DELETE /api/v1/tokens/{id}` | Deactivate (`?hard=true` to permanently delete) |
| `GET /api/v1/events` | Query enriched trigger events |
| `GET /api/v1/deliveries` | Audit log of all downstream alert dispatches & latencies |
| `GET /api/v1/stats` | Operational metrics (triggers by type/actor/severity, avg alert latency) |

---

## Actor Classification & Severity Escalation

Each trigger event is scored (`0.0–1.0`) and classified using transparent, explainable heuristics:
- **User-Agent fingerprinting:** Distinguishes agentic/automation clients (`LangChain`, `AutoGPT`, `CrewAI`, `httpx`, `Playwright`) and offensive scanners (`Nuclei`, `sqlmap`, `ffuf`, `curl`) from standard interactive browsers.
- **Header anomaly checks:** Flags missing browser-typical headers (`Accept-Language`, `Sec-Fetch-*`) while redacting sensitive header values (`Authorization`, `Cookie`) before storage.
- **Machine-speed burst correlation:** Queries SQLite for recent events from the same source IP within 60 seconds; multi-token traversal automatically escalates classification to `autonomous_ai_agent` and severity to `CRITICAL`.

---

## Development & Testing

```bash
make lint    # ruff check
make test    # pytest unit + FastAPI integration tests
make demo    # end-to-end attack simulation & report generation
```

---

## Limitations & Future Work

- **Heuristic actor classification:** User-Agent and header heuristics can be spoofed by sophisticated agents using full headless browsers with residential proxies. Combining this with TLS/JA4 fingerprinting at the reverse proxy (e.g., Nginx/Envoy/Caddy) would improve robustness.
- **Single-node SQLite storage:** SQLite in WAL mode is ideal for lightweight, single-instance deployments and home labs, but multi-replica production deployments should migrate `SentinelRepository` to PostgreSQL.
- **Out-of-band credential traps:** Fake AWS/OpenAI keys in `.env` files require either pointing internal endpoints to Sentinel or pairing with cloud audit log forwarders (e.g., AWS CloudTrail → `/ingest/secret-use`) to detect external usage.
- **Alert sink authentication:** Generic and n8n webhooks are signed with `X-Sentinel-Signature: sha256=<hmac>`; production deployments should also enforce TLS verification and IP allowlisting on `/ingest/*` endpoints.
