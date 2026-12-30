"""FastAPI microservice exposing honeytoken management and decoy trap endpoints."""

from __future__ import annotations

import base64
import secrets
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse

from honeytoken_sentinel import __version__
from honeytoken_sentinel.alerting import AlertDispatcher
from honeytoken_sentinel.config import Settings
from honeytoken_sentinel.enrichment import build_trigger_event, extract_client_ip
from honeytoken_sentinel.generator import generate_honeytoken
from honeytoken_sentinel.models import (
    AlertDelivery,
    CreateTokenRequest,
    Honeytoken,
    HoneytokenSummary,
    SecretUseIngestRequest,
    SentinelStats,
    SshAuthIngestRequest,
    TokenType,
    TriggerEvent,
)
from honeytoken_sentinel.storage import SentinelRepository

# 1x1 transparent GIF for tracking pixel traps
TRANSPARENT_GIF_BYTES = base64.b64decode(
    "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"
)


def create_app(
    settings: Settings | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Application factory for Honeytoken Sentinel."""
    cfg = settings or Settings()
    repo = SentinelRepository(cfg.db_path)
    dispatcher = AlertDispatcher(cfg, repo, http_client=http_client)

    app = FastAPI(
        title=cfg.app_name,
        version=__version__,
        description=(
            "Canary token generator and real-time alerting microservice for detecting "
            "human and autonomous AI-agent reconnaissance."
        ),
    )

    # Expose internals on app.state for inspection/testing
    app.state.settings = cfg
    app.state.repo = repo
    app.state.dispatcher = dispatcher

    def verify_api_key(x_api_key: str | None = Header(default=None)) -> None:
        if not x_api_key or not secrets.compare_digest(x_api_key, cfg.admin_api_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing X-API-Key header.",
            )

    async def _record_and_alert(
        *,
        token: Honeytoken,
        source_ip: str,
        forwarded_for: str | None,
        user_agent: str,
        http_method: str,
        request_path: str,
        query_params: dict[str, str],
        raw_headers: dict[str, str],
        body_snippet: str = "",
    ) -> tuple[TriggerEvent, list[AlertDelivery]]:
        recent = repo.recent_events_for_ip(source_ip, window_seconds=60)
        event = build_trigger_event(
            token=token,
            source_ip=source_ip,
            forwarded_for=forwarded_for,
            user_agent=user_agent,
            http_method=http_method,
            request_path=request_path,
            query_params=query_params,
            raw_headers=raw_headers,
            body_snippet=body_snippet,
            recent_events_from_ip=recent,
        )
        repo.save_trigger_event(event)
        deliveries = await dispatcher.dispatch(event)
        return event, deliveries

    # ---- Healthcheck ----

    @app.get("/health", tags=["system"])
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": cfg.app_name,
            "version": __version__,
            "configured_sinks": [s[0] for s in cfg.configured_sinks()],
        }

    # ---- Admin Management API ----

    @app.post(
        "/api/v1/tokens",
        response_model=Honeytoken,
        status_code=status.HTTP_201_CREATED,
        tags=["admin"],
        dependencies=[Depends(verify_api_key)],
    )
    def create_token(req: CreateTokenRequest) -> Honeytoken:
        token = generate_honeytoken(req, base_url=cfg.base_url)
        return repo.save_token(token)

    @app.get(
        "/api/v1/tokens",
        response_model=list[HoneytokenSummary],
        tags=["admin"],
        dependencies=[Depends(verify_api_key)],
    )
    def list_tokens(
        token_type: TokenType | None = Query(default=None),
        active_only: bool = Query(default=False),
    ) -> list[HoneytokenSummary]:
        tokens = repo.list_tokens(token_type=token_type, active_only=active_only)
        return [
            HoneytokenSummary(
                token_id=t.token_id,
                name=t.name,
                token_type=t.token_type,
                decoy_url=t.decoy_url,
                memo=t.memo,
                tags=t.tags,
                active=t.active,
                trigger_count=t.trigger_count,
                created_at=t.created_at,
                last_triggered_at=t.last_triggered_at,
            )
            for t in tokens
        ]

    @app.get(
        "/api/v1/tokens/{token_id}",
        response_model=Honeytoken,
        tags=["admin"],
        dependencies=[Depends(verify_api_key)],
    )
    def get_token(token_id: str) -> Honeytoken:
        token = repo.get_token(token_id)
        if not token:
            raise HTTPException(status_code=404, detail="Honeytoken not found.")
        return token

    @app.get(
        "/api/v1/tokens/{token_id}/artifact",
        response_class=PlainTextResponse,
        tags=["admin"],
        dependencies=[Depends(verify_api_key)],
    )
    def download_artifact(token_id: str) -> Response:
        token = repo.get_token(token_id)
        if not token:
            raise HTTPException(status_code=404, detail="Honeytoken not found.")
        return PlainTextResponse(
            content=token.artifact_content,
            headers={
                "Content-Disposition": f'attachment; filename="{token.artifact_filename}"',
            },
        )

    @app.delete(
        "/api/v1/tokens/{token_id}",
        tags=["admin"],
        dependencies=[Depends(verify_api_key)],
    )
    def delete_token(token_id: str, hard: bool = Query(default=False)) -> dict[str, str]:
        ok = repo.delete_token(token_id) if hard else repo.deactivate_token(token_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Honeytoken not found.")
        return {"status": "deleted" if hard else "deactivated", "token_id": token_id}

    @app.get(
        "/api/v1/events",
        response_model=list[TriggerEvent],
        tags=["admin"],
        dependencies=[Depends(verify_api_key)],
    )
    def list_events(
        token_id: str | None = Query(default=None),
        source_ip: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[TriggerEvent]:
        return repo.list_events(token_id=token_id, source_ip=source_ip, limit=limit)

    @app.get(
        "/api/v1/deliveries",
        response_model=list[AlertDelivery],
        tags=["admin"],
        dependencies=[Depends(verify_api_key)],
    )
    def list_deliveries(
        event_id: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[AlertDelivery]:
        return repo.list_deliveries(event_id=event_id, limit=limit)

    @app.get(
        "/api/v1/stats",
        response_model=SentinelStats,
        tags=["admin"],
        dependencies=[Depends(verify_api_key)],
    )
    def get_stats() -> SentinelStats:
        return repo.get_stats()

    # ---- Public Decoy / Trap Endpoints ----

    @app.api_route(
        "/t/{token_id}",
        methods=["GET", "POST", "HEAD"],
        tags=["traps"],
        include_in_schema=False,
    )
    @app.api_route(
        "/t/{token_id}/{rest:path}",
        methods=["GET", "POST", "HEAD"],
        tags=["traps"],
        include_in_schema=False,
    )
    async def tracking_url_trap(token_id: str, request: Request, rest: str = "") -> Response:
        token = repo.get_token(token_id)
        if token and token.active:
            raw_headers = dict(request.headers)
            source_ip, forwarded = extract_client_ip(
                request.client.host if request.client else None,
                raw_headers,
                trust_proxy_headers=cfg.trust_proxy_headers,
            )
            body = (await request.body()).decode("utf-8", errors="replace")[:512]
            await _record_and_alert(
                token=token,
                source_ip=source_ip,
                forwarded_for=forwarded,
                user_agent=request.headers.get("user-agent", ""),
                http_method=request.method,
                request_path=str(request.url.path),
                query_params=dict(request.query_params),
                raw_headers=raw_headers,
                body_snippet=body,
            )
            redirect_url = token.metadata.get("redirect_url")
            if redirect_url:
                return RedirectResponse(url=redirect_url, status_code=302)

        return Response(
            content=TRANSPARENT_GIF_BYTES,
            media_type="image/gif",
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )

    @app.api_route(
        "/decoy/api/{token_id}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        tags=["traps"],
        include_in_schema=False,
    )
    @app.api_route(
        "/decoy/api/{token_id}/{rest:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        tags=["traps"],
        include_in_schema=False,
    )
    async def decoy_api_trap(token_id: str, request: Request, rest: str = "") -> JSONResponse:
        token = repo.get_token(token_id)
        if token and token.active:
            raw_headers = dict(request.headers)
            source_ip, forwarded = extract_client_ip(
                request.client.host if request.client else None,
                raw_headers,
                trust_proxy_headers=cfg.trust_proxy_headers,
            )
            body = (await request.body()).decode("utf-8", errors="replace")[:512]
            await _record_and_alert(
                token=token,
                source_ip=source_ip,
                forwarded_for=forwarded,
                user_agent=request.headers.get("user-agent", ""),
                http_method=request.method,
                request_path=str(request.url.path),
                query_params=dict(request.query_params),
                raw_headers=raw_headers,
                body_snippet=body,
            )

        # Realistic decoy API response that does not reveal it is a honeypot
        req_id = f"req_{secrets.token_hex(6)}"
        has_auth = "authorization" in {k.lower() for k in request.headers}
        if has_auth:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "error": "insufficient_scope",
                    "message": "Service token lacks required 'admin:export' permission.",
                    "request_id": req_id,
                },
            )
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={
                "error": "authentication_required",
                "message": "Provide a valid Bearer token in the Authorization header.",
                "request_id": req_id,
            },
        )

    # ---- Out-of-Band Ingestion Hooks (SSH ForceCommand / .env Secret Proxy) ----

    @app.post("/ingest/ssh-auth", tags=["ingest"])
    async def ingest_ssh_auth(payload: SshAuthIngestRequest, request: Request) -> dict[str, Any]:
        token = (
            repo.get_token(payload.token_id)
            if payload.token_id
            else (
                repo.find_token_by_fingerprint(payload.fingerprint)
                if payload.fingerprint
                else None
            )
        )
        if not token or not token.active:
            raise HTTPException(status_code=404, detail="Matching active SSH honeytoken not found.")

        event, deliveries = await _record_and_alert(
            token=token,
            source_ip=payload.source_ip,
            forwarded_for=request.headers.get("x-forwarded-for"),
            user_agent=payload.client_banner or "OpenSSH-client",
            http_method="SSH",
            request_path=f"ssh://{payload.username}@{token.metadata.get('service_name', 'host')}",
            query_params={"username": payload.username},
            raw_headers=dict(request.headers),
            body_snippet=payload.command[:512],
        )
        return {
            "status": "recorded",
            "event_id": event.event_id,
            "severity": event.severity.value,
            "deliveries": len(deliveries),
        }

    @app.post("/ingest/secret-use", tags=["ingest"])
    async def ingest_secret_use(
        payload: SecretUseIngestRequest, request: Request
    ) -> dict[str, Any]:
        token = (
            repo.get_token(payload.token_id)
            if payload.token_id
            else (
                repo.find_token_by_secret(payload.secret_value)
                if payload.secret_value
                else None
            )
        )
        if not token or not token.active:
            raise HTTPException(
                status_code=404, detail="Matching active secret honeytoken not found."
            )

        event, deliveries = await _record_and_alert(
            token=token,
            source_ip=payload.source_ip,
            forwarded_for=request.headers.get("x-forwarded-for"),
            user_agent=payload.user_agent,
            http_method="SECRET_USE",
            request_path=f"secret://{payload.action}",
            query_params={"action": payload.action},
            raw_headers=dict(request.headers),
            body_snippet=str(payload.extra)[:512],
        )
        return {
            "status": "recorded",
            "event_id": event.event_id,
            "severity": event.severity.value,
            "deliveries": len(deliveries),
        }

    return app


app = create_app()
