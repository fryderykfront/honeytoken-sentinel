"""Typer CLI for managing Honeytoken Sentinel locally or starting the server."""

from __future__ import annotations

from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from honeytoken_sentinel.config import Settings
from honeytoken_sentinel.generator import generate_honeytoken
from honeytoken_sentinel.models import CreateTokenRequest, TokenType
from honeytoken_sentinel.storage import SentinelRepository

app = typer.Typer(
    name="sentinel",
    help="Honeytoken Sentinel: Canary token generator & real-time alerting microservice.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Bind address."),
    port: int = typer.Option(8080, help="Bind port."),
    reload: bool = typer.Option(False, help="Enable auto-reload for development."),
) -> None:
    """Start the FastAPI honeytoken microservice."""
    uvicorn.run(
        "honeytoken_sentinel.app:app",
        host=host,
        port=port,
        reload=reload,
    )


@app.command()
def generate(
    name: str = typer.Option(..., "--name", "-n", help="Human-readable token name."),
    token_type: TokenType = typer.Option(..., "--type", "-t", help="Canary token type."),
    memo: str = typer.Option("", "--memo", "-m", help="Placement note."),
    service_name: str = typer.Option(
        "internal-billing-api", "--service", "-s", help="Logical decoy service name."
    ),
    out_dir: Path | None = typer.Option(
        None, "--out-dir", "-o", help="Optional directory to write decoy artifact file."
    ),
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite DB path."),
    base_url: str | None = typer.Option(None, "--base-url", help="Override external base URL."),
) -> None:
    """Generate a new canary token and save it to SQLite."""
    settings = Settings()
    if db_path:
        settings.db_path = db_path
    if base_url:
        settings.base_url = base_url

    repo = SentinelRepository(settings.db_path)
    req = CreateTokenRequest(
        name=name,
        token_type=token_type,
        memo=memo,
        service_name=service_name,
    )
    token = repo.save_token(generate_honeytoken(req, base_url=settings.base_url))

    console.print(f"[bold green]Created honeytoken:[/bold green] {token.token_id}")
    console.print(f"  Name:       {token.name}")
    console.print(f"  Type:       {token.token_type.value}")
    console.print(f"  Secret/ID:  {token.secret_value}")
    console.print(f"  Decoy URL:  {token.decoy_url}")
    console.print(f"  Artifact:   {token.artifact_filename}")

    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        artifact_path = out_dir / token.artifact_filename
        artifact_path.write_text(token.artifact_content, encoding="utf-8")
        console.print(f"[cyan]Wrote decoy artifact to {artifact_path}[/cyan]")


@app.command("list")
def list_tokens(
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite DB path."),
) -> None:
    """List all persisted honeytokens."""
    settings = Settings()
    if db_path:
        settings.db_path = db_path
    repo = SentinelRepository(settings.db_path)
    tokens = repo.list_tokens()

    table = Table(title=f"Honeytokens ({len(tokens)})")
    table.add_column("Token ID", style="cyan")
    table.add_column("Name")
    table.add_column("Type", style="magenta")
    table.add_column("Active")
    table.add_column("Triggers", justify="right")
    table.add_column("Decoy URL")

    for t in tokens:
        table.add_row(
            t.token_id,
            t.name,
            t.token_type.value,
            "yes" if t.active else "no",
            str(t.trigger_count),
            t.decoy_url,
        )
    console.print(table)


@app.command()
def events(
    limit: int = typer.Option(20, "--limit", "-l", help="Max events to display."),
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite DB path."),
) -> None:
    """Show recent honeytoken trigger events."""
    settings = Settings()
    if db_path:
        settings.db_path = db_path
    repo = SentinelRepository(settings.db_path)
    items = repo.list_events(limit=limit)

    table = Table(title=f"Recent Trigger Events ({len(items)})")
    table.add_column("Event ID", style="cyan")
    table.add_column("Severity", style="bold red")
    table.add_column("Token")
    table.add_column("Source IP")
    table.add_column("Actor")
    table.add_column("Score", justify="right")
    table.add_column("Path")

    for e in items:
        table.add_row(
            e.event_id,
            e.severity.value.upper(),
            e.token_name,
            e.source_ip,
            e.actor_classification.value,
            f"{e.automation_score:.2f}",
            f"{e.http_method} {e.request_path}",
        )
    console.print(table)


@app.command()
def stats(
    db_path: Path | None = typer.Option(None, "--db", help="Override SQLite DB path."),
) -> None:
    """Print aggregate operational metrics."""
    settings = Settings()
    if db_path:
        settings.db_path = db_path
    repo = SentinelRepository(settings.db_path)
    s = repo.get_stats()
    console.print_json(s.model_dump_json(indent=2))
