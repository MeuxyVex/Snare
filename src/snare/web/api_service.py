"""Serve the standalone, scoped saved-run API on loopback."""

import json
import secrets
from hashlib import sha256
from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from snare.runs import RunsDirOption
from snare.web.api import saved_run_api
from snare.web.api_tokens import ApiTokenFile, load_api_tokens

app = typer.Typer(help="Serve the local saved-run JSON API with scoped tokens.")


def create_api(runs_dir: Path, tokens: ApiTokenFile) -> FastAPI:
    service = FastAPI(
        title="Snare saved-run API", version="1", docs_url=None, redoc_url=None
    )
    service.add_middleware(
        TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"]
    )
    service.include_router(saved_run_api(runs_dir.resolve(), tokens=tokens))
    return service


@app.command("generate-token")
def generate_token() -> None:
    """Print a new token for the client and its SHA-256 for the server."""
    token = secrets.token_urlsafe(32)
    typer.echo(
        json.dumps({"token": token, "sha256": sha256(token.encode()).hexdigest()})
    )


@app.command("serve")
def serve(
    tokens: Annotated[
        Path, typer.Option(exists=True, dir_okay=False, help="Local token TOML.")
    ],
    runs_dir: RunsDirOption = Path("runs"),
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8766,
) -> None:
    """Serve the authenticated API on IPv4 loopback."""
    try:
        token_file = load_api_tokens(tokens)
    except (OSError, ValueError) as error:
        typer.echo(
            "Unable to load the token configuration. Check the TOML and scopes.",
            err=True,
        )
        raise typer.Exit(1) from error
    uvicorn.run(
        create_api(runs_dir, token_file),
        host="127.0.0.1",
        port=port,
        proxy_headers=False,
        access_log=False,
    )
