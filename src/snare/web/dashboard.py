"""Serve a read-only local dashboard for saved analyses."""

import re
from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse
from jinja2 import Environment, PackageLoader, select_autoescape

from snare.models import RUN_ID_PATTERN
from snare.report.html import render_saved_run
from snare.runs import list_runs

TEMPLATES = Environment(
    loader=PackageLoader("snare.web"),
    autoescape=select_autoescape(("html",)),
)
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
}


def create_dashboard(runs_dir: Path) -> FastAPI:
    root = runs_dir.resolve()
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    def message(text: str, status: int) -> HTMLResponse:
        page = TEMPLATES.get_template("runs.html").render(message=text)
        return HTMLResponse(page, status_code=status, headers=HEADERS)

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        try:
            runs = list_runs(root)
        except (OSError, ValueError):
            return message(
                "Could not read saved run metadata. Check the runs folder.", 422
            )
        page = TEMPLATES.get_template("runs.html").render(runs=runs)
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def report(run_id: str) -> HTMLResponse:
        if not re.fullmatch(RUN_ID_PATTERN, run_id):
            return message("Run not found.", 404)
        directory = root / run_id
        try:
            if directory.resolve() != directory or not directory.is_dir():
                return message("Run not found.", 404)
            for name in (
                "metadata.json",
                "findings.json",
                "timeline.jsonl",
                "markers.jsonl",
            ):
                artifact = directory / name
                if artifact.resolve() != artifact:
                    return message("The saved run contains a linked artifact.", 422)
            page = render_saved_run(directory, show_dashboard_link=True)
        except (OSError, RuntimeError, ValueError):
            return message(
                "Could not open this run. Check its saved analysis files.", 422
            )
        return HTMLResponse(page, headers=HEADERS)

    return app


def serve_dashboard(
    runs_dir: Annotated[
        Path, typer.Option(file_okay=False, help="Root directory of saved runs.")
    ] = Path("runs"),
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8765,
) -> None:
    """Open a local web dashboard for saved analysis reports."""
    uvicorn.run(
        create_dashboard(runs_dir), host="127.0.0.1", port=port, proxy_headers=False
    )
