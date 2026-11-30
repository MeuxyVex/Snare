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

from snare.compare import compare_findings
from snare.event_io import read_events
from snare.models import RUN_ID_PATTERN
from snare.report.html import render_saved_run
from snare.runs import list_runs, load_findings, load_run
from snare.web.timeline_summary import TimelineSummary, summarize_timeline

TEMPLATES = Environment(
    loader=PackageLoader("snare.web"),
    autoescape=select_autoescape(("html",)),
)
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
}


def _timeline(directory: Path) -> TimelineSummary | None:
    path = directory / "timeline.jsonl"
    try:
        if path.resolve() == path:
            return summarize_timeline(read_events(path))
    except (OSError, RuntimeError, ValueError):
        return None
    return None


def create_dashboard(runs_dir: Path) -> FastAPI:
    root = runs_dir.resolve()
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    def message(text: str, status: int) -> HTMLResponse:
        page = TEMPLATES.get_template("runs.html").render(message=text)
        return HTMLResponse(page, status_code=status, headers=HEADERS)

    def run_dir(run_id: str, required: tuple[str, ...]) -> Path:
        if not re.fullmatch(RUN_ID_PATTERN, run_id):
            raise FileNotFoundError(run_id)
        directory = root / run_id
        if directory.resolve() != directory or not directory.is_dir():
            raise FileNotFoundError(run_id)
        for name in required:
            artifact = directory / name
            if artifact.resolve() != artifact:
                raise ValueError("Linked artifact")
        return directory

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
        try:
            directory = run_dir(
                run_id,
                ("metadata.json", "findings.json", "timeline.jsonl", "markers.jsonl"),
            )
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("The saved run contains an unavailable artifact.", 422)
        try:
            page = render_saved_run(directory, show_dashboard_link=True)
        except (OSError, RuntimeError, ValueError):
            return message(
                "Could not open this run. Check its saved analysis files.", 422
            )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/compare", response_class=HTMLResponse)
    def compare(left: str, right: str) -> HTMLResponse:
        try:
            files = ("metadata.json", "findings.json")
            left_dir = run_dir(left, files)
            right_dir = run_dir(right, files)
        except FileNotFoundError:
            return message("One or both runs were not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message(
                "One of the saved runs contains an unavailable artifact.", 422
            )
        try:
            left_run = load_run(left_dir / "metadata.json", expected_id=left)
            right_run = load_run(right_dir / "metadata.json", expected_id=right)
            changes = compare_findings(
                load_findings(left_dir / "findings.json"),
                load_findings(right_dir / "findings.json"),
            )
        except (OSError, ValueError):
            return message("Could not compare the saved findings.", 422)
        left_timeline = _timeline(left_dir)
        right_timeline = _timeline(right_dir)
        destination_groups = None
        if left_timeline is not None and right_timeline is not None:
            before, after = left_timeline.destinations, right_timeline.destinations
            destination_groups = [
                ("Only in reference", sorted(before - after)),
                ("Shared", sorted(before & after)),
                ("Only in compared run", sorted(after - before)),
            ]
        page = TEMPLATES.get_template("compare.html").render(
            left=left_run,
            right=right_run,
            timelines=[
                ("Reference run", left_timeline),
                ("Compared run", right_timeline),
            ],
            destination_groups=destination_groups,
            groups=[
                ("Added", changes.added),
                ("Removed", changes.removed),
                ("Unchanged", changes.unchanged),
            ],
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
