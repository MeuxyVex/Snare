"""Serve a read-only local dashboard for saved analyses."""

import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from typing import Annotated, get_args
from urllib.parse import urlencode

import typer
import uvicorn
from fastapi import FastAPI, Query
from fastapi import Path as UrlPath
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse
from jinja2 import Environment, PackageLoader, select_autoescape

from snare.acquisition.file_hashes import SHA256_PATTERN, file_path_key
from snare.acquisition.pe_inspections import (
    PE_INSPECTION_KIND,
    pe_inspection_key,
    recorded_pe_image,
)
from snare.compare import compare_findings
from snare.event_io import (
    filter_timeline_page,
    read_events,
    read_timeline_page,
    recorded_capture_index,
    timeline_reference_index,
)
from snare.file_correlation import matching_file_evidence, recorded_file_digest
from snare.file_inventory import FileKind, compare_file_revisions, file_page
from snare.indicator_match import match_indicators
from snare.memory_ranges import recorded_memory_range
from snare.models import EventSource
from snare.network.correlation import network_keys, related_network_events
from snare.network.display_filter import capture_display_filter
from snare.network.indicators import collect_indicators
from snare.process_inventory import (
    DetailKind,
    process_details,
    process_page,
    range_thread_starts,
)
from snare.report.explain import (
    DEFAULT_CONTEXT_RADIUS,
    MAX_CONTEXT_RADIUS,
    finding_context,
)
from snare.report.html import render_saved_run
from snare.report.indicators import RunIndicators
from snare.run_verification import verify_saved_run
from snare.runs import (
    list_runs,
    load_findings,
    load_run,
    local_run_directory,
    open_local_run,
)
from snare.signature_catalog import (
    DEFAULT_CATALOG,
    CatalogOption,
    catalog_exports,
    load_catalog_export,
)
from snare.web.api import saved_run_api
from snare.web.finding_query import ContextRadiusQuery, FindingIdQuery
from snare.web.timeline_filters import TimelineFilterQuery, filter_query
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
PAGE_SIZE = 30
PageOffset = Annotated[int, Query(ge=0, le=sys.maxsize - PAGE_SIZE - 1)]


def _timeline(directory: Path) -> TimelineSummary | None:
    path = directory / "timeline.jsonl"
    try:
        if path.resolve() == path:
            return summarize_timeline(read_events(path))
    except (OSError, RuntimeError, ValueError):
        return None
    return None


def create_dashboard(runs_dir: Path, *, catalog: Path = DEFAULT_CATALOG) -> FastAPI:
    root = runs_dir.resolve()
    catalog = catalog.absolute()
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    app.include_router(saved_run_api(root))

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

    @app.get("/signatures", response_class=HTMLResponse)
    def signatures(
        q: Annotated[str, Query(max_length=256)] = "", offset: PageOffset = 0
    ) -> HTMLResponse:
        try:
            entries = catalog_exports(catalog, q)
        except (OSError, sqlite3.Error, ValueError):
            return message("Could not read the signature catalogue.", 422)
        page = TEMPLATES.get_template("signatures.html").render(
            entries=entries[offset : offset + PAGE_SIZE],
            total=len(entries),
            search=q,
            previous=max(0, offset - PAGE_SIZE) if offset else None,
            next_offset=offset + PAGE_SIZE
            if offset + PAGE_SIZE < len(entries)
            else None,
            pagination_query=urlencode({"q": q}) if q else "",
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/signatures/{digest}", response_class=HTMLResponse)
    def signature(
        digest: Annotated[str, UrlPath(pattern=f"^{SHA256_PATTERN}$")],
        run_id: Annotated[str, Query(max_length=40)] = "",
        offset: PageOffset = 0,
    ) -> HTMLResponse:
        try:
            reference = RunIndicators.from_bytes(load_catalog_export(catalog, digest))
            runs = list_runs(root)
            matches = None
            if run_id:
                directory, _ = open_local_run(root, run_id, "timeline.jsonl")
                with closing(read_events(directory / "timeline.jsonl")) as events:
                    matches = match_indicators(reference, events)
        except FileNotFoundError:
            return message("Signature export or saved run not found.", 404)
        except (OSError, RuntimeError, sqlite3.Error, ValueError):
            return message("Could not read the signature export or saved run.", 422)
        total = len(matches) if matches is not None else 0
        page = TEMPLATES.get_template("signature_matches.html").render(
            digest=digest,
            reference=reference,
            runs=runs,
            run_id=run_id,
            reference_available=any(run.run_id == reference.run_id for run in runs),
            matches=matches[offset : offset + PAGE_SIZE]
            if matches is not None
            else None,
            total=total,
            timeline_reference_index=timeline_reference_index,
            previous=max(0, offset - PAGE_SIZE) if offset else None,
            next_offset=offset + PAGE_SIZE if offset + PAGE_SIZE < total else None,
            pagination_query=urlencode({"run_id": run_id}),
        )
        return HTMLResponse(page, headers=HEADERS)

    def saved_report(run_id: str, *, attachment: bool) -> HTMLResponse:
        try:
            directory = local_run_directory(
                root,
                run_id,
                ("metadata.json", "findings.json", "timeline.jsonl", "markers.jsonl"),
            )
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("The saved run contains an unavailable artifact.", 422)
        try:
            page = render_saved_run(directory, show_dashboard_link=not attachment)
        except (OSError, RuntimeError, ValueError):
            return message(
                "Could not open this run. Check its saved analysis files.", 422
            )
        headers = dict(HEADERS)
        if attachment:
            headers["Content-Disposition"] = (
                f'attachment; filename="snare-{run_id}.html"'
            )
        return HTMLResponse(page, headers=headers)

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def report(run_id: str) -> HTMLResponse:
        return saved_report(run_id, attachment=False)

    @app.get("/runs/{run_id}/report.html", response_class=HTMLResponse)
    def download_report(run_id: str) -> HTMLResponse:
        return saved_report(run_id, attachment=True)

    @app.get("/runs/{run_id}/finding-context", response_class=HTMLResponse)
    def review_finding(
        run_id: str,
        finding_id: FindingIdQuery,
        radius: ContextRadiusQuery = DEFAULT_CONTEXT_RADIUS,
    ) -> HTMLResponse:
        try:
            result = finding_context(root, run_id, finding_id, radius=radius)
        except FileNotFoundError:
            return message("Run or finding not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved finding context.", 422)
        page = TEMPLATES.get_template("finding_context.html").render(
            result=result, max_radius=MAX_CONTEXT_RADIUS
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/runs/{run_id}/verification", response_class=HTMLResponse)
    def verification(run_id: str) -> HTMLResponse:
        try:
            directory, run = open_local_run(
                root, run_id, "timeline.jsonl", "findings.json"
            )
            result = verify_saved_run(directory, run_id)
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved run files.", 422)
        page = TEMPLATES.get_template("verification.html").render(
            run=run, result=result
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/runs/{run_id}/timeline", response_class=HTMLResponse)
    def timeline(
        run_id: str, filters: TimelineFilterQuery, offset: PageOffset = 0
    ) -> HTMLResponse:
        try:
            directory, run = open_local_run(root, run_id, "timeline.jsonl")
            items, previous = filter_timeline_page(
                directory / "timeline.jsonl", offset, PAGE_SIZE, filters
            )
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved timeline.", 422)
        page = TEMPLATES.get_template("timeline.html").render(
            run=run,
            rows=items.items,
            offset=offset,
            previous=previous,
            next_offset=items.next_offset,
            has_network_keys=network_keys,
            recorded_memory_range=recorded_memory_range,
            capture_display_filter=capture_display_filter,
            recorded_capture_index=recorded_capture_index,
            recorded_file_digest=recorded_file_digest,
            pe_inspection_key=pe_inspection_key,
            filters=filters,
            sources=get_args(EventSource),
            pagination_query=filter_query(filters),
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/runs/{run_id}/timeline/{index}/related", response_class=HTMLResponse)
    def related_events(
        run_id: str, index: Annotated[int, UrlPath(ge=0, le=sys.maxsize - 1)]
    ) -> HTMLResponse:
        try:
            directory, run = open_local_run(root, run_id, "timeline.jsonl")
            result = related_network_events(directory / "timeline.jsonl", index)
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved timeline.", 422)
        if result is None:
            return message("Timeline event not found.", 404)
        page = TEMPLATES.get_template("related.html").render(
            run=run, result=result, capture_display_filter=capture_display_filter
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get(
        "/runs/{run_id}/timeline/{index}/thread-starts", response_class=HTMLResponse
    )
    def range_threads(
        run_id: str,
        index: Annotated[int, UrlPath(ge=0, le=sys.maxsize - 2)],
        offset: PageOffset = 0,
    ) -> HTMLResponse:
        try:
            directory, run = open_local_run(root, run_id, "timeline.jsonl")
            result = range_thread_starts(
                directory / "timeline.jsonl", index, offset=offset, limit=PAGE_SIZE
            )
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved thread observations.", 422)
        if result is None:
            return message("Recorded memory range not found.", 404)
        page = TEMPLATES.get_template("range_threads.html").render(
            run=run,
            result=result,
            previous=max(0, offset - PAGE_SIZE) if offset else None,
            next_offset=result.next_offset,
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get(
        "/runs/{run_id}/timeline/{index}/file-matches", response_class=HTMLResponse
    )
    def file_matches(
        run_id: str,
        index: Annotated[int, UrlPath(ge=0, le=sys.maxsize - 2)],
        offset: PageOffset = 0,
    ) -> HTMLResponse:
        try:
            directory, run = open_local_run(root, run_id, "timeline.jsonl")
            result = matching_file_evidence(
                directory / "timeline.jsonl", index, offset=offset, limit=PAGE_SIZE
            )
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved timeline.", 422)
        if result is None:
            return message("Comparable file observation not found.", 404)
        page = TEMPLATES.get_template("file_matches.html").render(
            run=run,
            result=result,
            pe_inspection_key=pe_inspection_key,
            previous=max(0, offset - PAGE_SIZE) if offset else None,
            next_offset=result.next_offset,
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/runs/{run_id}/timeline/{index}/pe", response_class=HTMLResponse)
    def pe_inspection(
        run_id: str, index: Annotated[int, UrlPath(ge=0, le=sys.maxsize - 2)]
    ) -> HTMLResponse:
        try:
            directory, run = open_local_run(root, run_id, "timeline.jsonl")
            timeline = read_timeline_page(directory / "timeline.jsonl", index, 1)
            if not timeline.items:
                return message("PE inspection not found.", 404)
            event = timeline.items[0].event
            if (event.source, event.kind) != ("analyst", PE_INSPECTION_KIND):
                return message("PE inspection not found.", 404)
            if pe_inspection_key(event) is None:
                return message("Could not read the saved PE inspection.", 422)
            inspection = recorded_pe_image(event)
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved PE inspection.", 422)
        page = TEMPLATES.get_template("pe_inspection.html").render(
            run=run,
            index=index,
            event=event,
            inspection=inspection,
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/runs/{run_id}/indicators", response_class=HTMLResponse)
    def indicators(run_id: str, offset: PageOffset = 0) -> HTMLResponse:
        try:
            directory, run = open_local_run(root, run_id, "timeline.jsonl")
            data = collect_indicators(run_id, read_events(directory / "timeline.jsonl"))
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved timeline.", 422)
        page = TEMPLATES.get_template("indicators.html").render(
            run=run,
            rows=data.indicators[offset : offset + PAGE_SIZE],
            total=len(data.indicators),
            previous=max(0, offset - PAGE_SIZE) if offset else None,
            next_offset=offset + PAGE_SIZE
            if offset + PAGE_SIZE < len(data.indicators)
            else None,
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/runs/{run_id}/processes", response_class=HTMLResponse)
    def processes(
        run_id: str,
        offset: PageOffset = 0,
        q: Annotated[str, Query(max_length=128)] = "",
    ) -> HTMLResponse:
        try:
            directory, run = open_local_run(root, run_id, "timeline.jsonl")
            data = process_page(
                read_events(directory / "timeline.jsonl"),
                query=q,
                offset=offset,
                limit=PAGE_SIZE,
            )
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved process inventory.", 422)
        page = TEMPLATES.get_template("processes.html").render(
            run=run,
            rows=data.items,
            total=data.total,
            page_query=q,
            pagination_query=urlencode({"q": q}) if q else "",
            previous=max(0, offset - PAGE_SIZE) if offset else None,
            next_offset=data.next_offset,
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/runs/{run_id}/processes/{index}", response_class=HTMLResponse)
    def process_observations(
        run_id: str,
        index: Annotated[int, UrlPath(ge=0, le=sys.maxsize - 2)],
        kind: DetailKind = "modules",
        offset: PageOffset = 0,
    ) -> HTMLResponse:
        try:
            directory, run = open_local_run(root, run_id, "timeline.jsonl")
            details = process_details(
                directory / "timeline.jsonl",
                index,
                kind=kind,
                offset=offset,
                limit=PAGE_SIZE,
            )
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved process observations.", 422)
        if details is None:
            return message("Process observation not found.", 404)
        page = TEMPLATES.get_template("process_details.html").render(
            run=run,
            details=details,
            file_path_key=file_path_key,
            recorded_memory_range=recorded_memory_range,
            previous=max(0, offset - PAGE_SIZE) if offset else None,
            next_offset=details.next_offset,
            pagination_query=urlencode({"kind": kind}),
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/runs/{run_id}/files", response_class=HTMLResponse)
    def files(
        run_id: str,
        offset: PageOffset = 0,
        q: Annotated[str, Query(max_length=256)] = "",
        path: Annotated[str, Query(max_length=2048)] = "",
        kind: FileKind = "hash",
    ) -> HTMLResponse:
        try:
            directory, run = open_local_run(root, run_id, "timeline.jsonl")
            data = file_page(
                read_events(directory / "timeline.jsonl"),
                query=q,
                path=path,
                kind=kind,
                offset=offset,
                limit=PAGE_SIZE,
            )
        except FileNotFoundError:
            return message("Run not found.", 404)
        except (OSError, RuntimeError, ValueError):
            return message("Could not read the saved file inventory.", 422)
        filters = {key: value for key, value in {"q": q, "path": path}.items() if value}
        if kind == "pe":
            filters["kind"] = kind
        query = urlencode(filters)
        page = TEMPLATES.get_template("files.html").render(
            run=run,
            rows=data.items,
            total=data.total,
            search=q,
            exact_path=path,
            kind=kind,
            previous=max(0, offset - PAGE_SIZE) if offset else None,
            next_offset=data.next_offset,
            pagination_query=query,
        )
        return HTMLResponse(page, headers=HEADERS)

    @app.get("/compare", response_class=HTMLResponse)
    def compare(left: str, right: str) -> HTMLResponse:
        try:
            files = ("metadata.json", "findings.json")
            left_dir = local_run_directory(root, left, files)
            right_dir = local_run_directory(root, right, files)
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
        indicator_groups = None
        file_changes = None
        if left_timeline is not None and right_timeline is not None:
            before, after = left_timeline.destinations, right_timeline.destinations
            destination_groups = [
                ("Only in reference", sorted(before - after)),
                ("Shared", sorted(before & after)),
                ("Only in compared run", sorted(after - before)),
            ]
            left_values = {
                key for key in left_timeline.indicators if key[0] != "outbound_ip"
            }
            right_values = {
                key for key in right_timeline.indicators if key[0] != "outbound_ip"
            }
            indicator_groups = [
                ("Only in reference", sorted(left_values - right_values)),
                ("Shared", sorted(left_values & right_values)),
                ("Only in compared run", sorted(right_values - left_values)),
            ]
            if left_timeline.file_revisions and right_timeline.file_revisions:
                file_changes = compare_file_revisions(
                    left_timeline.file_revisions, right_timeline.file_revisions
                )
        page = TEMPLATES.get_template("compare.html").render(
            left=left_run,
            right=right_run,
            timelines=[
                ("Reference run", left_timeline),
                ("Compared run", right_timeline),
            ],
            destination_groups=destination_groups,
            indicator_groups=indicator_groups,
            file_changes=file_changes,
            left_occurrences=left_timeline.indicators if left_timeline else {},
            right_occurrences=right_timeline.indicators if right_timeline else {},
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
    catalog: CatalogOption = DEFAULT_CATALOG,
) -> None:
    """Open a local web dashboard for saved analysis reports."""
    uvicorn.run(
        create_dashboard(runs_dir, catalog=catalog),
        host="127.0.0.1",
        port=port,
        proxy_headers=False,
    )
