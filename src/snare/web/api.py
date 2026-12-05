"""Serve saved runs through the local JSON API."""

import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi import Path as UrlPath
from pydantic import Field, field_validator

from snare.event_io import TimelinePage, filter_timeline_page, read_events
from snare.file_correlation import FileMatches, matching_file_evidence
from snare.file_inventory import FileKind, FilePage, file_page
from snare.markers import MarkerWriteConflict, add_marker, marker_for_event
from snare.models import Artifact, Finding, Marker, Run
from snare.network.correlation import NetworkRelations, related_network_events
from snare.network.indicators import IndicatorExport, collect_indicators
from snare.process_inventory import (
    DetailKind,
    ProcessDetails,
    ProcessPage,
    RangeThreadStarts,
    process_details,
    process_page,
    range_thread_starts,
)
from snare.report.explain import DEFAULT_CONTEXT_RADIUS, FindingContext, finding_context
from snare.run_verification import RunVerification, verify_saved_run
from snare.runs import list_runs, load_findings, open_local_run
from snare.web.api_tokens import ApiTokenFile
from snare.web.finding_query import ContextRadiusQuery, FindingIdQuery
from snare.web.timeline_filters import TimelineFilterQuery

CACHE_HEADERS = {"Cache-Control": "no-store"}
MAX_PAGE_SIZE = 500


class MarkerRequest(Artifact):
    event_index: Annotated[int, Field(strict=True, ge=0, le=sys.maxsize - 1)]
    text: Annotated[str, Field(min_length=1, max_length=4096)]

    @field_validator("text")
    @classmethod
    def require_note(cls, text: str) -> str:
        if not text.strip():
            raise ValueError("The note must contain text.")
        return text


def _no_store(response: Response) -> None:
    response.headers.update(CACHE_HEADERS)


@contextmanager
def _read_artifacts() -> Iterator[None]:
    try:
        yield
    except (OSError, RuntimeError, ValueError) as error:
        raise HTTPException(
            422, detail="Could not read saved analysis files.", headers=CACHE_HEADERS
        ) from error


def saved_run_api(root: Path, *, tokens: ApiTokenFile | None = None) -> APIRouter:
    router = APIRouter(dependencies=[Depends(_no_store)])
    metadata = APIRouter(
        dependencies=[Depends(tokens.require("runs:read"))] if tokens else []
    )
    evidence = APIRouter(
        dependencies=[Depends(tokens.require("runs:read", "evidence:read"))]
        if tokens
        else []
    )

    def open_run(run_id: str, *artifacts: str) -> tuple[Path, Run]:
        try:
            return open_local_run(root, run_id, *artifacts)
        except FileNotFoundError as error:
            raise HTTPException(
                404, detail="Saved run not found.", headers=CACHE_HEADERS
            ) from error

    @metadata.get("")
    def runs() -> list[Run]:
        with _read_artifacts():
            return list_runs(root)

    @metadata.get("/{run_id}")
    def run(run_id: str) -> Run:
        with _read_artifacts():
            _, metadata = open_run(run_id)
            return metadata

    @evidence.get("/{run_id}/findings")
    def findings(run_id: str) -> list[Finding]:
        with _read_artifacts():
            directory, _ = open_run(run_id, "findings.json")
            return load_findings(directory / "findings.json")

    @evidence.get("/{run_id}/finding-context")
    def context(
        run_id: str,
        finding_id: FindingIdQuery,
        radius: ContextRadiusQuery = DEFAULT_CONTEXT_RADIUS,
    ) -> FindingContext:
        with _read_artifacts():
            try:
                return finding_context(root, run_id, finding_id, radius=radius)
            except FileNotFoundError as error:
                raise HTTPException(
                    404, detail="Saved run or finding not found.", headers=CACHE_HEADERS
                ) from error

    @evidence.get("/{run_id}/indicators")
    def indicators(run_id: str) -> IndicatorExport:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl")
            return collect_indicators(run_id, read_events(directory / "timeline.jsonl"))

    @evidence.get("/{run_id}/verification")
    def verification(run_id: str) -> RunVerification:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl", "findings.json")
            return verify_saved_run(directory, run_id)

    @evidence.get("/{run_id}/processes")
    def processes(
        run_id: str,
        q: Annotated[str, Query(max_length=128)] = "",
        offset: Annotated[int, Query(ge=0, le=sys.maxsize - MAX_PAGE_SIZE - 1)] = 0,
        limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 100,
    ) -> ProcessPage:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl")
            return process_page(
                read_events(directory / "timeline.jsonl"),
                query=q,
                offset=offset,
                limit=limit,
            )

    @evidence.get("/{run_id}/files")
    def files(
        run_id: str,
        q: Annotated[str, Query(max_length=256)] = "",
        path: Annotated[str, Query(max_length=2048)] = "",
        kind: FileKind = "hash",
        offset: Annotated[int, Query(ge=0, le=sys.maxsize - MAX_PAGE_SIZE - 1)] = 0,
        limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 100,
    ) -> FilePage:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl")
            return file_page(
                read_events(directory / "timeline.jsonl"),
                query=q,
                path=path,
                kind=kind,
                offset=offset,
                limit=limit,
            )

    @evidence.get("/{run_id}/timeline")
    def timeline(
        run_id: str,
        filters: TimelineFilterQuery,
        offset: Annotated[int, Query(ge=0, le=sys.maxsize - MAX_PAGE_SIZE - 1)] = 0,
        limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 100,
    ) -> TimelinePage:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl")
            page, _ = filter_timeline_page(
                directory / "timeline.jsonl", offset, limit, filters
            )
            return page

    @evidence.get("/{run_id}/processes/{index}")
    def process_observations(
        run_id: str,
        index: Annotated[int, UrlPath(ge=0, le=sys.maxsize - 2)],
        kind: DetailKind = "modules",
        offset: Annotated[int, Query(ge=0, le=sys.maxsize - MAX_PAGE_SIZE - 1)] = 0,
        limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 100,
    ) -> ProcessDetails:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl")
            details = process_details(
                directory / "timeline.jsonl",
                index,
                kind=kind,
                offset=offset,
                limit=limit,
            )
        if details is None:
            raise HTTPException(
                404, detail="Process observation not found.", headers=CACHE_HEADERS
            )
        return details

    @evidence.get("/{run_id}/timeline/{index}/related")
    def relations(
        run_id: str, index: Annotated[int, UrlPath(ge=0, le=sys.maxsize - 1)]
    ) -> NetworkRelations:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl")
            result = related_network_events(directory / "timeline.jsonl", index)
        if result is None:
            raise HTTPException(
                404, detail="Timeline event not found.", headers=CACHE_HEADERS
            )
        return result

    @evidence.get("/{run_id}/timeline/{index}/file-matches")
    def file_matches(
        run_id: str,
        index: Annotated[int, UrlPath(ge=0, le=sys.maxsize - 2)],
        offset: Annotated[int, Query(ge=0, le=sys.maxsize - MAX_PAGE_SIZE - 1)] = 0,
        limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 100,
    ) -> FileMatches:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl")
            result = matching_file_evidence(
                directory / "timeline.jsonl", index, offset=offset, limit=limit
            )
        if result is None:
            raise HTTPException(
                404,
                detail="Comparable file observation not found.",
                headers=CACHE_HEADERS,
            )
        return result

    @evidence.get("/{run_id}/timeline/{index}/thread-starts")
    def range_threads(
        run_id: str,
        index: Annotated[int, UrlPath(ge=0, le=sys.maxsize - 2)],
        offset: Annotated[int, Query(ge=0, le=sys.maxsize - MAX_PAGE_SIZE - 1)] = 0,
        limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 100,
    ) -> RangeThreadStarts:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl")
            result = range_thread_starts(
                directory / "timeline.jsonl", index, offset=offset, limit=limit
            )
        if result is None:
            raise HTTPException(
                404, detail="Recorded memory range not found.", headers=CACHE_HEADERS
            )
        return result

    router.include_router(metadata, prefix="/api/v1/runs")
    router.include_router(evidence, prefix="/api/v1/runs")
    if tokens is not None:

        @router.post(
            "/api/v1/runs/{run_id}/marker",
            dependencies=[
                Depends(tokens.require("runs:read", "evidence:read", "markers:write"))
            ],
        )
        def annotate(run_id: str, note: MarkerRequest) -> Marker:
            with _read_artifacts():
                directory, _ = open_run(run_id, "timeline.jsonl")
                marker = marker_for_event(
                    directory / "timeline.jsonl", note.event_index, note.text
                )
            if marker is None:
                raise HTTPException(
                    404, "Timeline event not found.", headers=CACHE_HEADERS
                )
            try:
                add_marker(directory / "markers.jsonl", marker, deduplicate=True)
            except MarkerWriteConflict as error:
                raise HTTPException(
                    409, "Marker changes are locked.", headers=CACHE_HEADERS
                ) from error
            except (OSError, RuntimeError, ValueError) as error:
                raise HTTPException(
                    422, "Could not save the marker.", headers=CACHE_HEADERS
                ) from error
            return marker

    return router
