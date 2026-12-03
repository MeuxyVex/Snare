"""Read saved runs through the local dashboard's JSON API."""

import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from itertools import islice
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from snare.event_io import read_events
from snare.models import Artifact, Event, Finding, Run
from snare.network.indicators import IndicatorExport, collect_indicators
from snare.runs import list_runs, load_findings, load_run, local_run_directory

CACHE_HEADERS = {"Cache-Control": "no-store"}
MAX_PAGE_SIZE = 500


class TimelineRow(Artifact):
    index: int
    event: Event


class TimelinePage(Artifact):
    items: list[TimelineRow]
    next_offset: int | None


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


def saved_run_api(root: Path) -> APIRouter:
    router = APIRouter(prefix="/api/v1/runs", dependencies=[Depends(_no_store)])

    def open_run(run_id: str, *artifacts: str) -> tuple[Path, Run]:
        try:
            directory = local_run_directory(root, run_id, ("metadata.json", *artifacts))
            metadata = directory / "metadata.json"
            if not metadata.exists():
                raise FileNotFoundError(run_id)
        except FileNotFoundError as error:
            raise HTTPException(
                404, detail="Saved run not found.", headers=CACHE_HEADERS
            ) from error
        if not metadata.is_file() or any(
            not (directory / name).is_file() for name in artifacts
        ):
            raise ValueError("Missing or invalid run artifact")
        return directory, load_run(metadata, expected_id=run_id)

    @router.get("")
    def runs() -> list[Run]:
        with _read_artifacts():
            return list_runs(root)

    @router.get("/{run_id}")
    def run(run_id: str) -> Run:
        with _read_artifacts():
            _, metadata = open_run(run_id)
            return metadata

    @router.get("/{run_id}/findings")
    def findings(run_id: str) -> list[Finding]:
        with _read_artifacts():
            directory, _ = open_run(run_id, "findings.json")
            return load_findings(directory / "findings.json")

    @router.get("/{run_id}/indicators")
    def indicators(run_id: str) -> IndicatorExport:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl")
            return collect_indicators(run_id, read_events(directory / "timeline.jsonl"))

    @router.get("/{run_id}/timeline")
    def timeline(
        run_id: str,
        offset: Annotated[int, Query(ge=0, le=sys.maxsize - MAX_PAGE_SIZE - 1)] = 0,
        limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 100,
    ) -> TimelinePage:
        with _read_artifacts():
            directory, _ = open_run(run_id, "timeline.jsonl")
            with closing(read_events(directory / "timeline.jsonl")) as events:
                page = list(islice(events, offset, offset + limit + 1))
        return TimelinePage(
            items=[
                TimelineRow(index=index, event=event)
                for index, event in enumerate(page[:limit], offset)
            ],
            next_offset=offset + limit if len(page) > limit else None,
        )

    return router
