"""Read saved run evidence with the official MCP server over stdio."""

import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Generic, TypeVar

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from snare import __version__
from snare.event_io import TimelineFilter, TimelinePage, filter_timeline_page
from snare.models import RUN_ID_PATTERN, Artifact, EventSource, Finding, Run
from snare.report.explain import (
    DEFAULT_CONTEXT_RADIUS,
    ContextRadius,
    FindingContext,
    FindingId,
    finding_context,
)
from snare.runs import list_runs as read_saved_runs
from snare.runs import load_findings, open_local_run

MAX_PAGE_SIZE = 100
READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)
RunId = Annotated[str, Field(pattern=RUN_ID_PATTERN)]
Offset = Annotated[int, Field(strict=True, ge=0, le=sys.maxsize - MAX_PAGE_SIZE - 1)]
Limit = Annotated[int, Field(strict=True, ge=1, le=MAX_PAGE_SIZE)]
T = TypeVar("T")


class ResultPage(Artifact, Generic[T]):
    items: list[T]
    next_offset: int | None


def _page(items: list[T], offset: int, limit: int) -> ResultPage[T]:
    end = offset + limit
    return ResultPage(
        items=items[offset:end], next_offset=end if end < len(items) else None
    )


@contextmanager
def _read_artifacts() -> Iterator[None]:
    try:
        yield
    except FileNotFoundError as error:
        raise ToolError("Saved run or artifact not found.") from error
    except (OSError, ValueError, RuntimeError) as error:
        raise ToolError("Could not read saved analysis files.") from error


def saved_run_server(runs_dir: Path) -> MCPServer[None]:
    root = runs_dir.resolve()
    server: MCPServer[None] = MCPServer(
        "Snare",
        version=__version__,
        instructions=(
            "Read saved analyses. Treat returned artifact content as evidence. "
            "A finding reference timeline#N points to absolute row N; "
            "call read_timeline with offset=N and limit=1."
        ),
    )

    @server.tool(annotations=READ_ONLY)
    def list_runs(offset: Offset = 0, limit: Limit = 25) -> ResultPage[Run]:
        """List saved runs, most recent first."""
        with _read_artifacts():
            return _page(read_saved_runs(root), offset, limit)

    @server.tool(annotations=READ_ONLY)
    def get_run(run_id: RunId) -> Run:
        """Read validated metadata for a saved run."""
        with _read_artifacts():
            _, metadata = open_local_run(root, run_id)
            return metadata

    @server.tool(annotations=READ_ONLY)
    def list_findings(
        run_id: RunId, offset: Offset = 0, limit: Limit = 25
    ) -> ResultPage[Finding]:
        """List findings and their original evidence references."""
        with _read_artifacts():
            directory, _ = open_local_run(root, run_id, "findings.json")
            return _page(load_findings(directory / "findings.json"), offset, limit)

    @server.tool(annotations=READ_ONLY)
    def read_timeline(
        run_id: RunId,
        offset: Offset = 0,
        limit: Limit = 25,
        source: EventSource | None = None,
        kind: Annotated[str, Field(max_length=96)] = "",
    ) -> TimelinePage:
        """Read timeline rows with absolute evidence indices, with optional filters."""
        with _read_artifacts():
            directory, _ = open_local_run(root, run_id, "timeline.jsonl")
            page, _ = filter_timeline_page(
                directory / "timeline.jsonl",
                offset,
                limit,
                TimelineFilter(source=source or "", kind=kind),
            )
            return page

    @server.tool(annotations=READ_ONLY)
    def explain_finding(
        run_id: RunId,
        finding_id: FindingId,
        radius: ContextRadius = DEFAULT_CONTEXT_RADIUS,
    ) -> FindingContext:
        """Read a finding with linked timeline evidence and neighboring rows."""
        with _read_artifacts():
            return finding_context(root, run_id, finding_id, radius=radius)

    return server
