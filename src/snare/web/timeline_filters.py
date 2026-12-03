"""Share timeline filter parameters across HTML and JSON routes."""

from typing import Annotated
from urllib.parse import urlencode

from fastapi import Depends, Query

from snare.event_io import TimelineFilter


def _filters(
    source: Annotated[str, Query(max_length=24)] = "",
    kind: Annotated[str, Query(max_length=96)] = "",
    pid: Annotated[str, Query(pattern=r"^[0-9]{0,10}$")] = "",
) -> TimelineFilter:
    return TimelineFilter(
        source=source.strip(), kind=kind.strip(), pid=int(pid) if pid else None
    )


TimelineFilterQuery = Annotated[TimelineFilter, Depends(_filters)]


def filter_query(filters: TimelineFilter) -> str:
    fields = {
        "source": filters.source,
        "kind": filters.kind,
        "pid": str(filters.pid) if filters.pid is not None else "",
    }
    return urlencode({key: value for key, value in fields.items() if value})
