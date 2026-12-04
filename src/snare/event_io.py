"""Read normalized event timelines from disk."""

from codecs import BOM_UTF8
from collections import deque
from collections.abc import Generator, Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC
from itertools import islice
from pathlib import Path

from pydantic import ValidationError

from snare.models import Artifact, Event


class TimelineRow(Artifact):
    index: int
    event: Event


class TimelinePage(Artifact):
    items: list[TimelineRow]
    next_offset: int | None


def recorded_capture_index(event: Event) -> int | None:
    if event.source not in {"memory", "process", "kernel"}:
        return None
    value = event.data.get("capture_index")
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


@dataclass(frozen=True)
class TimelineFilter:
    source: str = ""
    kind: str = ""
    pid: int | None = None
    capture: int | None = None

    def matches(self, event: Event) -> bool:
        if self.source and event.source != self.source:
            return False
        if self.kind and event.kind != self.kind:
            return False
        if self.capture is not None and recorded_capture_index(event) != self.capture:
            return False
        if self.pid is None:
            return True
        pid = event.data.get("pid")
        return isinstance(pid, int) and not isinstance(pid, bool) and pid == self.pid


def read_events(path: Path) -> Generator[Event, None, None]:
    """Read a timeline and report malformed rows with their file and line."""
    with path.open("rb") as stream:
        previous = -1
        for number, line in enumerate(stream, start=1):
            if number == 1:
                line = line.removeprefix(BOM_UTF8)
            try:
                event = Event.model_validate_json(line)
            except ValidationError as error:
                issue = error.errors(include_input=False, include_url=False)[0]
                field = ".".join(map(str, issue["loc"]))
                detail = f"{field}: {issue['msg']}" if field else issue["msg"]
                raise ValueError(f"{path}:{number}: {detail}") from error
            if event.t_ns < previous:
                raise ValueError(
                    f"{path}:{number}: t_ns is earlier than the preceding event."
                )
            previous = event.t_ns
            yield event


def referenced_events(path: Path, references: Iterable[str]) -> dict[str, Event]:
    """Load only referenced rows, while validating the timeline in its entirety."""
    return select_referenced_events(read_events(path), references)


def timeline_reference_index(ref: str) -> str | None:
    """Return the canonical row number of a timeline reference."""
    prefix, _, index = ref.partition("#")
    if prefix == "timeline" and index.isascii() and index.isdecimal():
        return index.lstrip("0") or "0"
    return None


def select_referenced_events(
    events: Iterable[Event], references: Iterable[str]
) -> dict[str, Event]:
    """Select references by absolute row index from an event stream."""
    by_index: dict[str, list[str]] = {}
    for ref in sorted(set(references)):
        if (index := timeline_reference_index(ref)) is not None:
            by_index.setdefault(index, []).append(ref)

    return {
        ref: event
        for index, event in enumerate(events)
        for ref in by_index.get(str(index), ())
    }


def read_timeline_page(path: Path, offset: int, limit: int) -> TimelinePage:
    """Read a bounded page with stable, zero-based evidence indices."""
    with closing(read_events(path)) as events:
        page = list(islice(events, offset, offset + limit + 1))
    return TimelinePage(
        items=[
            TimelineRow(index=index, event=event)
            for index, event in enumerate(page[:limit], offset)
        ],
        next_offset=offset + limit if len(page) > limit else None,
    )


def filter_timeline_page(
    path: Path, offset: int, limit: int, filters: TimelineFilter
) -> tuple[TimelinePage, int | None]:
    """Use absolute timeline indices for cursors, even when filtering rows."""
    if filters == TimelineFilter():
        return read_timeline_page(path, offset, limit), max(
            0, offset - limit
        ) if offset else None

    previous: deque[int] = deque(maxlen=limit)
    items: list[TimelineRow] = []
    next_offset = None
    with closing(read_events(path)) as events:
        for index, event in enumerate(events):
            if not filters.matches(event):
                continue
            if index < offset:
                previous.append(index)
            elif len(items) == limit:
                next_offset = index
                break
            else:
                items.append(TimelineRow(index=index, event=event))
    return TimelinePage(items=items, next_offset=next_offset), previous[
        0
    ] if previous else None


def merge_recorded_events(paths: Iterable[Path]) -> Iterator[Event]:
    """Rebase recorded events using wall time and file order for ties."""
    return rebase_wall_time(event for path in paths for event in read_events(path))


def rebase_wall_time(events: Iterable[Event]) -> Iterator[Event]:
    """Sort observations by UTC wall time, preserving input order for ties."""
    timed = [(event.wall_time.astimezone(UTC), event) for event in events]
    timed.sort(key=lambda item: item[0])
    if timed:
        origin = timed[0][0]
        for timestamp, event in timed:
            delta = timestamp - origin
            t_ns = (
                (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
            ) * 1000
            yield event.model_copy(update={"t_ns": t_ns})
