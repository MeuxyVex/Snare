"""Organize recorded process snapshots and their related memory observations."""

from collections import Counter
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, Field, JsonValue

from snare.event_io import TimelineRow, read_events, read_timeline_page
from snare.memory_ranges import (
    AddressField,
    ThreadStartContext,
    locate_pe_sections,
    recorded_memory_range,
    recorded_thread_start,
    resolve_thread_starts,
)
from snare.models import Artifact, Event

DetailKind = Literal["modules", "regions", "threads"]
DETAIL_KINDS: dict[str, DetailKind] = {
    "memory.module_snapshot": "modules",
    "memory.vad_snapshot": "regions",
    "memory.thread_snapshot": "threads",
}


class EvidenceCount(Artifact):
    count: int
    first_index: int


class ProcessObservation(Artifact):
    index: int
    captured_at: AwareDatetime
    pid: int
    image: str
    parent_pid: int | None
    parent_index: int | None = None
    created_at: str | None = None
    exited_at: str | None = None
    ambiguous_pid: bool = False
    modules: EvidenceCount | None = None
    regions: EvidenceCount | None = None
    threads: EvidenceCount | None = None


class ProcessPage(Artifact):
    items: list[ProcessObservation]
    total: int
    next_offset: int | None


class ProcessDetails(Artifact):
    process: ProcessObservation
    kind: DetailKind
    items: list[TimelineRow]
    total: int
    next_offset: int | None
    thread_context: dict[int, ThreadStartContext] = Field(default_factory=dict)


class RangeThreadRow(Artifact):
    row: TimelineRow
    address: str
    address_field: AddressField


class RangeThreadStarts(Artifact):
    selected: TimelineRow
    owner_status: Literal["matched", "missing", "ambiguous"]
    process_index: int | None
    items: list[RangeThreadRow]
    total: int
    next_offset: int | None


ProcessIdentity = tuple[datetime, int, str]


def _pid(value: JsonValue) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _identity(event: Event) -> ProcessIdentity | None:
    pid = _pid(event.data.get("pid"))
    if pid is None:
        return None
    capture = event.wall_time.astimezone(UTC)
    if (event.source, event.kind) == ("memory", "memory.thread_snapshot"):
        return (capture, pid, "") if _pid(event.data.get("tid")) is not None else None
    image = event.data.get("image")
    if not isinstance(image, str) or not image.strip():
        return None
    return capture, pid, image


def _observation(
    index: int, event: Event, identity: ProcessIdentity
) -> ProcessObservation:
    capture, pid, image = identity
    created, exited = event.data.get("created_at"), event.data.get("exited_at")
    return ProcessObservation(
        index=index,
        captured_at=capture,
        pid=pid,
        image=image,
        parent_pid=_pid(event.data.get("ppid")),
        created_at=created if isinstance(created, str) else None,
        exited_at=exited if isinstance(exited, str) else None,
    )


def process_page(
    events: Iterable[Event], *, query: str, offset: int, limit: int
) -> ProcessPage:
    """Link observations from the same capture, PID and process image."""
    processes: list[ProcessObservation] = []
    pid_counts: Counter[tuple[datetime, int]] = Counter()
    pid_indices: dict[tuple[datetime, int], int] = {}
    details: dict[tuple[datetime, int, str, DetailKind], EvidenceCount] = {}

    for index, event in enumerate(events):
        identity = _identity(event)
        if identity is None:
            continue
        capture, pid, image = identity
        if (event.source, event.kind) == ("process", "process.snapshot"):
            processes.append(_observation(index, event, identity))
            pid_counts[capture, pid] += 1
            pid_indices[capture, pid] = index
        elif event.source == "memory" and (kind := DETAIL_KINDS.get(event.kind)):
            key = (capture, pid, image.casefold(), kind)
            tally = details.get(key)
            if tally is None:
                details[key] = EvidenceCount(count=1, first_index=index)
            else:
                tally.count += 1

    needle = query.strip().casefold()
    matches = [
        row
        for row in processes
        if needle in row.image.casefold() or needle in str(row.pid)
    ]
    rows = matches[offset : offset + limit]
    for row in rows:
        row.ambiguous_pid = pid_counts[row.captured_at, row.pid] > 1
        if row.ambiguous_pid:
            continue
        if row.parent_pid is not None and row.parent_pid != row.pid:
            parent = (row.captured_at, row.parent_pid)
            if pid_counts[parent] == 1:
                row.parent_index = pid_indices[parent]
        row.modules = details.get(
            (row.captured_at, row.pid, row.image.casefold(), "modules")
        )
        row.regions = details.get(
            (row.captured_at, row.pid, row.image.casefold(), "regions")
        )
        row.threads = details.get((row.captured_at, row.pid, "", "threads"))
    return ProcessPage(
        items=rows,
        total=len(matches),
        next_offset=offset + limit if offset + limit < len(matches) else None,
    )


def process_details(
    path: Path, index: int, *, kind: DetailKind, offset: int, limit: int
) -> ProcessDetails | None:
    """Page through evidence from the selected capture and process identity."""
    selected = read_timeline_page(path, index, 1).items
    if not selected:
        return None
    event = selected[0].event
    identity = _identity(event)
    if (event.source, event.kind) != (
        "process",
        "process.snapshot",
    ) or identity is None:
        return None
    process = _observation(index, event, identity)
    parent_indices = []
    matches = 0
    total = 0
    results: list[TimelineRow] = []
    for row_index, related in enumerate(read_events(path)):
        related_identity = _identity(related)
        if related_identity is None:
            continue
        timestamp, pid, image = related_identity
        if timestamp != process.captured_at:
            continue
        if (related.source, related.kind) == ("process", "process.snapshot"):
            if pid == process.pid:
                matches += 1
            elif pid == process.parent_pid:
                parent_indices.append(row_index)
        elif (
            related.source == "memory"
            and DETAIL_KINDS.get(related.kind) == kind
            and pid == process.pid
            and (kind == "threads" or image.casefold() == process.image.casefold())
        ):
            if offset <= total < offset + limit:
                results.append(TimelineRow(index=row_index, event=related))
            total += 1

    process.ambiguous_pid = matches > 1
    if process.ambiguous_pid:
        results, total = [], 0
    elif len(parent_indices) == 1:
        process.parent_index = parent_indices[0]
    thread_context = {}
    if kind == "threads" and results:
        thread_context = resolve_thread_starts(results, _process_ranges(path, process))
        locate_pe_sections(thread_context.values(), read_events(path))
    return ProcessDetails(
        process=process,
        kind=kind,
        items=results,
        total=total,
        next_offset=offset + limit if offset + limit < total else None,
        thread_context=thread_context,
    )


def _process_ranges(path: Path, process: ProcessObservation) -> Iterator[TimelineRow]:
    identity = (process.captured_at, process.pid, process.image.casefold())
    for index, event in enumerate(read_events(path)):
        if event.source != "memory" or DETAIL_KINDS.get(event.kind) not in (
            "modules",
            "regions",
        ):
            continue
        if (candidate := _identity(event)) is not None:
            timestamp, pid, image = candidate
            if (timestamp, pid, image.casefold()) == identity:
                yield TimelineRow(index=index, event=event)


def range_thread_starts(
    path: Path, index: int, *, offset: int, limit: int
) -> RangeThreadStarts | None:
    selected = read_timeline_page(path, index, 1).items
    if not selected:
        return None
    event = selected[0].event
    bounds = recorded_memory_range(event)
    identity = _identity(event)
    if bounds is None or identity is None:
        return None
    _, lower, upper = bounds
    capture, pid, image = identity
    owner_count = 0
    matching_owner = None
    total = 0
    items: list[RangeThreadRow] = []
    for row_index, other in enumerate(read_events(path)):
        candidate = _identity(other)
        if candidate is None or candidate[:2] != (capture, pid):
            continue
        if (other.source, other.kind) == ("process", "process.snapshot"):
            owner_count += 1
            if candidate[2].casefold() == image.casefold():
                matching_owner = row_index
        elif (start := recorded_thread_start(other)) is not None:
            address, field = start
            if lower <= address <= upper:
                if offset <= total < offset + limit:
                    items.append(
                        RangeThreadRow(
                            row=TimelineRow(index=row_index, event=other),
                            address=hex(address),
                            address_field=field,
                        )
                    )
                total += 1

    owner_status: Literal["matched", "missing", "ambiguous"] = "missing"
    process_index = None
    if owner_count > 1:
        owner_status = "ambiguous"
    elif matching_owner is not None:
        owner_status, process_index = "matched", matching_owner
    if owner_status != "matched":
        items, total = [], 0
    return RangeThreadStarts(
        selected=selected[0],
        owner_status=owner_status,
        process_index=process_index,
        items=items,
        total=total,
        next_offset=offset + limit if offset + limit < total else None,
    )
