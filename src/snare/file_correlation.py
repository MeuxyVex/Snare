"""Link recorded network and static observations of the same file digest."""

import re
from pathlib import Path

from snare.acquisition.file_hashes import (
    SHA256_PATTERN,
    file_fingerprint_key,
    file_hash_key,
)
from snare.acquisition.pe_inspections import PE_INSPECTION_KIND
from snare.event_io import TimelineRow, read_events, read_timeline_page
from snare.models import Artifact, Event


class FileMatches(Artifact):
    selected: TimelineRow
    sha256: str
    matches: list[TimelineRow]
    total: int
    next_offset: int | None


def _byte_count(event: Event, key: str) -> int | None:
    value = event.data.get(key)
    return value if type(value) is int and value >= 0 else None


def recorded_file_digest(event: Event) -> str | None:
    if (key := file_hash_key(event)) is not None:
        return key[1]
    if (event.source, event.kind) == ("analyst", PE_INSPECTION_KIND):
        key = file_fingerprint_key(event.data.get("path"), event.data.get("sha256"))
        return key[1] if key is not None else None
    if (event.source, event.kind) != ("network", "network.file"):
        return None
    if (
        event.data.get("timed_out") is not None
        and event.data.get("timed_out") is not False
    ):
        return None
    for key_name in ("missing_bytes", "overflow_bytes"):
        if event.data.get(key_name) is not None and _byte_count(event, key_name) != 0:
            return None
    seen = _byte_count(event, "seen_bytes")
    total = _byte_count(event, "total_bytes")
    if seen is not None and total is not None and seen != total:
        return None
    digest = event.data.get("sha256")
    return (
        digest.lower()
        if isinstance(digest, str) and re.fullmatch(SHA256_PATTERN, digest)
        else None
    )


def _file_size(event: Event) -> int | None:
    if event.source == "analyst":
        return _byte_count(event, "size_bytes")
    total = _byte_count(event, "total_bytes")
    return total if total is not None else _byte_count(event, "seen_bytes")


def matching_file_evidence(
    path: Path, index: int, *, offset: int, limit: int
) -> FileMatches | None:
    page = read_timeline_page(path, index, 1)
    if not page.items:
        return None
    selected = page.items[0]
    digest = recorded_file_digest(selected.event)
    if digest is None:
        return None
    matches: list[TimelineRow] = []
    total = 0
    selected_size = _file_size(selected.event)
    for position, event in enumerate(read_events(path)):
        if event.kind == selected.event.kind or recorded_file_digest(event) != digest:
            continue
        other_size = _file_size(event)
        if (
            selected_size is not None
            and other_size is not None
            and selected_size != other_size
        ):
            continue
        if offset <= total < offset + limit:
            matches.append(TimelineRow(index=position, event=event))
        total += 1
    return FileMatches(
        selected=selected,
        sha256=digest,
        matches=matches,
        total=total,
        next_offset=offset + limit if offset + limit < total else None,
    )
