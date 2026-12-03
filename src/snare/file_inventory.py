"""Browse recorded static file metadata with timeline evidence."""

from collections.abc import Iterable
from datetime import UTC

from pydantic import AwareDatetime

from snare.acquisition.file_hashes import file_hash_key, file_path_key
from snare.models import Artifact, Event


class FileObservation(Artifact):
    index: int
    captured_at: AwareDatetime
    path: str
    sha256: str
    size_bytes: int | None


class FilePage(Artifact):
    items: list[FileObservation]
    total: int
    next_offset: int | None


def file_page(
    events: Iterable[Event], *, query: str, path: str, offset: int, limit: int
) -> FilePage:
    """Page through file observations without reading the referenced paths."""
    needle = query.strip().casefold().replace("/", "\\")
    wanted_path = file_path_key(path) if path else None
    rows: list[FileObservation] = []
    total = 0
    for index, event in enumerate(events):
        key = file_hash_key(event)
        original_path = event.data.get("path")
        if key is None or not isinstance(original_path, str):
            continue
        (normalized_path,), digest = key
        if path and normalized_path != wanted_path:
            continue
        if needle not in normalized_path.casefold() and needle not in digest:
            continue
        if offset <= total < offset + limit:
            size = event.data.get("size_bytes")
            size_bytes = size if type(size) is int and size >= 0 else None
            rows.append(
                FileObservation(
                    index=index,
                    captured_at=event.wall_time.astimezone(UTC),
                    path=original_path,
                    sha256=digest,
                    size_bytes=size_bytes,
                )
            )
        total += 1
    return FilePage(
        items=rows,
        total=total,
        next_offset=offset + limit if offset + limit < total else None,
    )
