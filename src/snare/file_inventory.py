"""Browse recorded static file metadata with timeline evidence."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC
from typing import Literal

from pydantic import AwareDatetime

from snare.acquisition.file_hashes import file_hash_key, file_path_key
from snare.acquisition.pe_inspections import pe_inspection_key
from snare.models import Artifact, Event

FileKind = Literal["hash", "pe"]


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


FileRevisions = dict[str, dict[str, int]]


@dataclass(frozen=True)
class FileRevisionDifference:
    path: str
    reference_only: list[tuple[str, int]]
    compared_only: list[tuple[str, int]]


def compare_file_revisions(
    reference: FileRevisions, compared: FileRevisions
) -> list[FileRevisionDifference]:
    changes: list[FileRevisionDifference] = []
    for path in sorted(reference.keys() & compared.keys()):
        before, after = reference[path], compared[path]
        reference_only = sorted(before.keys() - after.keys())
        compared_only = sorted(after.keys() - before.keys())
        if reference_only or compared_only:
            changes.append(
                FileRevisionDifference(
                    path=path,
                    reference_only=[
                        (digest, before[digest]) for digest in reference_only
                    ],
                    compared_only=[(digest, after[digest]) for digest in compared_only],
                )
            )
    return changes


def file_page(
    events: Iterable[Event],
    *,
    query: str,
    path: str,
    offset: int,
    limit: int,
    kind: FileKind = "hash",
) -> FilePage:
    """Page through file observations without reading the referenced paths."""
    needle = query.strip().casefold().replace("/", "\\")
    wanted_path = file_path_key(path) if path else None
    rows: list[FileObservation] = []
    total = 0
    key_for = pe_inspection_key if kind == "pe" else file_hash_key
    for index, event in enumerate(events):
        key = key_for(event)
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
