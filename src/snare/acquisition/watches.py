"""Import digests of named memory observations from a recorded capture."""

from codecs import BOM_UTF8
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from pydantic import Field, TypeAdapter, ValidationError, field_validator

from snare.acquisition import CaptureOption, capture_time
from snare.acquisition.file_hashes import SHA256_PATTERN
from snare.models import Artifact, Event

WATCH_KIND = "memory.watch_snapshot"
WATCH_CHANGED = "memory.watch_changed"
WATCH_CAPTURE = "watch_capture"


class WatchDigest(Artifact):
    name: Annotated[str, Field(min_length=1, max_length=128)]
    size_bytes: Annotated[int, Field(strict=True, gt=0)]
    sha256: Annotated[str, Field(pattern=f"^{SHA256_PATTERN}$")]

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        label = value.strip()
        if not label or not label.isprintable():
            raise ValueError("Expected a printable watch name.")
        return label


WATCH_ROWS = TypeAdapter(list[WatchDigest])


def watch_events(
    path: Path, observed_at: datetime, *, capture: int | None = None
) -> list[Event]:
    try:
        rows = WATCH_ROWS.validate_json(path.read_bytes().removeprefix(BOM_UTF8))
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        raise ValueError(f"{path}: {field}: {issue['msg']}") from error
    if len({row.name.casefold() for row in rows}) != len(rows):
        raise ValueError(f"{path}: Watch names must be unique within a capture.")
    series = {WATCH_CAPTURE: capture} if capture is not None else {}
    return [
        Event(
            t_ns=0,
            wall_time=observed_at.astimezone(UTC),
            source="memory",
            kind=WATCH_KIND,
            data={
                **row.model_dump(mode="json"),
                "sha256": row.sha256.lower(),
                **series,
            },
        )
        for row in rows
    ]


def watch_key(event: Event) -> tuple[tuple[str, ...], str] | None:
    if (event.source, event.kind) != ("memory", WATCH_KIND):
        return None
    try:
        row = WatchDigest.model_validate(
            {field: event.data.get(field) for field in WatchDigest.model_fields}
        )
    except ValidationError:
        return None
    return (row.name.casefold(), str(row.size_bytes)), row.sha256.lower()


def import_watch_digests(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed_at: CaptureOption,
) -> None:
    """Convert a recorded memory watch digest export into timeline events."""
    try:
        events = watch_events(source, capture_time(observed_at))
    except (OSError, ValueError, OverflowError) as error:
        typer.echo(f"Unable to import watch digests: {error}", err=True)
        raise typer.Exit(1) from error
    for event in events:
        typer.echo(event.model_dump_json())
