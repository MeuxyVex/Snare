"""Import static file metadata already collected in a guest."""

import re
from codecs import BOM_UTF8
from collections.abc import Iterator
from datetime import UTC, datetime
from ntpath import normcase
from pathlib import Path, PureWindowsPath
from typing import Annotated

import typer
from pydantic import Field, JsonValue, TypeAdapter, ValidationError, field_validator

from snare.acquisition import CaptureOption, capture_time
from snare.models import Artifact, Event

SHA256_PATTERN = r"[0-9A-Fa-f]{64}"
FILE_HASH_KIND = "file.hash_snapshot"
app = typer.Typer(help="Inspect PE files and import recorded static analysis metadata.")


def file_path_key(value: str) -> str | None:
    """Normalize an absolute path on a Windows guest drive for comparison."""
    path = PureWindowsPath(value)
    if (
        not path.is_absolute()
        or re.fullmatch(r"[A-Za-z]:", path.drive) is None
        or not path.name
        or ".." in path.parts
        or not value.isprintable()
        or ":" in value[2:]
    ):
        return None
    return normcase(str(path))


class FileFingerprint(Artifact):
    path: str
    sha256: Annotated[str, Field(pattern=f"^{SHA256_PATTERN}$")]
    size_bytes: Annotated[int, Field(strict=True, ge=0)] | None = None

    @field_validator("path")
    @classmethod
    def check_path(cls, path: str) -> str:
        if file_path_key(path) is None:
            raise ValueError("Use an absolute path on a Windows guest drive.")
        return path


FILE_ROWS = TypeAdapter(list[FileFingerprint])


def file_hash_events(path: Path, captured: datetime) -> Iterator[Event]:
    try:
        rows = FILE_ROWS.validate_json(path.read_bytes().removeprefix(BOM_UTF8))
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        raise ValueError(f"{path}: {field}: {issue['msg']}") from error
    for row in rows:
        data = row.model_dump(mode="json", exclude_none=True)
        data["sha256"] = row.sha256.lower()
        yield Event(
            wall_time=captured.astimezone(UTC),
            t_ns=0,
            source="analyst",
            kind=FILE_HASH_KIND,
            data=data,
        )


def file_hash_key(event: Event) -> tuple[tuple[str], str] | None:
    if (event.source, event.kind) != ("analyst", FILE_HASH_KIND):
        return None
    return file_fingerprint_key(event.data.get("path"), event.data.get("sha256"))


def file_fingerprint_key(
    path: JsonValue, digest: JsonValue
) -> tuple[tuple[str], str] | None:
    if not isinstance(path, str) or not isinstance(digest, str):
        return None
    key = file_path_key(path)
    if key is None or re.fullmatch(SHA256_PATTERN, digest) is None:
        return None
    return (key,), digest.lower()


@app.command("import-file-hashes")
def import_file_hashes(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed_at: CaptureOption,
) -> None:
    """Convert an exported Windows file-hash inventory into timeline events."""
    try:
        for event in file_hash_events(source, capture_time(observed_at)):
            typer.echo(event.model_dump_json())
    except (OSError, ValueError, OverflowError) as error:
        typer.echo(f"Unable to import file hash inventory: {error}", err=True)
        raise typer.Exit(1) from error
