"""Read the metadata of locally saved analyses."""

import json
import re
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from typing import Annotated

import typer
from pydantic import TypeAdapter, ValidationError

from snare.models import RUN_ID_PATTERN, Event, Finding, Run
from snare.run_index import (
    IndexEntry,
    rebuild_index,
    store_index_entry,
)

app = typer.Typer(help="Browse locally saved analysis runs.")
FINDINGS = TypeAdapter(list[Finding])


def local_run_directory(root: Path, run_id: str, artifacts: tuple[str, ...]) -> Path:
    """Locate a run and check that its named artifacts stay in that directory."""
    if not re.fullmatch(RUN_ID_PATTERN, run_id):
        raise FileNotFoundError(run_id)
    directory = root / run_id
    if directory.resolve() != directory or not directory.is_dir():
        raise FileNotFoundError(run_id)
    for name in artifacts:
        artifact = directory / name
        if artifact.resolve() != artifact:
            raise ValueError("Linked artifact")
    return directory


def load_run(path: Path, *, expected_id: str | None = None) -> Run:
    """Validate run metadata and its directory name when supplied."""
    return _validate_run(path, path.read_bytes(), expected_id)


def _validate_run(path: Path, raw: bytes, expected_id: str | None) -> Run:
    run = Run.model_validate_json(raw)
    if expected_id is not None and run.run_id != expected_id:
        raise ValueError(
            f"{path}: run_id does not match directory name {expected_id!r}"
        )
    return run


def open_local_run(root: Path, run_id: str, *artifacts: str) -> tuple[Path, Run]:
    """Open a published run with regular files for the requested artifacts."""
    directory = local_run_directory(root, run_id, ("metadata.json", *artifacts))
    metadata = directory / "metadata.json"
    if not metadata.exists():
        raise FileNotFoundError(run_id)
    if not metadata.is_file() or any(
        not (directory / name).is_file() for name in artifacts
    ):
        raise ValueError("Missing or invalid run artifact")
    return directory, load_run(metadata, expected_id=run_id)


def load_findings(path: Path) -> list[Finding]:
    return FINDINGS.validate_json(path.read_bytes())


def _published_metadata(root: Path) -> Iterator[Path]:
    try:
        entries = sorted(root.iterdir())
    except FileNotFoundError:
        return
    for directory in entries:
        if (
            directory.is_symlink()
            or not directory.is_dir()
            or directory.resolve() != directory
        ):
            continue
        metadata = directory / "metadata.json"
        if metadata.is_file() and not metadata.is_symlink():
            yield metadata


def _listed_run(metadata: Path, raw: bytes) -> Run:
    try:
        return _validate_run(metadata, raw, metadata.parent.name)
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        raise ValueError(f"{metadata}: {field}: {issue['msg']}") from error


def _index_entry(metadata: Path) -> IndexEntry:
    raw = metadata.read_bytes()
    run = _listed_run(metadata, raw)
    return run.run_id, sha256(raw).hexdigest(), raw.decode("utf-8")


def list_runs(root: Path) -> list[Run]:
    root = root.resolve()
    runs = []
    for metadata in _published_metadata(root):
        try:
            raw = metadata.read_bytes()
        except FileNotFoundError:
            continue
        runs.append(_listed_run(metadata, raw))
    return sorted(runs, key=lambda run: (run.started_at, run.run_id), reverse=True)


def save_run(
    root: Path, run: Run, events: Iterable[Event], findings: list[Finding]
) -> Path:
    """Reserve a new run directory and publish its metadata after the artifacts."""
    root.mkdir(parents=True, exist_ok=True)
    directory = root / run.run_id
    directory.mkdir()
    with ExitStack() as rollback:
        rollback.callback(directory.rmdir)
        timeline_path = directory / "timeline.jsonl"
        with timeline_path.open("x", encoding="utf-8", newline="\n") as stream:
            rollback.callback(timeline_path.unlink, missing_ok=True)
            for event in events:
                stream.write(event.model_dump_json() + "\n")

        findings_path = directory / "findings.json"
        with findings_path.open("x", encoding="utf-8", newline="\n") as stream:
            rollback.callback(findings_path.unlink, missing_ok=True)
            json.dump(
                [item.model_dump(mode="json") for item in findings], stream, indent=2
            )
            stream.write("\n")

        pending = directory / ".metadata.json.tmp"
        with pending.open("x", encoding="utf-8", newline="\n") as stream:
            rollback.callback(pending.unlink, missing_ok=True)
            stream.write(run.model_dump_json(indent=2) + "\n")
        pending.replace(directory / "metadata.json")
        rollback.pop_all()
    try:
        store_index_entry(root.resolve(), _index_entry(directory / "metadata.json"))
    except (OSError, sqlite3.Error, ValueError):
        # Metadata is already published. Listing can recover it directly from disk.
        pass
    return directory


RunsDirOption = Annotated[
    Path,
    typer.Option(dir_okay=True, file_okay=False, help="Root directory of saved runs."),
]


@app.command("reindex")
def reindex_command(runs_dir: RunsDirOption = Path("runs")) -> None:
    """Rebuild the SQLite index from the published run directories."""
    try:
        root = runs_dir.resolve(strict=True)
        count = rebuild_index(
            root, (_index_entry(path) for path in _published_metadata(root))
        )
    except (OSError, sqlite3.Error, ValueError) as error:
        typer.echo(f"Unable to rebuild run index: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(json.dumps({"indexed": count}))


@app.command("list")
def list_command(runs_dir: RunsDirOption = Path("runs")) -> None:
    """Print saved run metadata as a JSON array, newest first."""
    try:
        runs = list_runs(runs_dir)
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to list runs: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(json.dumps([run.model_dump(mode="json") for run in runs], indent=2))
