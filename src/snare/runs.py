"""Read the metadata of locally saved analyses."""

import json
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from snare.models import Run

app = typer.Typer(help="Browse locally saved analysis runs.")


def load_run(path: Path, *, expected_id: str | None = None) -> Run:
    """Validate run metadata and its directory name when supplied."""
    run = Run.model_validate_json(path.read_bytes())
    if expected_id is not None and run.run_id != expected_id:
        raise ValueError(
            f"{path}: run_id does not match directory name {expected_id!r}"
        )
    return run


def list_runs(root: Path) -> list[Run]:
    try:
        entries = sorted(root.iterdir())
    except FileNotFoundError:
        return []

    runs = []
    for directory in entries:
        if directory.is_symlink() or not directory.is_dir():
            continue
        metadata = directory / "metadata.json"
        if metadata.is_file() and not metadata.is_symlink():
            try:
                runs.append(load_run(metadata, expected_id=directory.name))
            except ValidationError as error:
                issue = error.errors(include_input=False, include_url=False)[0]
                field = ".".join(map(str, issue["loc"])) or "document"
                raise ValueError(f"{metadata}: {field}: {issue['msg']}") from error
    return sorted(runs, key=lambda run: (run.started_at, run.run_id), reverse=True)


@app.command("list")
def list_command(
    runs_dir: Annotated[
        Path,
        typer.Option(
            dir_okay=True, file_okay=False, help="Root directory of saved runs."
        ),
    ] = Path("runs"),
) -> None:
    """Print saved run metadata as a JSON array, newest first."""
    try:
        runs = list_runs(runs_dir)
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to list runs: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(json.dumps([run.model_dump(mode="json") for run in runs], indent=2))
