"""Add and read analyst notes for saved timelines."""

from contextlib import ExitStack
from heapq import merge
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Annotated

import typer
from pydantic import ValidationError

from snare.event_io import read_events, referenced_events
from snare.models import Marker
from snare.runs import load_run

app = typer.Typer(help="Annotate saved analysis runs.")


def read_markers(path: Path) -> list[Marker]:
    """Read marker rows in time order, preserving the order of equal timestamps."""
    try:
        stream = path.open("rb")
    except FileNotFoundError:
        return []
    markers = []
    with stream:
        for number, line in enumerate(stream, start=1):
            try:
                markers.append(Marker.model_validate_json(line))
            except ValidationError as error:
                raise ValueError(f"{path}:{number}: invalid marker") from error
    return sorted(markers, key=lambda marker: marker.t_ns)


def add_marker(path: Path, marker: Marker) -> None:
    """Serialize edits and publish the full marker file in one replacement."""
    lock = path.with_name(".markers.lock")
    try:
        with lock.open("x"):
            pass
    except FileExistsError as error:
        raise ValueError(f"Marker changes are locked: {lock}") from error
    with ExitStack() as cleanup:
        cleanup.callback(lock.unlink)
        markers = read_markers(path)
        markers.append(marker)
        markers.sort(key=lambda item: item.t_ns)
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
        ) as stream:
            pending = Path(stream.name)
            cleanup.callback(pending.unlink, missing_ok=True)
            for item in markers:
                stream.write(item.model_dump_json() + "\n")
        pending.replace(path)


@app.command()
def add(
    directory: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    text: Annotated[str, typer.Argument(help="Analyst note for the selected event.")],
    event: Annotated[int, typer.Option(min=0, help="Zero-based event index.")],
) -> None:
    """Attach a note to the timestamp of an existing timeline event."""
    if not text.strip():
        raise typer.BadParameter("The note must contain text.", param_hint="text")
    ref = f"timeline#{event}"
    try:
        load_run(directory / "metadata.json", expected_id=directory.resolve().name)
        selected = referenced_events(directory / "timeline.jsonl", [ref]).get(ref)
        if selected is None:
            raise ValueError(f"Event {ref} does not exist in the run.")
        marker = Marker(t_ns=selected.t_ns, wall_time=selected.wall_time, text=text)
        add_marker(directory / "markers.jsonl", marker)
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to add marker: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(marker.model_dump_json())


@app.command()
def timeline(
    directory: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
) -> None:
    """Print a separate timeline view with notes ordered by event time."""
    try:
        load_run(directory / "metadata.json", expected_id=directory.resolve().name)
        original = read_events(directory / "timeline.jsonl")
        notes = (
            marker.to_event() for marker in read_markers(directory / "markers.jsonl")
        )
        events = list(merge(original, notes, key=lambda event: event.t_ns))
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to render annotated timeline: {error}", err=True)
        raise typer.Exit(1) from error
    for event in events:
        typer.echo(event.model_dump_json())
