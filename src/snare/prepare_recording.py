"""Prepare a memory-only recording from two lab capture receipts."""

import json
import tomllib
from codecs import BOM_UTF8
from contextlib import ExitStack
from datetime import UTC
from os.path import relpath
from pathlib import Path
from secrets import token_hex
from typing import Annotated
from uuid import UUID

import typer

from snare import __version__
from snare.acquisition.dump import MemoryCapture, core_dump_size
from snare.models import Run
from snare.recording import Recording


def _read_capture(receipt: Path) -> tuple[MemoryCapture, Path]:
    try:
        capture = MemoryCapture.model_validate_json(
            receipt.read_bytes().removeprefix(BOM_UTF8)
        )
        path = Path(capture.path)
        if not path.is_absolute():
            raise ValueError(
                "The capture receipt must reference an absolute dump path."
            )
        if capture.completed_at < capture.requested_at:
            raise ValueError("The capture completion time is earlier than its request.")
        if core_dump_size(path) != capture.size_bytes:
            raise ValueError("The dump size does not match the receipt.")
    except (OSError, ValueError) as error:
        raise ValueError(f"{receipt.name}: {error}") from error
    return capture, path


def _dump_reference(path: Path, directory: Path) -> str:
    try:
        return Path(relpath(path, directory)).as_posix()
    except ValueError:
        # Windows paths on different drives cannot be made relative.
        return path.as_posix()


def prepare_memory_recording(
    reference: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    output: Annotated[Path, typer.Argument(help="New directory for the manifest.")],
    profile_name: Annotated[
        str | None, typer.Option(help="Run profile name. Defaults to the guest name.")
    ] = None,
    plugin: Annotated[
        list[str] | None,
        typer.Option(
            help="Inventory for both dumps. Repeat as needed, including pslist."
        ),
    ] = None,
    reference_events: Annotated[
        Path | None,
        typer.Option(
            exists=True,
            dir_okay=False,
            help="Lifecycle JSONL from the reference session.",
        ),
    ] = None,
    observed_events: Annotated[
        Path | None,
        typer.Option(
            exists=True,
            dir_okay=False,
            help="Lifecycle JSONL from the observed session.",
        ),
    ] = None,
) -> None:
    """Prepare the manifest and metadata for two disconnected guest captures."""
    try:
        first, reference_dump = _read_capture(reference)
        second, observed_dump = _read_capture(observed)
        if UUID(first.guest_uuid) != UUID(second.guest_uuid):
            raise ValueError("Both captures must come from the same guest UUID.")
        if reference_dump.samefile(observed_dump):
            raise ValueError("Reference and observed captures must be different files.")
        if (
            second.requested_at <= first.requested_at
            or second.requested_at < first.completed_at
        ):
            raise ValueError(
                "The observed capture must follow the completed reference capture."
            )

        started = second.requested_at.astimezone(UTC)
        metadata = Run(
            run_id=f"{started:%Y%m%d-%H%M%S}-baseline-{token_hex(4)}",
            profile=profile_name if profile_name is not None else second.guest,
            mode="baseline",
            network="cut",
            started_at=started,
            ended_at=second.completed_at,
            snare_version=__version__,
        )
        directory = output.absolute()
        lines = ["version = 1", 'metadata = "metadata.json"']
        for side, capture, dump, lifecycle in (
            ("baseline", first, reference_dump, reference_events),
            ("observed", second, observed_dump, observed_events),
        ):
            time = capture.requested_at.astimezone(UTC).isoformat()
            serialized_path = json.dumps(
                _dump_reference(dump, directory), ensure_ascii=False
            )
            lines.extend(["", f"[{side}]", f"memory_observed_at = {time}"])
            if lifecycle is not None:
                log = json.dumps(
                    _dump_reference(lifecycle.absolute(), directory), ensure_ascii=False
                )
                lines.append(f"lifecycle = {log}")
            lines.extend(
                [
                    "",
                    f"[{side}.memory_dump]",
                    f"path = {serialized_path}",
                ]
            )
            if plugin is not None:
                lines.append(f"plugins = {json.dumps(plugin)}")
        manifest = "\n".join(lines) + "\n"
        Recording.model_validate(tomllib.loads(manifest))

        with ExitStack() as cleanup:
            directory.mkdir(mode=0o700)
            cleanup.callback(directory.rmdir)
            for path, text in (
                (
                    directory / "metadata.json",
                    metadata.model_dump_json(indent=2) + "\n",
                ),
                (directory / "captures.toml", manifest),
            ):
                with path.open("x", encoding="utf-8") as stream:
                    cleanup.callback(path.unlink)
                    stream.write(text)
            cleanup.pop_all()
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to prepare memory recording: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(directory / "captures.toml")
