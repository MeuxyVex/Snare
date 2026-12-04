"""Prepare a memory-only recording from lab capture receipts."""

import json
import tomllib
from codecs import BOM_UTF8
from contextlib import ExitStack
from datetime import UTC
from os.path import relpath
from pathlib import Path, PureWindowsPath
from secrets import token_hex
from typing import Annotated
from uuid import UUID

import typer

from snare import __version__
from snare.acquisition.dump import MemoryCapture, core_dump_size
from snare.models import Run
from snare.recording import Recording

CapturePair = tuple[MemoryCapture, Path]


def _read_capture(receipt: Path, dump: Path | None = None) -> CapturePair:
    try:
        capture = MemoryCapture.model_validate_json(
            receipt.read_bytes().removeprefix(BOM_UTF8)
        )
        path = Path(capture.path)
        if dump is not None:
            if PureWindowsPath(capture.path).name != dump.name:
                raise ValueError("The receipt names a different dump file.")
            path = dump
        elif not path.is_absolute():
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


def _read_session(source: Path) -> list[CapturePair]:
    if not source.is_dir():
        return [_read_capture(source)]

    numbers: set[str] = set()
    for path in source.iterdir():
        if path.name.startswith("capture-") and path.suffix in {".elf", ".json"}:
            numbers.add(path.stem)
    expected = [f"capture-{index:04d}" for index in range(1, len(numbers) + 1)]
    if not numbers or numbers != set(expected):
        raise ValueError(
            f"{source.name}: Capture numbers must start at 0001 and have no gaps."
        )

    captures = []
    for stem in expected:
        receipt = source / f"{stem}.json"
        dump = source / f"{stem}.elf"
        if not receipt.is_file() or receipt.is_symlink() or not dump.is_file():
            raise ValueError(
                f"{source.name}: {stem} needs both a regular receipt and a dump."
            )
        captures.append(_read_capture(receipt, dump))
    return captures


def _check_capture_order(pairs: list[CapturePair]) -> None:
    guest = UUID(pairs[0][0].guest_uuid)
    identities: set[tuple[int, int]] = set()
    previous: MemoryCapture | None = None
    for capture, dump in pairs:
        if UUID(capture.guest_uuid) != guest:
            raise ValueError("All captures must come from the same guest UUID.")
        status = dump.stat()
        identity = (status.st_dev, status.st_ino)
        if identity in identities:
            raise ValueError("Reference and observed captures must be different files.")
        identities.add(identity)
        if previous is not None and (
            capture.requested_at <= previous.requested_at
            or capture.requested_at < previous.completed_at
        ):
            raise ValueError(
                "Each capture must follow the completed reference capture "
                "or the preceding capture."
            )
        previous = capture


def _dump_reference(path: Path, directory: Path) -> str:
    try:
        return Path(relpath(path, directory)).as_posix()
    except ValueError:
        # Windows paths on different drives cannot be made relative.
        return path.as_posix()


def prepare_memory_recording(
    reference: Annotated[
        Path, typer.Argument(exists=True, help="Reference receipt or series directory.")
    ],
    observed: Annotated[
        Path, typer.Argument(exists=True, help="Observed receipt or series directory.")
    ],
    output: Annotated[Path, typer.Argument(help="New directory for the manifest.")],
    profile_name: Annotated[
        str | None, typer.Option(help="Run profile name. Defaults to the guest name.")
    ] = None,
    plugin: Annotated[
        list[str] | None,
        typer.Option(
            help="Inventory for all dumps. Repeat as needed, including pslist."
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
    """Prepare a comparison from two receipts or two capture-series directories."""
    try:
        series = reference.is_dir()
        if series != observed.is_dir():
            raise ValueError("Provide two receipts or two capture-series directories.")
        reference_captures = _read_session(reference.absolute())
        observed_captures = _read_session(observed.absolute())
        if len(reference_captures) != len(observed_captures):
            raise ValueError(
                "Both capture series must contain the same number of dumps."
            )
        _check_capture_order(reference_captures + observed_captures)

        first_observed = observed_captures[0][0]
        started = first_observed.requested_at.astimezone(UTC)
        metadata = Run(
            run_id=f"{started:%Y%m%d-%H%M%S}-baseline-{token_hex(4)}",
            profile=profile_name if profile_name is not None else first_observed.guest,
            mode="baseline",
            network="cut",
            started_at=started,
            ended_at=observed_captures[-1][0].completed_at,
            snare_version=__version__,
        )
        directory = output.absolute()
        lines = ["version = 1", 'metadata = "metadata.json"']
        for side, captures, lifecycle in (
            ("baseline", reference_captures, reference_events),
            ("observed", observed_captures, observed_events),
        ):
            lines.extend(["", f"[{side}]"])
            if lifecycle is not None:
                log = json.dumps(
                    _dump_reference(lifecycle.absolute(), directory), ensure_ascii=False
                )
                lines.append(f"lifecycle = {log}")
            for capture, dump in captures:
                time = capture.requested_at.astimezone(UTC).isoformat()
                if series:
                    lines.extend(
                        ["", f"[[{side}.memory_series]]", f"observed_at = {time}"]
                    )
                else:
                    lines.extend(
                        [f"memory_observed_at = {time}", "", f"[{side}.memory_dump]"]
                    )
                serialized_path = json.dumps(
                    _dump_reference(dump, directory), ensure_ascii=False
                )
                lines.append(f"path = {serialized_path}")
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
