"""Capture memory from the configured, offline libvirt lab guest."""

import os
import struct
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, monotonic_ns, sleep
from typing import Annotated
from xml.etree.ElementTree import ParseError

import typer
from pydantic import AwareDatetime

from snare.config import SnareSettings, load_config
from snare.external import run_tool
from snare.lab_preflight import inspect_guest
from snare.models import Artifact, Event

PROGRAM_HEADER = struct.Struct("<II6Q")
PT_LOAD = 1


class MemoryCapture(Artifact):
    guest: str
    guest_uuid: str
    path: str
    requested_at: AwareDatetime
    completed_at: AwareDatetime
    duration_seconds: float
    size_bytes: int


def _program_table(header: bytes, size: int) -> tuple[int, int]:
    if (
        len(header) != 64
        or size <= len(header)
        or not header.startswith(b"\x7fELF\x02\x01\x01")
        or header[16:20] != b"\x04\x00\x3e\x00"
    ):
        raise ValueError("Libvirt did not produce a 64-bit x86 ELF core dump.")
    program_offset = int.from_bytes(header[32:40], "little")
    header_size = int.from_bytes(header[52:54], "little")
    program_size = int.from_bytes(header[54:56], "little")
    program_count = int.from_bytes(header[56:58], "little")
    if (
        header_size != len(header)
        or program_offset < header_size
        or program_size != PROGRAM_HEADER.size
        or program_count == 0
        or program_count == 0xFFFF
        or program_offset + program_size * program_count > size
    ):
        raise ValueError("The ELF core dump has an incomplete program header table.")
    return program_offset, program_count


def core_dump_size(path: Path) -> int:
    """Check the ELF memory segments and return the current file size."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular dump file.")
    with path.open("rb") as stream:
        header = stream.read(64)
        size = os.fstat(stream.fileno()).st_size
        table_offset, count = _program_table(header, size)
        stream.seek(table_offset)
        has_memory = False
        for _ in range(count):
            entry = stream.read(PROGRAM_HEADER.size)
            if len(entry) != PROGRAM_HEADER.size:
                raise ValueError(
                    "The ELF core dump has an incomplete program header table."
                )
            kind, _, offset, _, _, file_size, memory_size, _ = PROGRAM_HEADER.unpack(
                entry
            )
            if file_size and offset + file_size > size:
                raise ValueError(
                    "An ELF core segment extends beyond the end of the file."
                )
            if kind == PT_LOAD:
                if file_size > memory_size:
                    raise ValueError(
                        "An ELF memory segment exceeds its declared memory size."
                    )
                has_memory |= file_size > 0
        if not has_memory:
            raise ValueError("The ELF core dump has no file-backed memory segment.")
    return size


def capture_memory(
    settings: SnareSettings,
    output: Path,
    *,
    timeout: int,
    expected_uuid: str | None = None,
) -> MemoryCapture:
    if output.suffix.lower() != ".elf":
        raise ValueError("Choose a destination with an .elf extension.")
    destination = output.parent.resolve(strict=True) / output.name
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"Capture destination already exists: {destination}")

    guest = inspect_guest(settings)
    if guest.state != "running":
        raise ValueError(
            f"The lab guest must be running before capture (state: {guest.state})."
        )
    domain_uuid = guest.verified_uuid()
    if expected_uuid is not None and domain_uuid != expected_uuid:
        raise ValueError("The verified guest UUID changed during the series.")
    if guest.current_state(domain_uuid) != "running":
        raise ValueError(
            "The guest is no longer running. Run preflight again before capture."
        )

    with TemporaryDirectory(prefix=".snare-dump-", dir=destination.parent) as temp:
        stage = Path(temp) / "memory.elf"
        # Libvirt preserves the ownership of an existing regular dump file.
        descriptor = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
        requested_at = datetime.now(UTC)
        start = monotonic()
        try:
            run_tool(
                [
                    guest.executable,
                    "--connect",
                    guest.uri,
                    "dump",
                    domain_uuid,
                    str(stage),
                    "--memory-only",
                    "--format",
                    "elf",
                ],
                label="virsh memory dump",
                timeout=timeout,
            )
        except (OSError, ValueError) as error:
            raise ValueError(
                f"{error} Check the guest state and libvirt job before retrying."
            ) from error
        completed_at = datetime.now(UTC)
        elapsed = monotonic() - start
        if guest.current_state(domain_uuid) != "running":
            raise ValueError(
                "The guest did not return to running state after the memory dump."
            )
        size = core_dump_size(stage)
        # Link in the same filesystem to publish without replacing another capture.
        try:
            os.link(stage, destination)
        except FileExistsError as error:
            raise FileExistsError(
                f"Capture destination already exists: {destination}"
            ) from error

    return MemoryCapture(
        guest=settings.vm.name,
        guest_uuid=domain_uuid,
        path=str(destination),
        requested_at=requested_at,
        completed_at=completed_at,
        duration_seconds=elapsed,
        size_bytes=size,
    )


def capture_memory_command(
    output: Annotated[
        Path, typer.Argument(help="A new ELF file in a local lab directory.")
    ],
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("snare.toml"),
    timeout: Annotated[int, typer.Option(min=1, max=3600)] = 300,
) -> None:
    """Capture a memory-only ELF dump from the running offline guest."""
    try:
        result = capture_memory(load_config(config), output, timeout=timeout)
    except (OSError, ParseError, ValueError) as error:
        typer.echo(f"Unable to capture guest memory: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(result.model_dump_json(indent=2))


def _publish_capture_receipt(receipt: Path, capture: MemoryCapture) -> None:
    with TemporaryDirectory(prefix=".snare-receipt-", dir=receipt.parent) as temp:
        stage = Path(temp) / receipt.name
        stage.write_text(capture.model_dump_json(indent=2) + "\n", encoding="utf-8")
        os.link(stage, receipt)


def capture_series_command(
    output: Annotated[
        Path, typer.Argument(help="New directory for dumps and receipts.")
    ],
    count: Annotated[int, typer.Option(min=1, help="Number of memory captures.")],
    interval: Annotated[
        int, typer.Option(min=1, help="Seconds to wait after each completed capture.")
    ] = 30,
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("snare.toml"),
    timeout: Annotated[
        int, typer.Option(min=1, max=3600, help="Timeout per dump command.")
    ] = 300,
) -> None:
    """Take a bounded series of dumps of the same disconnected lab guest."""
    try:
        settings = load_config(config)
        directory = output.parent.resolve(strict=True) / output.name
        directory.mkdir(mode=0o700)
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to prepare the capture series: {error}", err=True)
        raise typer.Exit(1) from error

    try:
        for event in capture_series(
            settings, directory, count=count, interval=interval, timeout=timeout
        ):
            typer.echo(event.model_dump_json())
    except (OSError, ParseError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from error


def capture_series(
    settings: SnareSettings,
    directory: Path,
    *,
    count: int,
    interval: int,
    timeout: int,
    expected_uuid: str | None = None,
) -> Iterator[Event]:
    """Capture into a directory and yield events for published pairs."""
    guest_uuid = expected_uuid
    for index in range(1, count + 1):
        if index > 1:
            sleep(interval)
        dump = directory / f"capture-{index:04d}.elf"
        receipt = dump.with_suffix(".json")
        try:
            capture = capture_memory(
                settings, dump, timeout=timeout, expected_uuid=guest_uuid
            )
        except (OSError, ParseError, ValueError) as error:
            raise ValueError(f"Capture {index}/{count} failed: {error}") from error
        guest_uuid = capture.guest_uuid
        try:
            _publish_capture_receipt(receipt, capture)
        except OSError as error:
            raise ValueError(
                f"Saved {dump}, but could not publish its receipt: {error}"
            ) from error
        yield Event(
            t_ns=monotonic_ns(),
            wall_time=capture.completed_at,
            source="orchestrator",
            kind="vm.capture_memory",
            data={
                "guest": capture.guest,
                "guest_uuid": capture.guest_uuid,
                "file": dump.name,
                "size_bytes": capture.size_bytes,
                "duration_seconds": capture.duration_seconds,
            },
        )
