"""Read Windows snapshot inventories from Volatility JSON."""

import re
from codecs import BOM_UTF8
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Literal, Self, TypeVar

import typer
from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    JsonValue,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from snare.acquisition import CaptureOption, capture_time
from snare.external import find_analysis_tool, run_tool
from snare.models import Artifact, Event, EventSource, NonEmptyStr

app = typer.Typer(help="Import recorded memory analysis metadata.")
ProcessId = Annotated[int, Field(strict=True, ge=0)]
VirtualAddress = Annotated[int, Field(strict=True, ge=0, le=(1 << 64) - 1)]
VersionPart = Annotated[int, Field(strict=True, ge=0, le=65535)]
Row = TypeVar("Row", bound=BaseModel)
InventoryPlugin = Literal[
    "pslist",
    "dlllist",
    "driverscan",
    "handles",
    "modules",
    "threads",
    "vadinfo",
    "verinfo",
]
DumpPlugin = InventoryPlugin | Literal["info"]
SnapshotOption = Annotated[Path, typer.Argument(exists=True, dir_okay=False)]
MEMORY_SUFFIXES = {".dmp", ".raw", ".elf", ".vmem"}


class SnapshotRow(BaseModel):
    children: list[object] = Field(
        default_factory=list, max_length=0, alias="__children"
    )


class InfoRow(SnapshotRow):
    variable: NonEmptyStr = Field(alias="Variable")
    value: str | None = Field(alias="Value")


class WindowsDumpInfo(Artifact):
    major_version: Annotated[int, Field(gt=0)]
    minor_version: Annotated[int, Field(ge=0)]
    machine: Annotated[int, Field(gt=0, le=65535)]
    architecture: Literal["x86", "x64", "arm64", "unknown"]


INFO_ROWS = TypeAdapter(list[InfoRow])
MACHINE_ARCHITECTURES: dict[int, Literal["x86", "x64", "arm64"]] = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "arm64",
}


class ProcessRow(SnapshotRow):
    pid: ProcessId = Field(alias="PID")
    parent: ProcessId = Field(alias="PPID")
    image: NonEmptyStr = Field(alias="ImageFileName")
    created: AwareDatetime | None = Field(default=None, alias="CreateTime")
    exited: AwareDatetime | None = Field(default=None, alias="ExitTime")


class HandleRow(SnapshotRow):
    pid: ProcessId = Field(alias="PID")
    image: NonEmptyStr = Field(alias="Process")
    object_type: NonEmptyStr = Field(alias="Type")
    access: Annotated[int, Field(strict=True, ge=0, le=0xFFFFFFFF)] = Field(
        alias="GrantedAccess"
    )
    name: str | None = Field(default=None, alias="Name")
    handle_value: VirtualAddress | None = Field(default=None, alias="HandleValue")


class ModuleRow(SnapshotRow):
    pid: ProcessId = Field(alias="PID")
    image: NonEmptyStr = Field(alias="Process")
    module: str | None = Field(default=None, alias="Name")
    path: str | None = Field(default=None, alias="Path")
    size: ProcessId | None = Field(default=None, alias="Size")
    base: VirtualAddress | None = Field(default=None, alias="Base")
    loaded: AwareDatetime | None = Field(default=None, alias="LoadTime")


class KernelModuleRow(SnapshotRow):
    module: str | None = Field(alias="Name")
    path: str | None = Field(default=None, alias="Path")
    size: ProcessId | None = Field(default=None, alias="Size")
    base: VirtualAddress | None = Field(default=None, alias="Base")
    offset: VirtualAddress | None = Field(default=None, alias="Offset")


class DriverScanRow(SnapshotRow):
    offset: VirtualAddress = Field(alias="Offset")
    start: VirtualAddress | None = Field(default=None, alias="Start")
    size: VirtualAddress | None = Field(default=None, alias="Size")
    service_key: str | None = Field(default=None, alias="Service Key")
    driver_name: str | None = Field(default=None, alias="Driver Name")
    name: str | None = Field(default=None, alias="Name")


class VadRow(SnapshotRow):
    pid: ProcessId = Field(alias="PID")
    image: NonEmptyStr = Field(alias="Process")
    start: VirtualAddress = Field(alias="Start VPN")
    end: VirtualAddress = Field(alias="End VPN")
    protection: str | None = Field(default=None, alias="Protection")
    private: Annotated[int, Field(strict=True, ge=0, le=1)] | None = Field(
        default=None, alias="PrivateMemory"
    )
    commit_charge: ProcessId | None = Field(default=None, alias="CommitCharge")
    file: str | None = Field(default=None, alias="File")

    @model_validator(mode="after")
    def check_range(self) -> Self:
        if self.start > self.end:
            raise ValueError("End VPN precedes Start VPN.")
        return self


class VersionRow(SnapshotRow):
    pid: ProcessId | None = Field(default=None, alias="PID")
    image: str | None = Field(default=None, alias="Process")
    module: str | None = Field(default=None, alias="Name")
    major: VersionPart | None = Field(default=None, alias="Major")
    minor: VersionPart | None = Field(default=None, alias="Minor")
    product: VersionPart | None = Field(default=None, alias="Product")
    build: VersionPart | None = Field(default=None, alias="Build")


class ThreadRow(SnapshotRow):
    pid: ProcessId = Field(alias="PID")
    tid: ProcessId = Field(alias="TID")
    start: VirtualAddress | None = Field(default=None, alias="StartAddress")
    start_path: str | None = Field(default=None, alias="StartPath")
    win32_start: VirtualAddress | None = Field(default=None, alias="Win32StartAddress")
    win32_start_path: str | None = Field(default=None, alias="Win32StartPath")
    created: AwareDatetime | None = Field(default=None, alias="CreateTime")
    exited: AwareDatetime | None = Field(default=None, alias="ExitTime")


PROCESS_ROWS = TypeAdapter(list[ProcessRow])
HANDLE_ROWS = TypeAdapter(list[HandleRow])
MODULE_ROWS = TypeAdapter(list[ModuleRow])
KERNEL_MODULE_ROWS = TypeAdapter(list[KernelModuleRow])
DRIVER_SCAN_ROWS = TypeAdapter(list[DriverScanRow])
VAD_ROWS = TypeAdapter(list[VadRow])
VERSION_ROWS = TypeAdapter(list[VersionRow])
THREAD_ROWS = TypeAdapter(list[ThreadRow])


def _read_snapshot(source: Path, adapter: TypeAdapter[list[Row]]) -> list[Row]:
    try:
        return adapter.validate_json(source.read_bytes().removeprefix(BOM_UTF8))
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        raise ValueError(
            f"Invalid snapshot inventory {source}: {field}: {issue['msg']}"
        ) from error


def _event(
    captured: datetime, source: EventSource, kind: str, data: dict[str, JsonValue]
) -> Event:
    return Event(t_ns=0, wall_time=captured, source=source, kind=kind, data=data)


def _process_events(source: Path, captured: datetime) -> Iterator[Event]:
    for row in _read_snapshot(source, PROCESS_ROWS):
        data: dict[str, JsonValue] = {
            "pid": row.pid,
            "ppid": row.parent,
            "image": row.image,
        }
        if row.created is not None:
            data["created_at"] = row.created.isoformat()
        if row.exited is not None:
            data["exited_at"] = row.exited.isoformat()
        yield _event(captured, "process", "process.snapshot", data)


def _module_events(source: Path, captured: datetime) -> Iterator[Event]:
    for row in _read_snapshot(source, MODULE_ROWS):
        details: dict[str, JsonValue] = {
            "pid": row.pid,
            "image": row.image,
            "module": row.module,
            "path": row.path,
            "size": row.size,
            "base": hex(row.base) if row.base is not None else None,
            "loaded_at": row.loaded.isoformat() if row.loaded is not None else None,
        }
        yield _event(
            captured,
            "memory",
            "memory.module_snapshot",
            {key: value for key, value in details.items() if value is not None},
        )


def _handle_events(source: Path, captured: datetime) -> Iterator[Event]:
    rows = _read_snapshot(source, HANDLE_ROWS)
    yield _event(
        captured, "process", "process.handle_inventory", {"row_count": len(rows)}
    )
    for row in rows:
        if row.object_type != "Process" or row.name is None or row.pid == 0:
            continue
        target = re.fullmatch(r"(.+) Pid ([0-9]{1,10})", row.name)
        if target is None or not target[1].strip():
            continue
        target_pid = int(target[2])
        if not 0 < target_pid <= 0xFFFFFFFF:
            continue
        access: list[JsonValue] = [
            name
            for flag, name in (
                (0x0008, "vm_operation"),
                (0x0010, "vm_read"),
                (0x0020, "vm_write"),
            )
            if row.access & flag
        ]
        data: dict[str, JsonValue] = {
            "pid": row.pid,
            "source_pid": row.pid,
            "source_image": row.image,
            "target_pid": target_pid,
            "target_image": target[1],
            "access": access,
            "granted_access": hex(row.access),
        }
        if row.handle_value is not None:
            data["handle_value"] = hex(row.handle_value)
        yield _event(captured, "process", "process.handle_snapshot", data)


def _version_events(source: Path, captured: datetime) -> Iterator[Event]:
    for row in _read_snapshot(source, VERSION_ROWS):
        parts = (row.major, row.minor, row.product, row.build)
        version = (
            ".".join(map(str, parts))
            if all(part is not None for part in parts)
            else None
        )
        scope = "unknown"
        if row.pid is None and row.image is None:
            scope = "kernel"
        elif row.pid is not None and row.image:
            scope = "process"
        details: dict[str, JsonValue] = {
            "pid": row.pid,
            "image": row.image,
            "module": row.module,
            "scope": scope,
            "version": version,
        }
        yield _event(
            captured,
            "memory",
            "memory.module_version",
            {key: value for key, value in details.items() if value is not None},
        )


def _kernel_module_events(source: Path, captured: datetime) -> Iterator[Event]:
    for row in _read_snapshot(source, KERNEL_MODULE_ROWS):
        details: dict[str, JsonValue] = {
            "module": row.module,
            "path": row.path,
            "size": row.size,
            "base": hex(row.base) if row.base is not None else None,
            "offset": hex(row.offset) if row.offset is not None else None,
        }
        yield _event(
            captured,
            "kernel",
            "kernel.module_snapshot",
            {key: value for key, value in details.items() if value is not None},
        )


def _driver_scan_events(source: Path, captured: datetime) -> Iterator[Event]:
    rows = _read_snapshot(source, DRIVER_SCAN_ROWS)
    yield _event(
        captured, "kernel", "kernel.driver_inventory", {"row_count": len(rows)}
    )
    for row in rows:
        details: dict[str, JsonValue] = {
            "offset": hex(row.offset),
            "start": hex(row.start) if row.start is not None else None,
            "size": row.size,
            "service_key": row.service_key,
            "driver_name": row.driver_name,
            "name": row.name,
        }
        yield _event(
            captured,
            "kernel",
            "kernel.driver_snapshot",
            {key: value for key, value in details.items() if value is not None},
        )


def _vad_events(source: Path, captured: datetime) -> Iterator[Event]:
    for row in _read_snapshot(source, VAD_ROWS):
        details: dict[str, JsonValue] = {
            "pid": row.pid,
            "image": row.image,
            "start": hex(row.start),
            "end": hex(row.end),
            "size": row.end - row.start + 1,
            "protection": row.protection,
            "private": bool(row.private) if row.private is not None else None,
            "commit_charge": row.commit_charge,
            "file": row.file,
        }
        yield _event(
            captured,
            "memory",
            "memory.vad_snapshot",
            {key: value for key, value in details.items() if value is not None},
        )


def _thread_events(source: Path, captured: datetime) -> Iterator[Event]:
    for row in _read_snapshot(source, THREAD_ROWS):
        details: dict[str, JsonValue] = {
            "pid": row.pid,
            "tid": row.tid,
            "start_address": hex(row.start) if row.start is not None else None,
            "start_path": row.start_path,
            "win32_start_address": hex(row.win32_start)
            if row.win32_start is not None
            else None,
            "win32_start_path": row.win32_start_path,
            "created_at": row.created.isoformat() if row.created is not None else None,
            "exited_at": row.exited.isoformat() if row.exited is not None else None,
        }
        yield _event(
            captured,
            "memory",
            "memory.thread_snapshot",
            {key: value for key, value in details.items() if value is not None},
        )


def snapshot_events(
    source: Path, captured: datetime, plugin: InventoryPlugin
) -> Iterator[Event]:
    readers = {
        "pslist": _process_events,
        "dlllist": _module_events,
        "driverscan": _driver_scan_events,
        "handles": _handle_events,
        "modules": _kernel_module_events,
        "threads": _thread_events,
        "vadinfo": _vad_events,
        "verinfo": _version_events,
    }
    return readers[plugin](source, captured.astimezone(UTC))


def _print_inventory(source: Path, observed_at: str, plugin: InventoryPlugin) -> None:
    try:
        for event in snapshot_events(source, capture_time(observed_at), plugin):
            typer.echo(event.model_dump_json())
    except (OSError, OverflowError, ValueError) as error:
        typer.echo(f"Unable to import snapshot inventory: {error}", err=True)
        raise typer.Exit(1) from error


@app.command("import-pslist")
def import_pslist(source: SnapshotOption, observed_at: CaptureOption) -> None:
    """Convert a Volatility windows.pslist JSON result into snapshot observations."""
    _print_inventory(source, observed_at, "pslist")


@app.command("import-dlllist")
def import_dlllist(source: SnapshotOption, observed_at: CaptureOption) -> None:
    """Convert a recorded Volatility windows.dlllist JSON inventory."""
    _print_inventory(source, observed_at, "dlllist")


@app.command("import-handles")
def import_handles(source: SnapshotOption, observed_at: CaptureOption) -> None:
    """Convert recorded process handles from Volatility windows.handles JSON."""
    _print_inventory(source, observed_at, "handles")


@app.command("import-verinfo")
def import_verinfo(source: SnapshotOption, observed_at: CaptureOption) -> None:
    """Convert recorded PE version fields from Volatility windows.verinfo."""
    _print_inventory(source, observed_at, "verinfo")


@app.command("import-modules")
def import_modules(source: SnapshotOption, observed_at: CaptureOption) -> None:
    """Convert a recorded Volatility windows.modules kernel inventory."""
    _print_inventory(source, observed_at, "modules")


@app.command("import-driverscan")
def import_driverscan(source: SnapshotOption, observed_at: CaptureOption) -> None:
    """Convert a recorded Volatility windows.driverscan inventory."""
    _print_inventory(source, observed_at, "driverscan")


@app.command("import-vadinfo")
def import_vadinfo(source: SnapshotOption, observed_at: CaptureOption) -> None:
    """Convert a recorded Volatility windows.vadinfo memory region inventory."""
    _print_inventory(source, observed_at, "vadinfo")


@app.command("import-threads")
def import_threads(source: SnapshotOption, observed_at: CaptureOption) -> None:
    """Convert a recorded Volatility windows.threads inventory."""
    _print_inventory(source, observed_at, "threads")


def _dump_source(dump: Path) -> Path:
    source = dump.resolve(strict=True)
    if not source.is_file() or source.suffix.lower() not in MEMORY_SUFFIXES:
        raise ValueError("Expected a saved .dmp, .raw, .elf, or .vmem memory capture.")
    return source


def _volatility_json(
    executable: str, source: Path, plugin: DumpPlugin, *, timeout: int, directory: Path
) -> str:
    return run_tool(
        [
            executable,
            "--offline",
            "-q",
            "-r",
            "json",
            "-f",
            str(source),
            "-o",
            str(directory),
            f"windows.{plugin}",
        ],
        label=f"Volatility windows.{plugin}",
        timeout=timeout,
        directory=directory,
    )


def memory_dump_events(
    dump: Path,
    captured: datetime,
    plugins: Iterable[InventoryPlugin],
    *,
    config: Path | None,
    timeout: int,
) -> Iterator[Event]:
    """Read inventories from a saved dump through the offline Volatility CLI."""
    source = _dump_source(dump)
    executable = find_analysis_tool("volatility", config)
    with TemporaryDirectory(prefix="snare-volatility-") as temp:
        directory = Path(temp)
        for plugin in plugins:
            raw = _volatility_json(
                executable, source, plugin, timeout=timeout, directory=directory
            )
            inventory = directory / "inventory.json"
            inventory.write_text(raw, encoding="utf-8")
            yield from snapshot_events(inventory, captured, plugin)


def _windows_dump_info(raw: str) -> WindowsDumpInfo:
    fields = {"NtMajorVersion", "NtMinorVersion", "PE Machine"}
    values: dict[str, str | None] = {}
    for row in INFO_ROWS.validate_json(raw):
        if row.variable in fields:
            if row.variable in values:
                raise ValueError(f"Volatility returned duplicate {row.variable} rows.")
            values[row.variable] = row.value
    numbers: dict[str, int] = {}
    for field in sorted(fields):
        value = values.get(field)
        if value is None or not value.isascii() or not value.isdecimal():
            raise ValueError(f"Volatility did not report a numeric {field}.")
        numbers[field] = int(value)
    machine = numbers["PE Machine"]
    return WindowsDumpInfo(
        major_version=numbers["NtMajorVersion"],
        minor_version=numbers["NtMinorVersion"],
        machine=machine,
        architecture=MACHINE_ARCHITECTURES.get(machine, "unknown"),
    )


@app.command("check-dump")
def check_dump(
    dump: SnapshotOption,
    config: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    timeout: Annotated[int, typer.Option(min=1, max=3600)] = 300,
) -> None:
    """Check that Volatility can read the Windows kernel in an offline capture."""
    try:
        source = _dump_source(dump)
        executable = find_analysis_tool("volatility", config)
        with TemporaryDirectory(prefix="snare-volatility-") as temp:
            raw = _volatility_json(
                executable, source, "info", timeout=timeout, directory=Path(temp)
            )
        result = _windows_dump_info(raw)
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to verify Windows memory capture: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(result.model_dump_json(indent=2))


@app.command("inspect-dump")
def inspect_dump(
    dump: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed_at: CaptureOption,
    plugin: Annotated[
        InventoryPlugin, typer.Option(help="Recorded inventory to extract.")
    ] = "pslist",
    config: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    timeout: Annotated[int, typer.Option(min=1, max=3600)] = 300,
) -> None:
    """Run an offline Volatility inventory against an existing lab capture."""
    try:
        captured = capture_time(observed_at)
        for event in memory_dump_events(
            dump, captured, (plugin,), config=config, timeout=timeout
        ):
            typer.echo(event.model_dump_json())
    except (OSError, OverflowError, ValueError) as error:
        typer.echo(f"Unable to inspect memory capture: {error}", err=True)
        raise typer.Exit(1) from error
