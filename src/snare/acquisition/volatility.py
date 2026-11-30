"""Read pre-generated Windows snapshot inventories from Volatility JSON."""

from codecs import BOM_UTF8
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Literal, TypeVar

import typer
from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    JsonValue,
    TypeAdapter,
    ValidationError,
)

from snare.external import find_analysis_tool, run_tool
from snare.models import Event, EventSource, NonEmptyStr

app = typer.Typer(help="Import recorded memory analysis metadata.")
ProcessId = Annotated[int, Field(strict=True, ge=0)]
VersionPart = Annotated[int, Field(strict=True, ge=0, le=65535)]
CaptureOption = Annotated[
    str, typer.Option(help="Capture time in ISO 8601 with an offset.")
]
Row = TypeVar("Row", bound=BaseModel)
InventoryPlugin = Literal["pslist", "dlllist", "verinfo"]
MEMORY_SUFFIXES = {".dmp", ".raw", ".elf", ".vmem"}


class SnapshotRow(BaseModel):
    children: list[object] = Field(
        default_factory=list, max_length=0, alias="__children"
    )


class ProcessRow(SnapshotRow):
    pid: ProcessId = Field(alias="PID")
    parent: ProcessId = Field(alias="PPID")
    image: NonEmptyStr = Field(alias="ImageFileName")
    created: AwareDatetime | None = Field(default=None, alias="CreateTime")
    exited: AwareDatetime | None = Field(default=None, alias="ExitTime")


class ModuleRow(SnapshotRow):
    pid: ProcessId = Field(alias="PID")
    image: NonEmptyStr = Field(alias="Process")
    module: str | None = Field(default=None, alias="Name")
    path: str | None = Field(default=None, alias="Path")
    size: ProcessId | None = Field(default=None, alias="Size")
    loaded: AwareDatetime | None = Field(default=None, alias="LoadTime")


class VersionRow(SnapshotRow):
    pid: ProcessId | None = Field(default=None, alias="PID")
    image: str | None = Field(default=None, alias="Process")
    module: str | None = Field(default=None, alias="Name")
    major: VersionPart | None = Field(default=None, alias="Major")
    minor: VersionPart | None = Field(default=None, alias="Minor")
    product: VersionPart | None = Field(default=None, alias="Product")
    build: VersionPart | None = Field(default=None, alias="Build")


PROCESS_ROWS = TypeAdapter(list[ProcessRow])
MODULE_ROWS = TypeAdapter(list[ModuleRow])
VERSION_ROWS = TypeAdapter(list[VersionRow])


def _capture_time(value: str) -> datetime:
    captured = datetime.fromisoformat(value)
    if captured.utcoffset() is None:
        raise ValueError("--observed-at requires a UTC offset.")
    return captured.astimezone(UTC)


def _read_snapshot(
    source: Path, observed_at: str, adapter: TypeAdapter[list[Row]]
) -> tuple[datetime, list[Row]]:
    try:
        captured = _capture_time(observed_at)
        return captured, adapter.validate_json(
            source.read_bytes().removeprefix(BOM_UTF8)
        )
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        typer.echo(
            f"Invalid snapshot inventory {source}: {field}: {issue['msg']}", err=True
        )
        raise typer.Exit(1) from error
    except (OSError, OverflowError, ValueError) as error:
        typer.echo(f"Unable to import snapshot inventory: {error}", err=True)
        raise typer.Exit(1) from error


def _emit(
    captured: datetime, source: EventSource, kind: str, data: dict[str, JsonValue]
) -> None:
    event = Event(t_ns=0, wall_time=captured, source=source, kind=kind, data=data)
    typer.echo(event.model_dump_json())


@app.command("import-pslist")
def import_pslist(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed_at: CaptureOption,
) -> None:
    """Convert a Volatility windows.pslist JSON result into snapshot observations."""
    captured, rows = _read_snapshot(source, observed_at, PROCESS_ROWS)
    for row in rows:
        data: dict[str, JsonValue] = {
            "pid": row.pid,
            "ppid": row.parent,
            "image": row.image,
        }
        if row.created is not None:
            data["created_at"] = row.created.isoformat()
        if row.exited is not None:
            data["exited_at"] = row.exited.isoformat()
        _emit(captured, "process", "process.snapshot", data)


@app.command("import-dlllist")
def import_dlllist(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed_at: CaptureOption,
) -> None:
    """Convert a recorded Volatility windows.dlllist JSON inventory."""
    captured, rows = _read_snapshot(source, observed_at, MODULE_ROWS)
    for row in rows:
        details: dict[str, JsonValue] = {
            "pid": row.pid,
            "image": row.image,
            "module": row.module,
            "path": row.path,
            "size": row.size,
            "loaded_at": row.loaded.isoformat() if row.loaded is not None else None,
        }
        _emit(
            captured,
            "memory",
            "memory.module_snapshot",
            {key: value for key, value in details.items() if value is not None},
        )


@app.command("import-verinfo")
def import_verinfo(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed_at: CaptureOption,
) -> None:
    """Convert recorded PE version fields from Volatility windows.verinfo."""
    captured, rows = _read_snapshot(source, observed_at, VERSION_ROWS)
    for row in rows:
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
        _emit(
            captured,
            "memory",
            "memory.module_version",
            {key: value for key, value in details.items() if value is not None},
        )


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
        _capture_time(observed_at)
        source = dump.resolve(strict=True)
        if not source.is_file() or source.suffix.lower() not in MEMORY_SUFFIXES:
            raise ValueError(
                "Expected a saved .dmp, .raw, .elf, or .vmem memory capture."
            )
        executable = find_analysis_tool("volatility", config)
        with TemporaryDirectory(prefix="snare-volatility-") as temp:
            directory = Path(temp)
            raw = run_tool(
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
                label="Volatility",
                timeout=timeout,
                directory=directory,
            )
            inventory = directory / "inventory.json"
            inventory.write_text(raw, encoding="utf-8")
            importers = {
                "pslist": import_pslist,
                "dlllist": import_dlllist,
                "verinfo": import_verinfo,
            }
            importers[plugin](inventory, observed_at)
    except (OSError, OverflowError, ValueError) as error:
        typer.echo(f"Unable to inspect memory capture: {error}", err=True)
        raise typer.Exit(1) from error
