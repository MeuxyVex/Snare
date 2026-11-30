"""Read a pre-generated Windows process list from Volatility JSON."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    JsonValue,
    TypeAdapter,
    ValidationError,
)

from snare.models import Event, NonEmptyStr

app = typer.Typer(help="Import recorded memory analysis metadata.")
ProcessId = Annotated[int, Field(strict=True, ge=0)]


class ProcessRow(BaseModel):
    pid: ProcessId = Field(alias="PID")
    parent: ProcessId = Field(alias="PPID")
    image: NonEmptyStr = Field(alias="ImageFileName")
    created: AwareDatetime | None = Field(default=None, alias="CreateTime")
    exited: AwareDatetime | None = Field(default=None, alias="ExitTime")
    children: list[object] = Field(
        default_factory=list, max_length=0, alias="__children"
    )


PROCESS_ROWS = TypeAdapter(list[ProcessRow])


@app.command("import-pslist")
def import_pslist(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed_at: Annotated[
        str, typer.Option(help="Capture time in ISO 8601 with an offset.")
    ],
) -> None:
    """Convert a Volatility windows.pslist JSON result into snapshot observations."""
    try:
        captured = datetime.fromisoformat(observed_at)
        if captured.utcoffset() is None:
            raise ValueError("--observed-at requires a UTC offset.")
        captured = captured.astimezone(UTC)
        rows = PROCESS_ROWS.validate_json(source.read_bytes())
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        typer.echo(
            f"Invalid process inventory {source}: {field}: {issue['msg']}", err=True
        )
        raise typer.Exit(1) from error
    except (OSError, OverflowError, ValueError) as error:
        typer.echo(f"Unable to import process inventory: {error}", err=True)
        raise typer.Exit(1) from error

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
        event = Event(
            t_ns=0,
            wall_time=captured,
            source="process",
            kind="process.snapshot",
            data=data,
        )
        typer.echo(event.model_dump_json())
