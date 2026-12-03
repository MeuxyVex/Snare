"""Import a comparison of two recorded lab sessions."""

import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Literal, Self

import typer
from pydantic import (
    AwareDatetime,
    Field,
    IPvAnyAddress,
    ValidationError,
    model_validator,
)

from snare.acquisition.volatility import snapshot_events
from snare.event_io import rebase_wall_time
from snare.models import Artifact, Event, NonEmptyStr
from snare.network.suricata import eve_events
from snare.network.zeek import zeek_events
from snare.profiles import load_profile
from snare.runs import load_run
from snare.timeline import ProfileOption, save_comparison


class Session(Artifact):
    memory_observed_at: AwareDatetime
    guest_ips: list[IPvAnyAddress] = Field(min_length=1)
    pslist: NonEmptyStr
    conn: NonEmptyStr
    dlllist: NonEmptyStr | None = None
    modules: NonEmptyStr | None = None
    verinfo: NonEmptyStr | None = None
    dns: NonEmptyStr | None = None
    ssl: NonEmptyStr | None = None
    eve: NonEmptyStr | None = None

    def events(self, directory: Path) -> Iterator[Event]:
        yield from snapshot_events(
            directory / self.pslist, self.memory_observed_at, "pslist"
        )
        if self.dlllist is not None:
            yield from snapshot_events(
                directory / self.dlllist, self.memory_observed_at, "dlllist"
            )
        if self.modules is not None:
            yield from snapshot_events(
                directory / self.modules, self.memory_observed_at, "modules"
            )
        if self.verinfo is not None:
            yield from snapshot_events(
                directory / self.verinfo, self.memory_observed_at, "verinfo"
            )
        dns = directory / self.dns if self.dns is not None else None
        ssl = directory / self.ssl if self.ssl is not None else None
        yield from zeek_events(directory / self.conn, dns, set(self.guest_ips), ssl=ssl)
        if self.eve is not None:
            yield from eve_events(directory / self.eve)


class Recording(Artifact):
    version: Literal[1]
    metadata: NonEmptyStr
    baseline: Session
    observed: Session

    @model_validator(mode="after")
    def check_coverage(self) -> Self:
        for field in ("dlllist", "modules", "verinfo", "dns", "ssl", "eve"):
            if (getattr(self.baseline, field) is None) != (
                getattr(self.observed, field) is None
            ):
                raise ValueError(
                    f"{field} must be provided for both sessions or omitted."
                )
        return self


def _timeline(session: Session, directory: Path, label: str) -> list[Event]:
    try:
        return list(rebase_wall_time(session.events(directory)))
    except (OSError, OverflowError, ValueError) as error:
        raise ValueError(f"{label} session: {error}") from error


def import_recording(
    manifest: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    runs_dir: Annotated[
        Path, typer.Option(file_okay=False, help="Root directory of saved runs.")
    ] = Path("runs"),
    profile: ProfileOption = None,
) -> None:
    """Compare recorded memory and network exports and save the observed run."""
    try:
        with manifest.open("rb") as stream:
            recording = Recording.model_validate(tomllib.load(stream))
        folder = manifest.absolute().parent
        metadata = load_run(folder / recording.metadata)
        rules = load_profile(profile) if profile is not None else None
        baseline = _timeline(recording.baseline, folder, "Baseline")
        observed = _timeline(recording.observed, folder, "Observed")
        directory = save_comparison(runs_dir, metadata, baseline, observed, rules)
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        typer.echo(f"Unable to import recording: {field}: {issue['msg']}", err=True)
        raise typer.Exit(1) from error
    except (OSError, OverflowError, ValueError) as error:
        typer.echo(f"Unable to import recording: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(directory)
