"""Import a comparison of two recorded lab sessions."""

import tomllib
from collections import Counter
from collections.abc import Iterator
from datetime import UTC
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

from snare.acquisition.file_hashes import file_hash_events
from snare.acquisition.volatility import snapshot_events
from snare.event_io import rebase_wall_time
from snare.models import Artifact, Event, NonEmptyStr
from snare.network.suricata import eve_events
from snare.network.zeek import zeek_events
from snare.profiles import Profile, load_profile
from snare.runs import load_run
from snare.timeline import ProfileOption, findings_with_events, save_comparison


class FileHashesExport(Artifact):
    path: NonEmptyStr
    observed_at: AwareDatetime


class Session(Artifact):
    memory_observed_at: AwareDatetime
    guest_ips: list[IPvAnyAddress] = Field(min_length=1)
    pslist: NonEmptyStr
    conn: NonEmptyStr
    dlllist: NonEmptyStr | None = None
    modules: NonEmptyStr | None = None
    threads: NonEmptyStr | None = None
    vadinfo: NonEmptyStr | None = None
    verinfo: NonEmptyStr | None = None
    dns: NonEmptyStr | None = None
    ssl: NonEmptyStr | None = None
    http: NonEmptyStr | None = None
    eve: NonEmptyStr | None = None
    file_hashes: FileHashesExport | None = None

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
        if self.threads is not None:
            yield from snapshot_events(
                directory / self.threads, self.memory_observed_at, "threads"
            )
        if self.vadinfo is not None:
            yield from snapshot_events(
                directory / self.vadinfo, self.memory_observed_at, "vadinfo"
            )
        if self.verinfo is not None:
            yield from snapshot_events(
                directory / self.verinfo, self.memory_observed_at, "verinfo"
            )
        dns = directory / self.dns if self.dns is not None else None
        ssl = directory / self.ssl if self.ssl is not None else None
        http = directory / self.http if self.http is not None else None
        yield from zeek_events(
            directory / self.conn, dns, set(self.guest_ips), ssl=ssl, http=http
        )
        if self.eve is not None:
            yield from eve_events(directory / self.eve)
        if self.file_hashes is not None:
            yield from file_hash_events(
                directory / self.file_hashes.path, self.file_hashes.observed_at
            )


class Recording(Artifact):
    version: Literal[1]
    metadata: NonEmptyStr
    baseline: Session
    observed: Session

    @model_validator(mode="after")
    def check_coverage(self) -> Self:
        for field in (
            "dlllist",
            "modules",
            "threads",
            "vadinfo",
            "verinfo",
            "dns",
            "ssl",
            "http",
            "eve",
            "file_hashes",
        ):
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


class SessionPreview(Artifact):
    event_count: int
    events_by_kind: dict[str, int]
    first_event_at: AwareDatetime | None
    last_event_at: AwareDatetime | None

    @classmethod
    def from_timeline(cls, events: list[Event]) -> Self:
        return cls(
            event_count=len(events),
            events_by_kind=dict(
                sorted(Counter(event.kind for event in events).items())
            ),
            first_event_at=events[0].wall_time.astimezone(UTC) if events else None,
            last_event_at=events[-1].wall_time.astimezone(UTC) if events else None,
        )


class RecordingPreview(Artifact):
    run_id: str
    baseline: SessionPreview
    observed: SessionPreview
    findings_by_type: dict[str, int]


def _preview(
    run_id: str, baseline: list[Event], observed: list[Event], profile: Profile | None
) -> RecordingPreview:
    counts = Counter(
        finding.type
        for _, finding, _ in findings_with_events(baseline, observed, profile)
    )
    return RecordingPreview(
        run_id=run_id,
        baseline=SessionPreview.from_timeline(baseline),
        observed=SessionPreview.from_timeline(observed),
        findings_by_type=dict(sorted(counts.items())),
    )


def import_recording(
    manifest: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    runs_dir: Annotated[
        Path, typer.Option(file_okay=False, help="Root directory of saved runs.")
    ] = Path("runs"),
    profile: ProfileOption = None,
    check: Annotated[
        bool,
        typer.Option(help="Validate and preview the comparison without saving it."),
    ] = False,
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
        if check:
            preview = _preview(metadata.run_id, baseline, observed, rules)
            typer.echo(preview.model_dump_json(indent=2))
            return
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
