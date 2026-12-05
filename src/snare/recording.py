"""Import a comparison of two recorded lab sessions."""

import tomllib
from codecs import BOM_UTF8
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC
from hashlib import file_digest, sha256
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
from snare.acquisition.pe_inspections import pe_inspection_event
from snare.acquisition.volatility import (
    InventoryPlugin,
    memory_dump_events,
    snapshot_events,
)
from snare.acquisition.watches import watch_events
from snare.event_io import read_events, rebase_wall_time
from snare.models import Artifact, Event, NonEmptyStr
from snare.network.suricata import eve_events, suricata_pcap_events
from snare.network.zeek import pcap_events, zeek_events
from snare.profiles import Profile, load_profile
from snare.run_fingerprint import Digest
from snare.runs import load_run
from snare.timeline import ProfileOption, findings_with_events, save_comparison

INVENTORY_ORDER: tuple[InventoryPlugin, ...] = (
    "pslist",
    "dlllist",
    "driverscan",
    "handles",
    "modules",
    "threads",
    "vadinfo",
    "verinfo",
)


class MemoryDump(Artifact):
    path: NonEmptyStr
    plugins: tuple[InventoryPlugin, ...] = ("pslist",)

    @model_validator(mode="after")
    def check_plugins(self) -> Self:
        if "pslist" not in self.plugins or len(set(self.plugins)) != len(self.plugins):
            raise ValueError(
                "A memory dump requires pslist and unique inventory plugins."
            )
        return self


class TimedMemoryDump(MemoryDump):
    observed_at: AwareDatetime


class TimedExport(Artifact):
    path: NonEmptyStr
    observed_at: AwareDatetime


class PeInspectionExport(Artifact):
    path: NonEmptyStr
    guest_path: NonEmptyStr
    observed_at: AwareDatetime
    symbols: NonEmptyStr | None = None
    pdb: NonEmptyStr | None = None

    @model_validator(mode="after")
    def check_symbol_source(self) -> Self:
        if self.symbols is not None and self.pdb is not None:
            raise ValueError("Choose one symbol source: symbols or pdb.")
        return self


@dataclass(frozen=True)
class SuricataReplay:
    engine_config: Path
    rules: Path


class Session(Artifact):
    memory_observed_at: AwareDatetime | None = None
    guest_ips: list[IPvAnyAddress] = Field(default_factory=list)
    pslist: NonEmptyStr | None = None
    conn: NonEmptyStr | None = None
    dlllist: NonEmptyStr | None = None
    driverscan: NonEmptyStr | None = None
    handles: NonEmptyStr | None = None
    modules: NonEmptyStr | None = None
    threads: NonEmptyStr | None = None
    vadinfo: NonEmptyStr | None = None
    verinfo: NonEmptyStr | None = None
    dns: NonEmptyStr | None = None
    ssl: NonEmptyStr | None = None
    http: NonEmptyStr | None = None
    files: NonEmptyStr | None = None
    eve: NonEmptyStr | None = None
    file_hashes: TimedExport | None = None
    watch_digests: TimedExport | None = None
    watch_series: Annotated[tuple[TimedExport, ...], Field(min_length=2)] | None = None
    pe_inspections: tuple[PeInspectionExport, ...] = ()
    memory_dump: MemoryDump | None = None
    memory_series: (
        Annotated[tuple[TimedMemoryDump, ...], Field(min_length=1)] | None
    ) = None
    pcap: NonEmptyStr | None = None
    lifecycle: NonEmptyStr | None = None

    def memory_exports(self) -> dict[InventoryPlugin, str]:
        return {
            plugin: path
            for plugin in INVENTORY_ORDER
            if isinstance(path := getattr(self, plugin), str)
        }

    def memory_plugins(self) -> set[InventoryPlugin]:
        if self.memory_series is not None:
            return set(self.memory_series[0].plugins)
        if self.memory_dump is not None:
            return set(self.memory_dump.plugins)
        return set(self.memory_exports())

    @property
    def has_network(self) -> bool:
        return self.pcap is not None or self.conn is not None

    def input_files(self, directory: Path, side: str) -> Iterator[tuple[str, Path]]:
        """Identify the files this session asks its analyzers to read."""
        for plugin, path in self.memory_exports().items():
            yield f"{side}.{plugin}", directory / path
        for name in ("pcap", "conn", "dns", "ssl", "http", "files", "eve", "lifecycle"):
            if isinstance(path := getattr(self, name), str):
                yield f"{side}.{name}", directory / path
        if self.memory_dump is not None:
            yield f"{side}.memory_dump", directory / self.memory_dump.path
        for index, capture in enumerate(self.memory_series or (), start=1):
            yield f"{side}.memory_series.{index}", directory / capture.path
        if self.file_hashes is not None:
            yield f"{side}.file_hashes", directory / self.file_hashes.path
        if self.watch_digests is not None:
            yield f"{side}.watch_digests", directory / self.watch_digests.path
        for index, watch_export in enumerate(self.watch_series or (), start=1):
            yield f"{side}.watch_series.{index}", directory / watch_export.path
        for index, inspection in enumerate(self.pe_inspections, start=1):
            yield f"{side}.pe_inspections.{index}", directory / inspection.path
            if inspection.symbols is not None:
                yield (
                    f"{side}.pe_inspections.{index}.symbols",
                    directory / inspection.symbols,
                )
            if inspection.pdb is not None:
                yield f"{side}.pe_inspections.{index}.pdb", directory / inspection.pdb

    @model_validator(mode="after")
    def check_inputs(self) -> Self:
        if self.watch_series is not None:
            if self.watch_digests is not None:
                raise ValueError(
                    "Choose one watch input: watch_digests or watch_series."
                )
            if any(
                current.observed_at <= previous.observed_at
                for previous, current in zip(self.watch_series, self.watch_series[1:])
            ):
                raise ValueError(
                    "Watch series capture times must be strictly increasing."
                )
        if self.memory_series is not None:
            if (
                self.memory_dump is not None
                or self.memory_exports()
                or self.memory_observed_at is not None
            ):
                raise ValueError(
                    "Provide memory_series on its own, with a time for each dump."
                )
            if any(
                current.observed_at <= earlier.observed_at
                for earlier, current in zip(self.memory_series, self.memory_series[1:])
            ):
                raise ValueError(
                    "memory_series timestamps must be strictly increasing."
                )
            if len({capture.path for capture in self.memory_series}) != len(
                self.memory_series
            ):
                raise ValueError(
                    "Use a different dump path for each memory_series capture."
                )
            if any(
                set(capture.plugins) != self.memory_plugins()
                for capture in self.memory_series
            ):
                raise ValueError(
                    "Use the same inventory plugins in each memory_series capture."
                )
        elif self.memory_observed_at is None:
            raise ValueError("Provide memory_observed_at for a single snapshot.")
        elif self.memory_dump is None and self.pslist is None:
            raise ValueError("Provide pslist, memory_dump or memory_series.")
        if self.memory_dump is not None and self.memory_exports():
            raise ValueError(
                "Choose one memory source: memory_dump or Volatility JSON exports."
            )
        if self.has_network:
            if not self.guest_ips:
                raise ValueError("Provide guest_ips when importing network evidence.")
        elif any(
            value is not None
            for value in (self.dns, self.ssl, self.http, self.files, self.eve)
        ):
            raise ValueError("Additional network logs require conn or pcap.")
        if self.pcap is not None and any(
            value is not None
            for value in (self.conn, self.dns, self.ssl, self.http, self.files)
        ):
            raise ValueError("Choose one Zeek source: pcap or Zeek JSON logs.")
        return self

    def events(
        self,
        directory: Path,
        *,
        config: Path | None,
        timeout: int,
        suricata: SuricataReplay | None = None,
    ) -> Iterator[Event]:
        if self.lifecycle is not None:
            lifecycle_path = directory / self.lifecycle
            for row, event in enumerate(read_events(lifecycle_path), start=1):
                if event.source != "orchestrator":
                    raise ValueError(
                        f"{lifecycle_path}:{row}: Expected an orchestrator event."
                    )
                yield event
        plugins = tuple(
            plugin for plugin in INVENTORY_ORDER if plugin in self.memory_plugins()
        )
        if self.memory_series is not None:
            for index, snapshot in enumerate(self.memory_series, start=1):
                for event in memory_dump_events(
                    directory / snapshot.path,
                    snapshot.observed_at,
                    plugins,
                    config=config,
                    timeout=timeout,
                ):
                    yield event.model_copy(
                        update={"data": {**event.data, "capture_index": index}}
                    )
        elif self.memory_dump is not None:
            assert self.memory_observed_at is not None
            yield from memory_dump_events(
                directory / self.memory_dump.path,
                self.memory_observed_at,
                plugins,
                config=config,
                timeout=timeout,
            )
        else:
            assert self.memory_observed_at is not None
            for plugin, path in self.memory_exports().items():
                yield from snapshot_events(
                    directory / path, self.memory_observed_at, plugin
                )
        if self.pcap is not None:
            capture = directory / self.pcap
            yield from pcap_events(
                capture,
                set(self.guest_ips),
                config=config,
                timeout=timeout,
                community_id=suricata is not None,
            )
            if suricata is not None:
                yield from suricata_pcap_events(
                    capture,
                    engine_config=suricata.engine_config,
                    rules=suricata.rules,
                    config=config,
                    timeout=timeout,
                    guest_ips=set(self.guest_ips),
                )
        elif self.conn is not None:
            dns = directory / self.dns if self.dns is not None else None
            ssl = directory / self.ssl if self.ssl is not None else None
            http = directory / self.http if self.http is not None else None
            files = directory / self.files if self.files is not None else None
            yield from zeek_events(
                directory / self.conn,
                dns,
                set(self.guest_ips),
                ssl=ssl,
                http=http,
                files=files,
            )
        if self.eve is not None:
            yield from eve_events(directory / self.eve, set(self.guest_ips))
        if self.file_hashes is not None:
            yield from file_hash_events(
                directory / self.file_hashes.path, self.file_hashes.observed_at
            )
        if self.watch_digests is not None:
            yield from watch_events(
                directory / self.watch_digests.path, self.watch_digests.observed_at
            )
        for index, watch_export in enumerate(self.watch_series or (), start=1):
            yield from watch_events(
                directory / watch_export.path, watch_export.observed_at, capture=index
            )
        for inspection in self.pe_inspections:
            yield pe_inspection_event(
                directory / inspection.path,
                inspection.guest_path,
                inspection.observed_at,
                symbols=directory / inspection.symbols
                if inspection.symbols is not None
                else None,
                pdb=directory / inspection.pdb if inspection.pdb is not None else None,
            )


class Recording(Artifact):
    version: Literal[1]
    metadata: NonEmptyStr
    baseline: Session
    observed: Session

    @model_validator(mode="after")
    def check_coverage(self) -> Self:
        if len(self.baseline.memory_series or ()) != len(
            self.observed.memory_series or ()
        ):
            raise ValueError(
                "Provide the same number of memory_series captures for both sessions."
            )
        if self.baseline.memory_plugins() != self.observed.memory_plugins():
            raise ValueError("Provide the same memory inventories for both sessions.")
        for field in (
            "conn",
            "pcap",
            "dns",
            "ssl",
            "http",
            "files",
            "eve",
            "file_hashes",
            "watch_digests",
            "lifecycle",
        ):
            if (getattr(self.baseline, field) is None) != (
                getattr(self.observed, field) is None
            ):
                raise ValueError(
                    f"{field} must be provided for both sessions or omitted."
                )
        return self


def _timeline(
    session: Session,
    directory: Path,
    label: str,
    *,
    config: Path | None,
    timeout: int,
    suricata: SuricataReplay | None,
) -> list[Event]:
    try:
        return list(
            rebase_wall_time(
                session.events(
                    directory, config=config, timeout=timeout, suricata=suricata
                )
            )
        )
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


class RecordingFingerprint(Artifact):
    version: Literal[1]
    files: dict[str, Digest] = Field(min_length=1)


def _recording_inputs(
    recording: Recording,
    manifest: Path,
    *,
    profile: Path | None,
    config: Path | None,
    suricata: SuricataReplay | None,
) -> dict[str, Path]:
    folder = manifest.parent
    paths = {
        "manifest": manifest,
        "metadata": folder / recording.metadata,
        **dict(recording.baseline.input_files(folder, "baseline")),
        **dict(recording.observed.input_files(folder, "observed")),
    }
    if profile is not None:
        paths["profile"] = profile
    if config is not None:
        paths["config"] = config
    if suricata is not None:
        paths["suricata.config"] = suricata.engine_config
        paths["suricata.rules"] = suricata.rules
    return paths


def _fingerprint_inputs(
    paths: dict[str, Path], *, manifest_bytes: bytes | None = None
) -> RecordingFingerprint:
    files: dict[str, str] = {}
    for name, path in sorted(paths.items()):
        if name == "manifest" and manifest_bytes is not None:
            files[name] = sha256(manifest_bytes).hexdigest()
            continue
        try:
            if not path.is_file():
                raise ValueError("Expected a regular file.")
            with path.open("rb") as stream:
                files[name] = file_digest(stream, "sha256").hexdigest()
        except (OSError, ValueError) as error:
            raise ValueError(f"Unable to fingerprint {name}: {error}") from error
    return RecordingFingerprint(version=1, files=files)


def _compare_inputs(
    expected: RecordingFingerprint, actual: RecordingFingerprint, *, message: str
) -> None:
    changed = sorted(
        name
        for name in expected.files.keys() | actual.files.keys()
        if expected.files.get(name) != actual.files.get(name)
    )
    if changed:
        raise ValueError(f"{message}: {', '.join(changed)}")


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
    config: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    timeout: Annotated[
        int, typer.Option(min=1, max=3600, help="Seconds per offline tool invocation.")
    ] = 300,
    suricata_config: Annotated[
        Path | None,
        typer.Option(exists=True, dir_okay=False, help="Suricata YAML for both PCAPs."),
    ] = None,
    suricata_rules: Annotated[
        Path | None,
        typer.Option(
            exists=True, dir_okay=False, help="Local Suricata rules for both PCAPs."
        ),
    ] = None,
    fingerprint_inputs: Annotated[
        bool,
        typer.Option(help="Print input SHA-256 hashes without replaying captures."),
    ] = False,
    expect_inputs: Annotated[
        Path | None,
        typer.Option(
            exists=True, dir_okay=False, help="Enforce a saved input fingerprint."
        ),
    ] = None,
) -> None:
    """Compare recorded memory and network exports and save the observed run."""
    if fingerprint_inputs and (check or expect_inputs is not None):
        raise typer.BadParameter(
            "Use --fingerprint-inputs separately from --check and --expect-inputs."
        )
    if (suricata_config is None) != (suricata_rules is None):
        raise typer.BadParameter(
            "Pass --suricata-config and --suricata-rules together."
        )
    suricata = (
        SuricataReplay(suricata_config, suricata_rules)
        if suricata_config is not None and suricata_rules is not None
        else None
    )
    try:
        manifest = manifest.absolute()
        manifest_bytes = manifest.read_bytes()
        recording = Recording.model_validate(
            tomllib.loads(manifest_bytes.decode("utf-8"))
        )
        if suricata is not None:
            if recording.baseline.pcap is None:
                raise ValueError("Suricata replay requires pcap for both sessions.")
            if recording.baseline.eve is not None:
                raise ValueError("Choose one Suricata source: replay or EVE logs.")
        folder = manifest.parent
        metadata = load_run(folder / recording.metadata)
        if not recording.baseline.has_network and metadata.network != "cut":
            raise ValueError(
                "Both sessions need network evidence unless the run uses cut mode."
            )
        if fingerprint_inputs or expect_inputs is not None:
            paths = _recording_inputs(
                recording, manifest, profile=profile, config=config, suricata=suricata
            )
            inputs = _fingerprint_inputs(paths, manifest_bytes=manifest_bytes)
            if fingerprint_inputs:
                typer.echo(inputs.model_dump_json(indent=2))
                return
            assert expect_inputs is not None
            expected = RecordingFingerprint.model_validate_json(
                expect_inputs.read_bytes().removeprefix(BOM_UTF8)
            )
            _compare_inputs(
                expected, inputs, message="Recording input fingerprint differs"
            )
        rules = load_profile(profile) if profile is not None else None
        baseline = _timeline(
            recording.baseline,
            folder,
            "Baseline",
            config=config,
            timeout=timeout,
            suricata=suricata,
        )
        observed = _timeline(
            recording.observed,
            folder,
            "Observed",
            config=config,
            timeout=timeout,
            suricata=suricata,
        )
        if expect_inputs is not None:
            _compare_inputs(
                expected,
                _fingerprint_inputs(paths),
                message="Recording inputs changed during replay",
            )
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
