"""Compare existing JSONL event timelines without connecting to a lab host."""

import json
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Annotated, Literal

import typer

from snare.acquisition.file_hashes import file_hash_key
from snare.acquisition.watches import WATCH_CAPTURE, WATCH_KIND, watch_key
from snare.detectors.inventory import (
    DriverAlias,
    driver_aliases,
    inventory_key,
    version_key,
)
from snare.detectors.offline import (
    classify,
    recorded_handle_access,
    suricata_key,
    upload_key,
)
from snare.detectors.pe_sections import RecordedPeComparison
from snare.detectors.regions import private_executable_key, vad_image
from snare.detectors.watch_series import WatchSeriesComparison
from snare.event_io import (
    merge_recorded_events,
    recorded_capture_index,
    referenced_events,
)
from snare.event_io import read_events as read_events
from snare.models import Event, Finding, Run
from snare.profiles import Profile, label_finding, load_profile
from snare.report.html import render_html
from snare.runs import load_run, save_run

app = typer.Typer(help="Inspect offline JSONL timelines.")
RevisionIdentity = tuple[str, int | None, tuple[str, ...]]
ProfileOption = Annotated[
    Path | None,
    typer.Option(exists=True, dir_okay=False, help="Optional YAML profile."),
]


def _signature(event: Event) -> tuple[str, str, str]:
    return event.source, event.kind, json.dumps(event.data, sort_keys=True)


def indexed_additions(
    baseline: Iterable[Event],
    observed: Iterable[Event],
    *,
    signature_for: Callable[[Event], tuple[str, str, str]] = _signature,
) -> Iterator[tuple[int, Event]]:
    """Yield extra observed occurrences with their original zero-based positions."""
    remaining = Counter(signature_for(event) for event in baseline)
    for index, event in enumerate(observed):
        signature = signature_for(event)
        if remaining[signature]:
            remaining[signature] -= 1
        else:
            yield index, event


def additions(baseline: Iterable[Event], observed: Iterable[Event]) -> Iterator[Event]:
    """Yield extra observed occurrences, matching event payloads without timestamps."""
    for _, event in indexed_additions(baseline, observed):
        yield event


def _recorded_revision(event: Event) -> tuple[RevisionIdentity, str] | None:
    if event.kind == WATCH_KIND and WATCH_CAPTURE in event.data:
        return None
    revision = version_key(event) or file_hash_key(event) or watch_key(event)
    if revision is None:
        return None
    identity, value = revision
    return (event.kind, recorded_capture_index(event), identity), value


def findings_with_events(
    baseline: Iterable[Event], observed: Iterable[Event], profile: Profile | None = None
) -> Iterator[tuple[int, Finding, Event]]:
    covered: set[tuple[str, int | None]] = set()
    reference_vad_images: set[tuple[str, int | None]] = set()
    reference_revisions: dict[RevisionIdentity, set[str]] = defaultdict(set)
    emitted_revisions: set[tuple[RevisionIdentity, str]] = set()
    handle_coverage: set[int | None] = set()
    driver_coverage: set[int | None] = set()
    reference_drivers: dict[int | None, set[DriverAlias]] = defaultdict(set)
    emitted_drivers: dict[int | None, set[DriverAlias]] = defaultdict(set)
    handle_rights: dict[tuple[int | None, str, str], set[str]] = defaultdict(set)
    pe_comparison = RecordedPeComparison()
    watch_series = WatchSeriesComparison()

    def observed_events() -> Iterator[Event]:
        for index, event in enumerate(observed):
            watch_series.record(index, event)
            yield event

    def reference_events() -> Iterator[Event]:
        for event in baseline:
            capture = recorded_capture_index(event)
            if inventory_key(event) is not None:
                covered.add((event.kind, capture))
            if (image := vad_image(event)) is not None:
                reference_vad_images.add((image, capture))
            if (revision := _recorded_revision(event)) is not None:
                identity, value = revision
                reference_revisions[identity].add(value)
            if (event.source, event.kind) == ("process", "process.handle_inventory"):
                handle_coverage.add(capture)
            if (event.source, event.kind) == ("kernel", "kernel.driver_inventory"):
                driver_coverage.add(capture)
            if aliases := driver_aliases(event):
                reference_drivers[capture].update(aliases)
            if (handle := recorded_handle_access(event)) is not None:
                source, target, rights = handle
                handle_rights[capture, source, target].update(rights)
            pe_comparison.record_reference(event)
            yield event

    def analysis_signature(event: Event) -> tuple[str, str, str]:
        key = inventory_key(event)
        if key is not None:
            return (
                event.source,
                event.kind,
                json.dumps((recorded_capture_index(event), key)),
            )
        region = private_executable_key(event)
        if region is not None:
            return (
                event.source,
                event.kind,
                json.dumps((recorded_capture_index(event), region)),
            )
        flow = upload_key(event)
        if flow is not None:
            return event.source, event.kind, json.dumps(flow)
        alert = suricata_key(event)
        if alert is not None:
            return event.source, event.kind, json.dumps(alert, sort_keys=True)
        return _signature(event)

    for index, event in indexed_additions(
        reference_events(), observed_events(), signature_for=analysis_signature
    ):
        capture = recorded_capture_index(event)
        reference_digest = None
        if inventory_key(event) is not None and (event.kind, capture) not in covered:
            continue
        if (region := private_executable_key(event)) is not None and (
            region[0],
            capture,
        ) not in reference_vad_images:
            continue
        if (revision := _recorded_revision(event)) is not None:
            identity, value = revision
            known = reference_revisions.get(identity)
            if not known or value in known or revision in emitted_revisions:
                continue
            if event.kind == WATCH_KIND:
                if len(known) != 1:
                    continue
                reference_digest = next(iter(known))
            emitted_revisions.add(revision)
        observation = event
        if aliases := driver_aliases(event):
            if capture not in driver_coverage or aliases & reference_drivers[capture]:
                continue
            if aliases & emitted_drivers[capture]:
                continue
            emitted_drivers[capture].update(aliases)
        if (handle := recorded_handle_access(event)) is not None:
            if capture not in handle_coverage:
                continue
            source, target, rights = handle
            # Emit each additional right once per relationship and snapshot.
            known = handle_rights[capture, source, target]
            additional = sorted(rights - known)
            if not additional:
                continue
            known.update(rights)
            observation = event.model_copy(
                update={"data": {**event.data, "access": additional}}
            )
        finding = classify(
            index, observation, reference_digest=reference_digest
        ) or pe_comparison.finding(index, event)
        if finding is not None:
            if profile is not None:
                finding = label_finding(finding, profile)
            yield index, finding, event

    for index, finding, event in watch_series.changes():
        yield (
            index,
            label_finding(finding, profile) if profile is not None else finding,
            event,
        )


@app.command()
def diff(
    baseline: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
) -> None:
    """Emit added events as JSONL, in observed order."""
    try:
        # Validate both inputs before emitting results.
        result = list(additions(read_events(baseline), read_events(observed)))
    except (OSError, ValueError) as error:
        typer.echo(f"Timeline comparison failed: {error}", err=True)
        raise typer.Exit(1) from error
    for event in result:
        typer.echo(event.model_dump_json())


@app.command("merge-recorded")
def merge_recorded(
    timelines: Annotated[
        list[Path],
        typer.Argument(exists=True, dir_okay=False, help="Recorded JSONL timelines."),
    ],
) -> None:
    """Merge recorded timelines by wall time and print a new JSONL timeline."""
    try:
        events = list(merge_recorded_events(timelines))
    except (OSError, OverflowError, ValueError) as error:
        typer.echo(f"Unable to merge timelines: {error}", err=True)
        raise typer.Exit(1) from error
    for event in events:
        typer.echo(event.model_dump_json())


@app.command()
def analyze(
    baseline: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    output_format: Annotated[
        Literal["json", "html"], typer.Option("--format", help="Output format.")
    ] = "json",
    profile: ProfileOption = None,
) -> None:
    """Report selected findings from additional observed events."""
    try:
        rules = load_profile(profile) if profile is not None else None
        findings: list[Finding] = []
        for _, finding, _ in findings_with_events(
            read_events(baseline), read_events(observed), rules
        ):
            findings.append(finding)
        if output_format == "html":
            evidence = referenced_events(
                observed, (ref for item in findings for ref in item.evidence)
            )
    except (OSError, ValueError) as error:
        typer.echo(f"Timeline analysis failed: {error}", err=True)
        raise typer.Exit(1) from error
    if output_format == "html":
        typer.echo(render_html(findings, evidence=evidence))
    else:
        typer.echo(
            json.dumps([item.model_dump(mode="json") for item in findings], indent=2)
        )


def save_comparison(
    root: Path,
    run: Run,
    baseline: Iterable[Event],
    observed: list[Event],
    profile: Profile | None = None,
) -> Path:
    findings = [
        finding for _, finding, _ in findings_with_events(baseline, observed, profile)
    ]
    return save_run(root, run, observed, findings)


@app.command("save-run")
def archive(
    baseline: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    observed: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    metadata: Annotated[
        Path,
        typer.Option(
            exists=True, dir_okay=False, help="Metadata for the observed run."
        ),
    ],
    runs_dir: Annotated[
        Path, typer.Option(file_okay=False, help="Root directory of saved runs.")
    ] = Path("runs"),
    profile: ProfileOption = None,
) -> None:
    """Save an offline comparison under its observed run ID."""
    try:
        run = load_run(metadata)
        rules = load_profile(profile) if profile is not None else None
        events = list(read_events(observed))
        directory = save_comparison(runs_dir, run, read_events(baseline), events, rules)
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to save run: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(directory)
