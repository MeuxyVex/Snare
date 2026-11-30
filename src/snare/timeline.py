"""Compare existing JSONL event timelines without connecting to a lab host."""

import json
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Annotated, Literal

import typer

from snare.detectors.offline import classify
from snare.event_io import read_events as read_events
from snare.models import Event, Finding
from snare.profiles import Profile, label_finding, load_profile
from snare.report.html import render_html
from snare.runs import load_run, save_run

app = typer.Typer(help="Inspect offline JSONL timelines.")
ProfileOption = Annotated[
    Path | None,
    typer.Option(exists=True, dir_okay=False, help="Optional YAML profile."),
]


def _signature(event: Event) -> tuple[str, str, str]:
    return event.source, event.kind, json.dumps(event.data, sort_keys=True)


def indexed_additions(
    baseline: Iterable[Event], observed: Iterable[Event]
) -> Iterator[tuple[int, Event]]:
    """Yield extra observed occurrences with their original zero-based positions."""
    remaining = Counter(_signature(event) for event in baseline)
    for index, event in enumerate(observed):
        signature = _signature(event)
        if remaining[signature]:
            remaining[signature] -= 1
        else:
            yield index, event


def additions(baseline: Iterable[Event], observed: Iterable[Event]) -> Iterator[Event]:
    """Yield extra observed occurrences, matching event payloads without timestamps."""
    for _, event in indexed_additions(baseline, observed):
        yield event


def findings_with_events(
    baseline: Iterable[Event], observed: Iterable[Event], profile: Profile | None = None
) -> Iterator[tuple[int, Finding, Event]]:
    for index, event in indexed_additions(baseline, observed):
        finding = classify(index, event)
        if finding is not None:
            if profile is not None:
                finding = label_finding(finding, profile)
            yield index, finding, event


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
        evidence: dict[str, Event] = {}
        for index, finding, event in findings_with_events(
            read_events(baseline), read_events(observed), rules
        ):
            findings.append(finding)
            if output_format == "html":
                evidence[f"timeline#{index}"] = event
    except (OSError, ValueError) as error:
        typer.echo(f"Timeline analysis failed: {error}", err=True)
        raise typer.Exit(1) from error
    if output_format == "html":
        typer.echo(render_html(findings, evidence=evidence))
    else:
        typer.echo(
            json.dumps([item.model_dump(mode="json") for item in findings], indent=2)
        )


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
        findings = [
            finding
            for _, finding, _ in findings_with_events(
                read_events(baseline), events, rules
            )
        ]
        directory = save_run(runs_dir, run, events, findings)
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to save run: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(directory)
