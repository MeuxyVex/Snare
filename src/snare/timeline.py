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
from snare.report.html import render_html

app = typer.Typer(help="Inspect offline JSONL timelines.")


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
) -> None:
    """Report selected findings from additional observed events."""
    try:
        findings: list[Finding] = []
        evidence: dict[str, Event] = {}
        for index, event in indexed_additions(
            read_events(baseline), read_events(observed)
        ):
            finding = classify(index, event)
            if finding is not None:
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
