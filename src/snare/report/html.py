"""Render validated findings as a self-contained HTML report."""

from pathlib import Path
from typing import Annotated

import typer
from jinja2 import Environment, PackageLoader, select_autoescape
from pydantic import TypeAdapter, ValidationError

from snare.event_io import referenced_events
from snare.markers import read_markers
from snare.models import Event, Finding, Marker, Run, Severity
from snare.runs import load_run

app = typer.Typer(help="Render saved findings as a standalone report.")
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
FINDINGS = TypeAdapter(list[Finding])
TEMPLATES = Environment(
    loader=PackageLoader("snare.report"),
    autoescape=select_autoescape(("html",)),
)


def render_html(
    findings: list[Finding],
    run: Run | None = None,
    *,
    evidence: dict[str, Event] | None = None,
    markers: tuple[Marker, ...] = (),
) -> str:
    groups: dict[Severity, dict[str, list[Finding]]] = {}
    for finding in sorted(findings, key=lambda item: (item.type, item.id)):
        groups.setdefault(finding.severity, {}).setdefault(finding.type, []).append(
            finding
        )
    return TEMPLATES.get_template("findings.html").render(
        count=len(findings),
        groups=[
            (severity, groups[severity])
            for severity in SEVERITIES
            if severity in groups
        ],
        run=run,
        evidence=evidence,
        markers=markers,
    )


@app.command()
def render(
    findings: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    metadata: Annotated[
        Path | None,
        typer.Option(exists=True, dir_okay=False, help="Optional run metadata JSON."),
    ] = None,
    timeline: Annotated[
        Path | None,
        typer.Option(
            exists=True, dir_okay=False, help="Observed JSONL timeline for evidence."
        ),
    ] = None,
) -> None:
    """Print an HTML report from a findings JSON file."""
    _render_files(findings, metadata, timeline)


@app.command("run")
def render_run(
    directory: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
) -> None:
    """Print an HTML report for a saved run directory."""
    _render_files(
        directory / "findings.json",
        directory / "metadata.json",
        directory / "timeline.jsonl",
        expected_run_id=directory.resolve().name,
        marker_file=directory / "markers.jsonl",
    )


def _render_files(
    findings: Path,
    metadata: Path | None,
    timeline: Path | None,
    *,
    expected_run_id: str | None = None,
    marker_file: Path | None = None,
) -> None:
    current = findings
    try:
        entries = FINDINGS.validate_json(findings.read_bytes())
        run = None
        if metadata is not None:
            current = metadata
            run = load_run(metadata, expected_id=expected_run_id)
        evidence = None
        if timeline is not None:
            evidence = referenced_events(
                timeline, (ref for entry in entries for ref in entry.evidence)
            )
        markers = tuple(read_markers(marker_file)) if marker_file is not None else ()
    except ValidationError as error:
        typer.echo(f"Invalid report input: {current}", err=True)
        for issue in error.errors(include_input=False, include_url=False):
            field = ".".join(map(str, issue["loc"])) or "document"
            typer.echo(f"  {field}: {issue['msg']}", err=True)
        raise typer.Exit(1) from error
    except OSError as error:
        typer.echo(f"Unable to read report input: {error}", err=True)
        raise typer.Exit(1) from error
    except ValueError as error:
        typer.echo(f"Invalid report input: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(render_html(entries, run, evidence=evidence, markers=markers))
