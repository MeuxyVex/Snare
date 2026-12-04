"""Render validated findings as a self-contained HTML report."""

from pathlib import Path
from typing import Annotated, NoReturn

import typer
from jinja2 import Environment, PackageLoader, select_autoescape
from pydantic import ValidationError

from snare.event_io import recorded_capture_index, referenced_events
from snare.file_correlation import recorded_file_digest
from snare.markers import read_markers
from snare.memory_ranges import recorded_memory_range
from snare.models import Event, Finding, Marker, Run, Severity
from snare.network.suricata import alert_packet_filter
from snare.runs import load_findings, load_run

app = typer.Typer(help="Render saved findings as a standalone report.")
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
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
    show_dashboard_link: bool = False,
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
        show_dashboard_link=show_dashboard_link,
        recorded_memory_range=recorded_memory_range,
        alert_packet_filter=alert_packet_filter,
        recorded_capture_index=recorded_capture_index,
        recorded_file_digest=recorded_file_digest,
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
    try:
        page = render_report_files(findings, metadata, timeline)
    except (OSError, ValueError) as error:
        _report_failure(error)
    typer.echo(page)


@app.command("run")
def render_run(
    directory: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
) -> None:
    """Print an HTML report for a saved run directory."""
    try:
        page = render_saved_run(directory)
    except (OSError, ValueError) as error:
        _report_failure(error)
    typer.echo(page)


def _report_failure(error: Exception) -> NoReturn:
    prefix = (
        "Unable to read report input"
        if isinstance(error, OSError)
        else "Invalid report input"
    )
    typer.echo(f"{prefix}: {error}", err=True)
    raise typer.Exit(1) from error


def render_saved_run(directory: Path, *, show_dashboard_link: bool = False) -> str:
    return render_report_files(
        directory / "findings.json",
        directory / "metadata.json",
        directory / "timeline.jsonl",
        expected_run_id=directory.resolve().name,
        marker_file=directory / "markers.jsonl",
        show_dashboard_link=show_dashboard_link,
    )


def render_report_files(
    findings: Path,
    metadata: Path | None,
    timeline: Path | None,
    *,
    expected_run_id: str | None = None,
    marker_file: Path | None = None,
    show_dashboard_link: bool = False,
) -> str:
    current = findings
    try:
        entries = load_findings(findings)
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
        diagnostics = []
        for issue in error.errors(include_input=False, include_url=False):
            field = ".".join(map(str, issue["loc"])) or "document"
            diagnostics.append(f"  {field}: {issue['msg']}")
        raise ValueError(f"{current}\n" + "\n".join(diagnostics)) from error
    return render_html(
        entries,
        run,
        evidence=evidence,
        markers=markers,
        show_dashboard_link=show_dashboard_link,
    )
