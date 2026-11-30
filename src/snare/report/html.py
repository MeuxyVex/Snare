"""Render validated findings as a self-contained HTML report."""

from pathlib import Path
from typing import Annotated

import typer
from jinja2 import Environment, PackageLoader, select_autoescape
from pydantic import TypeAdapter, ValidationError

from snare.event_io import referenced_events
from snare.models import Event, Finding, Run, Severity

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
    current = findings
    try:
        entries = FINDINGS.validate_json(findings.read_bytes())
        run = None
        if metadata is not None:
            current = metadata
            run = Run.model_validate_json(metadata.read_bytes())
        evidence = None
        if timeline is not None:
            evidence = referenced_events(
                timeline, (ref for entry in entries for ref in entry.evidence)
            )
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
    typer.echo(render_html(entries, run, evidence=evidence))
