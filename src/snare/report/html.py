"""Render validated findings as a self-contained HTML report."""

from pathlib import Path
from typing import Annotated

import typer
from jinja2 import Environment, PackageLoader, select_autoescape
from pydantic import TypeAdapter, ValidationError

from snare.models import Finding, Run, Severity

app = typer.Typer(help="Render saved findings as a standalone report.")
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
FINDINGS = TypeAdapter(list[Finding])
TEMPLATES = Environment(
    loader=PackageLoader("snare.report"),
    autoescape=select_autoescape(("html",)),
)


def render_html(findings: list[Finding], run: Run | None = None) -> str:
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
    )


@app.command()
def render(
    findings: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    metadata: Annotated[
        Path | None,
        typer.Option(exists=True, dir_okay=False, help="Optional run metadata JSON."),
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
    except ValidationError as error:
        typer.echo(f"Invalid report input: {current}", err=True)
        for issue in error.errors(include_input=False, include_url=False):
            field = ".".join(map(str, issue["loc"])) or "document"
            typer.echo(f"  {field}: {issue['msg']}", err=True)
        raise typer.Exit(1) from error
    except OSError as error:
        typer.echo(f"Unable to read report input: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(render_html(entries, run))
