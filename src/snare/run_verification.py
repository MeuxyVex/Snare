"""Verify the structure and evidence references of a saved run."""

from collections import Counter
from pathlib import Path
from typing import Annotated, Literal

import typer

from snare.event_io import read_events
from snare.markers import read_markers
from snare.models import Artifact
from snare.runs import load_findings, open_local_run

EvidenceIssueCode = Literal[
    "duplicate_finding_id", "missing_timeline_row", "unavailable_artifact"
]


class EvidenceIssue(Artifact):
    code: EvidenceIssueCode
    finding_id: str
    reference: str | None = None


class RunVerification(Artifact):
    run_id: str
    ok: bool
    events: int
    findings: int
    markers: int
    issues: list[EvidenceIssue]


def _index_exists(reference: str, event_count: int) -> bool:
    # Use decimal strings so oversized evidence indices don't require int conversion.
    index = reference.removeprefix("timeline#").lstrip("0") or "0"
    bound = str(event_count)
    return (len(index), index) < (len(bound), bound)


def _regular_evidence(directory: Path, reference: str) -> bool:
    path = directory / reference
    try:
        return path.resolve() == path and path.is_file()
    except (OSError, RuntimeError, ValueError):
        return False


def verify_saved_run(directory: Path, run_id: str) -> RunVerification:
    markers_path = directory / "markers.jsonl"
    if markers_path.resolve() != markers_path or (
        markers_path.exists() and not markers_path.is_file()
    ):
        raise ValueError("Invalid marker file")
    findings = load_findings(directory / "findings.json")
    markers = read_markers(markers_path)
    event_count = sum(1 for _ in read_events(directory / "timeline.jsonl"))
    counts = Counter(finding.id for finding in findings)
    issues = [
        EvidenceIssue(code="duplicate_finding_id", finding_id=finding_id)
        for finding_id, count in counts.items()
        if count > 1
    ]
    artifact_checks: dict[str, bool] = {}
    for finding in findings:
        for reference in dict.fromkeys(finding.evidence):
            code: EvidenceIssueCode
            if reference.startswith("timeline#"):
                if _index_exists(reference, event_count):
                    continue
                code = "missing_timeline_row"
            else:
                if reference not in artifact_checks:
                    artifact_checks[reference] = _regular_evidence(directory, reference)
                if artifact_checks[reference]:
                    continue
                code = "unavailable_artifact"
            issues.append(
                EvidenceIssue(code=code, finding_id=finding.id, reference=reference)
            )
    return RunVerification(
        run_id=run_id,
        ok=not issues,
        events=event_count,
        findings=len(findings),
        markers=len(markers),
        issues=issues,
    )


def verify_command(
    run: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
) -> None:
    """Check saved run files and verify that finding evidence resolves."""
    try:
        requested = run.absolute()
        directory, metadata = open_local_run(
            requested.parent.resolve(),
            requested.name,
            "timeline.jsonl",
            "findings.json",
        )
        result = verify_saved_run(directory, metadata.run_id)
    except (OSError, RuntimeError, ValueError) as error:
        typer.echo(f"Unable to verify saved run: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(result.model_dump_json(indent=2))
    if not result.ok:
        raise typer.Exit(1)
