"""Compare saved observations without relying on run-local evidence IDs."""

import json
from collections import defaultdict, deque
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated

import typer

from snare.models import Artifact, Finding
from snare.runs import load_findings, load_run


class FindingChanges(Artifact):
    added: list[Finding]
    removed: list[Finding]
    unchanged: list[Finding]


def _finding_key(finding: Finding) -> str:
    return json.dumps(
        [
            finding.type,
            finding.severity,
            finding.target,
            finding.destination,
            finding.behaviour,
        ],
        sort_keys=True,
    )


def compare_findings(
    left: Sequence[Finding], right: Sequence[Finding]
) -> FindingChanges:
    """Pair equal observations once and preserve input order within each group."""
    indices: dict[str, deque[int]] = defaultdict(deque)
    for index, finding in enumerate(left):
        indices[_finding_key(finding)].append(index)

    matched: set[int] = set()
    added: list[Finding] = []
    unchanged: list[Finding] = []
    for finding in right:
        candidates = indices.get(_finding_key(finding))
        if candidates:
            matched.add(candidates.popleft())
            unchanged.append(finding)
        else:
            added.append(finding)
    removed = [finding for index, finding in enumerate(left) if index not in matched]
    return FindingChanges(added=added, removed=removed, unchanged=unchanged)


def compare_runs(
    left: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    right: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
) -> None:
    """Compare findings from two saved runs and print JSON."""
    try:
        for directory in (left, right):
            load_run(directory / "metadata.json", expected_id=directory.resolve().name)
        changes = compare_findings(
            load_findings(left / "findings.json"),
            load_findings(right / "findings.json"),
        )
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to compare runs: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(changes.model_dump_json(indent=2))
