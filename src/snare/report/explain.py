"""Collect the saved facts and nearby timeline rows for one finding."""

import sys
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Annotated, Literal

import typer
from pydantic import Field

from snare.detectors.offline import upload_key
from snare.event_io import TimelineRow, read_events, timeline_reference_index
from snare.models import Artifact, Finding, Run
from snare.network.process_timing import FlowStartContext, starts_near_flow
from snare.profiles import Profile, Rule, load_profile, matching_rules
from snare.runs import load_findings, open_local_run

MAX_CONTEXT_RADIUS = 10
DEFAULT_CONTEXT_RADIUS = 2
MAX_INDEX = str(sys.maxsize)
FindingId = Annotated[str, Field(min_length=1)]
ContextRadius = Annotated[int, Field(strict=True, ge=0, le=MAX_CONTEXT_RADIUS)]


class ContextRow(TimelineRow):
    evidence_references: list[str]


class RuleEvidence(Artifact):
    number: int
    rule: Rule


class SuppliedProfileEvidence(Artifact):
    game: str
    version: str
    matches: list[RuleEvidence]


class FindingContext(Artifact):
    run: Run
    finding: Finding
    context_radius: ContextRadius
    timeline: list[ContextRow]
    unresolved_timeline_references: list[str]
    other_evidence_references: list[str]
    supplied_profile: SuppliedProfileEvidence | None
    upload_timing: list[FlowStartContext] = Field(default_factory=list)


def _window_indices(anchors: Iterable[int], radius: int) -> set[int]:
    return {
        neighbor
        for anchor in anchors
        for neighbor in range(max(0, anchor - radius), anchor + radius + 1)
    }


def _match_profile(finding: Finding, profile: Profile) -> SuppliedProfileEvidence:
    return SuppliedProfileEvidence(
        game=profile.game,
        version=profile.version,
        matches=[
            RuleEvidence(number=match.number, rule=profile.rules[match.number - 1])
            for match in matching_rules(finding, profile)
        ],
    )


def finding_context(
    root: Path,
    run_id: str,
    finding_id: str,
    *,
    radius: ContextRadius = DEFAULT_CONTEXT_RADIUS,
    profile: Profile | None = None,
) -> FindingContext:
    if type(radius) is not int or not 0 <= radius <= MAX_CONTEXT_RADIUS:
        raise ValueError(f"Context radius must be between 0 and {MAX_CONTEXT_RADIUS}.")
    directory, run = open_local_run(root, run_id, "findings.json", "timeline.jsonl")
    matching = [
        entry
        for entry in load_findings(directory / "findings.json")
        if entry.id == finding_id
    ]
    if not matching:
        raise FileNotFoundError("Finding not found in the saved run.")
    if len(matching) != 1:
        raise ValueError("Finding ID is ambiguous in the saved run.")
    (finding,) = matching

    references: dict[int, list[str]] = defaultdict(list)
    timeline_refs: list[str] = []
    other_refs: list[str] = []
    for ref in dict.fromkeys(finding.evidence):
        canonical_index = timeline_reference_index(ref)
        if canonical_index is None:
            other_refs.append(ref)
        else:
            timeline_refs.append(ref)
            if (len(canonical_index), canonical_index) <= (len(MAX_INDEX), MAX_INDEX):
                references[int(canonical_index)].append(ref)

    wanted = _window_indices(references, radius)
    selected = {}
    snapshots = []
    is_upload = finding.type == "network.suspicious_upload"
    for index, event in enumerate(read_events(directory / "timeline.jsonl")):
        if index in wanted:
            selected[index] = event
        if is_upload and (event.source, event.kind) == ("process", "process.snapshot"):
            snapshots.append(TimelineRow(index=index, event=event))
    available_anchors = references.keys() & selected.keys()
    resolved = {ref for anchor in available_anchors for ref in references[anchor]}
    valid_window = _window_indices(available_anchors, radius)
    return FindingContext(
        run=run,
        finding=finding,
        context_radius=radius,
        timeline=[
            ContextRow(
                index=index, event=event, evidence_references=references.get(index, [])
            )
            for index, event in selected.items()
            if index in valid_window
        ],
        unresolved_timeline_references=[
            ref for ref in timeline_refs if ref not in resolved
        ],
        other_evidence_references=other_refs,
        upload_timing=[
            starts_near_flow(index, selected[index], snapshots)
            for index in sorted(available_anchors)
            if is_upload and upload_key(selected[index]) is not None
        ],
        supplied_profile=_match_profile(finding, profile)
        if profile is not None
        else None,
    )


def render_context_markdown(context: FindingContext) -> str:
    title = f"# Finding review for {context.finding.type}"
    rows = [
        f"- `timeline#{row.index}` "
        f"({'linked evidence' if row.evidence_references else 'nearby event'})"
        for row in context.timeline
    ]
    review = "\n".join(rows) or "This finding has no resolved timeline rows."
    return (
        f"{title}\n\n"
        f"Run `{context.run.run_id}` reported this finding with "
        f"**{context.finding.severity}** severity.\n\n"
        f"## Timeline\n\n{review}\n\n"
        f"## Recorded context\n\n"
        f"```json\n{context.model_dump_json(indent=2, ensure_ascii=True)}\n```\n"
    )


def explain_command(
    run: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    finding_id: Annotated[str, typer.Argument(help="Finding ID as saved in the run.")],
    radius: Annotated[
        int,
        typer.Option(
            min=0,
            max=MAX_CONTEXT_RADIUS,
            help="Rows on either side of each evidence row.",
        ),
    ] = DEFAULT_CONTEXT_RADIUS,
    output_format: Annotated[
        Literal["json", "markdown"], typer.Option("--format")
    ] = "json",
    profile: Annotated[
        Path | None,
        typer.Option(exists=True, dir_okay=False, help="Local profile to evaluate."),
    ] = None,
) -> None:
    """Review a finding and its saved evidence without invoking a model."""
    try:
        directory = run.absolute()
        result = finding_context(
            directory.parent.resolve(),
            directory.name,
            finding_id,
            radius=radius,
            profile=load_profile(profile) if profile is not None else None,
        )
    except (OSError, ValueError, RuntimeError) as error:
        typer.echo(f"Unable to assemble finding context: {error}", err=True)
        raise typer.Exit(1) from error
    output = (
        render_context_markdown(result)
        if output_format == "markdown"
        else result.model_dump_json(indent=2, ensure_ascii=True)
    )
    typer.echo(output.rstrip("\n"))
