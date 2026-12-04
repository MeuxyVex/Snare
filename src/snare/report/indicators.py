"""Export validated file indicators and recorded network observations."""

from collections.abc import Iterable, Iterator
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal

import typer
from pydantic import Field

from snare.acquisition.file_hashes import (
    SHA256_PATTERN,
    file_fingerprint_key,
    file_hash_key,
)
from snare.acquisition.pe_inspections import pe_inspection_key
from snare.event_io import read_events
from snare.models import RUN_ID_PATTERN, Artifact, Event, EvidenceRef, Finding
from snare.network.indicators import Indicator, collect_indicators
from snare.runs import load_findings, load_run

FILE_FINDINGS = {"file.hash_changed", "file.pe_sections_changed"}
EMPTY_SHA256 = sha256(b"").hexdigest()


class FileIndicator(Artifact):
    sha256: Annotated[str, Field(pattern=f"^{SHA256_PATTERN}$")]
    paths: list[str]
    evidence: list[EvidenceRef]
    finding_ids: list[str]


class RunIndicators(Artifact):
    run_id: Annotated[str, Field(pattern=RUN_ID_PATTERN)]
    files: list[FileIndicator]
    network: list[Indicator]


def _reference_index(ref: str) -> str | None:
    if not ref.startswith("timeline#"):
        return None
    index = ref[9:]
    return (index.lstrip("0") or "0") if index.isascii() and index.isdecimal() else None


def _file_evidence(
    events: Iterable[Event], wanted: set[str], selected: dict[str, Event]
) -> Iterator[Event]:
    for index, event in enumerate(events):
        if str(index) in wanted:
            selected[str(index)] = event
        yield event


def _file_indicators(
    findings: list[Finding], events: dict[str, Event]
) -> list[FileIndicator]:
    files: dict[str, FileIndicator] = {}
    for finding in findings:
        key = file_fingerprint_key(
            finding.target.get("path"), finding.target.get("sha256")
        )
        references = {
            index
            for ref in finding.evidence
            if (index := _reference_index(ref)) is not None
        }
        supporting = []
        for index in references:
            event = events.get(index)
            if event is None:
                continue
            recorded = file_hash_key(event) or pe_inspection_key(event)
            if recorded is not None and recorded == key:
                supporting.append(f"timeline#{index}")
        if not supporting or key is None:
            raise ValueError(
                f"File finding {finding.id} has no matching timeline evidence."
            )
        (path,), digest = key
        if digest not in files:
            files[digest] = FileIndicator(
                sha256=digest, paths=[], evidence=[], finding_ids=[]
            )
        entry = files[digest]
        entry.paths.append(path)
        entry.evidence.extend(supporting)
        entry.finding_ids.append(finding.id)
    for entry in files.values():
        entry.paths = sorted(set(entry.paths))
        entry.evidence = sorted(set(entry.evidence), key=lambda ref: int(ref[9:]))
        entry.finding_ids = sorted(set(entry.finding_ids))
    return [files[digest] for digest in sorted(files)]


def _yara_rules(files: list[FileIndicator]) -> str:
    if not files:
        return "// No evidenced file hashes in this run."
    rules = ['import "hash"']
    for item in files:
        digest = item.sha256
        condition = (
            "filesize == 0"
            if digest == EMPTY_SHA256
            else f'hash.sha256(0, filesize) == "{digest}"'
        )
        rules.append(
            f"rule snare_sha256_{digest} {{\n    condition:\n        {condition}\n}}"
        )
    return "\n\n".join(rules)


def export_run_indicators(
    run: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    output_format: Annotated[
        Literal["json", "yara"], typer.Option("--format")
    ] = "json",
) -> None:
    """Export network indicators and evidenced file hashes from a saved run."""
    try:
        metadata = load_run(run / "metadata.json", expected_id=run.resolve().name)
        findings = [
            item
            for item in load_findings(run / "findings.json")
            if item.type in FILE_FINDINGS
        ]
        wanted = {
            index
            for finding in findings
            for ref in finding.evidence
            if (index := _reference_index(ref)) is not None
        }
        selected: dict[str, Event] = {}
        network: list[Indicator] = []
        with closing(read_events(run / "timeline.jsonl")) as timeline:
            events = _file_evidence(timeline, wanted, selected)
            if output_format == "json":
                network = collect_indicators(metadata.run_id, events).indicators
            else:
                for _ in events:
                    pass
        files = _file_indicators(findings, selected)
    except (OSError, RuntimeError, ValueError) as error:
        typer.echo(f"Unable to export run indicators: {error}", err=True)
        raise typer.Exit(1) from error
    if output_format == "yara":
        typer.echo(_yara_rules(files))
    else:
        typer.echo(
            RunIndicators(
                run_id=metadata.run_id, files=files, network=network
            ).model_dump_json(indent=2)
        )
