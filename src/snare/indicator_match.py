"""Find prior indicators in the recorded evidence of another saved run."""

import sqlite3
from codecs import BOM_UTF8
from collections import defaultdict
from collections.abc import Iterable, Iterator
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal

import typer

from snare.event_io import read_events
from snare.file_correlation import recorded_file_digest
from snare.models import Artifact, Event, EvidenceRef
from snare.network.indicators import IndicatorKind, indicator_values
from snare.report.indicators import RunIndicators
from snare.runs import load_run
from snare.signature_catalog import DEFAULT_CATALOG, CatalogOption, load_catalog_export

MatchKind = Literal["file_sha256"] | IndicatorKind
MatchKey = tuple[MatchKind, str]


class IndicatorMatch(Artifact):
    kind: MatchKind
    value: str
    reference_evidence: list[EvidenceRef]
    observed_evidence: list[EvidenceRef]


class IndicatorMatches(Artifact):
    reference_run_id: str
    reference_export_sha256: str
    observed_run_id: str
    matches: list[IndicatorMatch]


def _keys(event: Event) -> Iterator[MatchKey]:
    if digest := recorded_file_digest(event):
        yield "file_sha256", digest
    yield from indicator_values(event)


def match_indicators(
    reference: RunIndicators, events: Iterable[Event]
) -> list[IndicatorMatch]:
    wanted: dict[MatchKey, set[EvidenceRef]] = defaultdict(set)
    for file in reference.files:
        wanted["file_sha256", file.sha256.lower()].update(file.evidence)
    for indicator in reference.network:
        wanted[indicator.kind, indicator.value].update(indicator.evidence)

    matched: dict[MatchKey, list[EvidenceRef]] = defaultdict(list)
    for index, event in enumerate(events):
        for key in _keys(event):
            if key in wanted:
                matched[key].append(f"timeline#{index}")
    return [
        IndicatorMatch(
            kind=kind,
            value=value,
            reference_evidence=sorted(wanted[kind, value]),
            observed_evidence=matched[kind, value],
        )
        for kind, value in sorted(matched)
    ]


def match_run_indicators(
    run: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    indicators: Annotated[
        Path | None,
        typer.Option(exists=True, dir_okay=False, help="JSON from snare export."),
    ] = None,
    signature: Annotated[
        str | None, typer.Option(help="SHA-256 of a stored export.")
    ] = None,
    catalog: CatalogOption = DEFAULT_CATALOG,
) -> None:
    """Find prior file and network indicators in a saved timeline."""
    try:
        if indicators is not None and signature is None:
            raw = indicators.read_bytes()
        elif signature is not None and indicators is None:
            raw = load_catalog_export(catalog, signature)
        else:
            raise ValueError("Provide exactly one of --indicators or --signature.")
        reference = RunIndicators.model_validate_json(raw.removeprefix(BOM_UTF8))
        metadata = load_run(run / "metadata.json", expected_id=run.resolve().name)
        with closing(read_events(run / "timeline.jsonl")) as events:
            matches = match_indicators(reference, events)
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        typer.echo(f"Unable to match run indicators: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(
        IndicatorMatches(
            reference_run_id=reference.run_id,
            reference_export_sha256=sha256(raw).hexdigest(),
            observed_run_id=metadata.run_id,
            matches=matches,
        ).model_dump_json(indent=2)
    )
