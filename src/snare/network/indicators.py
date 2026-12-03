"""Export observed network indicators with their recorded evidence."""

from collections.abc import Iterable, Iterator
from datetime import UTC
from pathlib import Path
from typing import Annotated, Literal

import typer
from pydantic import AwareDatetime

from snare.event_io import read_events
from snare.models import Artifact, Event, EvidenceRef
from snare.network.summary import dns_answer_ips, dns_query, outbound_destination
from snare.runs import load_run

IndicatorKind = Literal["outbound_ip", "dns_query", "dns_answer_ip"]


class Indicator(Artifact):
    kind: IndicatorKind
    value: str
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    evidence: list[EvidenceRef]


class IndicatorExport(Artifact):
    run_id: str
    indicators: list[Indicator]


def _observations(event: Event) -> Iterator[tuple[IndicatorKind, str]]:
    destination = outbound_destination(event)
    if destination is not None:
        yield "outbound_ip", destination
    query = dns_query(event)
    if query is not None and event.data.get("direction") == "outbound":
        yield "dns_query", query
        for address in dns_answer_ips(event):
            yield "dns_answer_ip", address


def collect_indicators(run_id: str, events: Iterable[Event]) -> IndicatorExport:
    observed: dict[tuple[IndicatorKind, str], Indicator] = {}
    for index, event in enumerate(events):
        for key in _observations(event):
            timestamp = event.wall_time.astimezone(UTC)
            record = observed.get(key)
            if record is None:
                kind, value = key
                record = observed[key] = Indicator(
                    kind=kind,
                    value=value,
                    first_seen=timestamp,
                    last_seen=timestamp,
                    evidence=[],
                )
            else:
                record.first_seen = min(record.first_seen, timestamp)
                record.last_seen = max(record.last_seen, timestamp)
            record.evidence.append(f"timeline#{index}")
    return IndicatorExport(
        run_id=run_id, indicators=[observed[key] for key in sorted(observed)]
    )


def export_indicators(
    run: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
) -> None:
    """Export observed DNS and outbound IP indicators from a saved run."""
    try:
        metadata = load_run(run / "metadata.json", expected_id=run.resolve().name)
        result = collect_indicators(
            metadata.run_id, read_events(run / "timeline.jsonl")
        )
    except (OSError, RuntimeError, ValueError) as error:
        typer.echo(f"Unable to export network indicators: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(result.model_dump_json(indent=2))
