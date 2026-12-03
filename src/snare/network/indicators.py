"""Export observed network indicators with their recorded evidence."""

import re
from collections.abc import Iterable, Iterator
from datetime import UTC
from pathlib import Path
from typing import Annotated, Literal

import typer
from pydantic import AwareDatetime, JsonValue

from snare.event_io import read_events
from snare.models import Artifact, Event, EvidenceRef
from snare.network.summary import (
    dns_answer_ips,
    dns_name,
    dns_query,
    outbound_destination,
)
from snare.runs import load_run

IndicatorKind = Literal[
    "outbound_ip",
    "dns_query",
    "dns_answer_ip",
    "http_host",
    "tls_server_name",
    "ja3",
    "ja4",
]


class Indicator(Artifact):
    kind: IndicatorKind
    value: str
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    evidence: list[EvidenceRef]


class IndicatorExport(Artifact):
    run_id: str
    indicators: list[Indicator]


def _fingerprint(value: JsonValue, pattern: str) -> str | None:
    if isinstance(value, str) and re.fullmatch(
        pattern, value, re.IGNORECASE | re.ASCII
    ):
        return value.lower()
    return None


def _http_host(value: JsonValue) -> str | None:
    if not isinstance(value, str):
        return None
    authority = re.fullmatch(r"([^:]+)(?::([0-9]{1,5}))?", value)
    if authority is None:
        return None
    host, port = authority.groups()
    if port is not None and int(port) > 65535:
        return None
    return dns_name(host)


def indicator_values(event: Event) -> Iterator[tuple[IndicatorKind, str]]:
    if event.data.get("direction") != "outbound":
        return
    destination = outbound_destination(event)
    if destination is not None:
        yield "outbound_ip", destination
    query = dns_query(event)
    if query is not None:
        yield "dns_query", query
        for address in dns_answer_ips(event):
            yield "dns_answer_ip", address
    if (event.source, event.kind) == ("network", "network.http"):
        if host := _http_host(event.data.get("host")):
            yield "http_host", host
    if (event.source, event.kind) == ("network", "network.tls"):
        if name := dns_name(event.data.get("server_name")):
            yield "tls_server_name", name
        if ja3 := _fingerprint(event.data.get("ja3"), r"[0-9a-f]{32}"):
            yield "ja3", ja3
        if ja4 := _fingerprint(
            event.data.get("ja4"), r"[a-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}"
        ):
            yield "ja4", ja4


def collect_indicators(run_id: str, events: Iterable[Event]) -> IndicatorExport:
    observed: dict[tuple[IndicatorKind, str], Indicator] = {}
    for index, event in enumerate(events):
        for key in indicator_values(event):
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
    """Export observed DNS, TLS, and outbound IP indicators from a saved run."""
    try:
        metadata = load_run(run / "metadata.json", expected_id=run.resolve().name)
        result = collect_indicators(
            metadata.run_id, read_events(run / "timeline.jsonl")
        )
    except (OSError, RuntimeError, ValueError) as error:
        typer.echo(f"Unable to export network indicators: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(result.model_dump_json(indent=2))
