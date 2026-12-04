"""Summarize normalized DNS and outbound flow observations."""

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated

import typer
from pydantic import JsonValue

from snare.event_io import read_events
from snare.models import Artifact, Event


class Destination(Artifact):
    address: str
    flows: int
    flows_with_byte_count: int
    reported_bytes: int | None


class DnsQuestion(Artifact):
    query: str
    events: int
    answer_addresses: list[str]


class NetworkSummary(Artifact):
    outbound_destinations: list[Destination]
    dns_questions: list[DnsQuestion]


def _ip(value: JsonValue) -> str | None:
    if isinstance(value, str):
        try:
            return str(ip_address(value))
        except ValueError:
            pass
    return None


def outbound_destination(event: Event) -> str | None:
    if (event.source, event.kind) == ("network", "network.flow") and event.data.get(
        "direction"
    ) == "outbound":
        return _ip(event.data.get("destination_ip"))
    return None


def reported_byte_count(value: JsonValue) -> int | None:
    """Read a recorded byte count, preserving zero and rejecting invalid values."""
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def reported_bytes_sent(event: Event) -> int | None:
    return reported_byte_count(event.data.get("bytes_sent"))


def dns_query(event: Event) -> str | None:
    if (event.source, event.kind) != ("network", "network.dns"):
        return None
    return dns_name(event.data.get("query"))


def dns_name(value: JsonValue) -> str | None:
    if isinstance(value, str):
        name = value.removesuffix(".").lower()
        labels = name.split(".")
        if len(name) <= 253 and all(
            re.fullmatch(r"[a-z0-9_-]{1,63}", label) for label in labels
        ):
            return name
    return None


def dns_answer_ips(event: Event) -> set[str]:
    values = event.data.get("answers")
    if event.data.get("query_type") in ("A", "AAAA") and isinstance(values, list):
        return {address for value in values if (address := _ip(value)) is not None}
    return set()


def summarize_network(events: Iterable[Event]) -> NetworkSummary:
    flow_counts: Counter[str] = Counter()
    measured: Counter[str] = Counter()
    bytes_sent: Counter[str] = Counter()
    dns_counts: Counter[str] = Counter()
    answers: dict[str, set[str]] = defaultdict(set)

    for event in events:
        destination = outbound_destination(event)
        if destination is not None:
            flow_counts[destination] += 1
            size = reported_bytes_sent(event)
            if size is not None:
                measured[destination] += 1
                bytes_sent[destination] += size

        query = dns_query(event)
        if query is None:
            continue
        dns_counts[query] += 1
        answers[query].update(dns_answer_ips(event))

    return NetworkSummary(
        outbound_destinations=[
            Destination(
                address=address,
                flows=flow_counts[address],
                flows_with_byte_count=measured[address],
                reported_bytes=bytes_sent[address] if measured[address] else None,
            )
            for address in sorted(flow_counts)
        ],
        dns_questions=[
            DnsQuestion(
                query=name,
                events=dns_counts[name],
                answer_addresses=sorted(answers[name]),
            )
            for name in sorted(dns_counts)
        ],
    )


def summarize(
    timeline: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
) -> None:
    """Print observed outbound destinations and DNS questions as JSON."""
    try:
        result = summarize_network(read_events(timeline))
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to summarize network events: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(result.model_dump_json(indent=2))
