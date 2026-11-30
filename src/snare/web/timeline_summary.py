"""Summarize recorded events for side-by-side run comparisons."""

from collections.abc import Iterable
from dataclasses import dataclass

from snare.models import Event
from snare.network.summary import outbound_destination

PREVIEW_LIMIT = 12


@dataclass(frozen=True)
class PreviewEvent:
    offset_ns: int
    kind: str
    source: str


@dataclass(frozen=True)
class TimelineSummary:
    preview: list[PreviewEvent]
    total: int
    destinations: set[str]


def summarize_timeline(events: Iterable[Event]) -> TimelineSummary:
    start = None
    total = 0
    preview: list[PreviewEvent] = []
    destinations: set[str] = set()
    for event in events:
        if start is None:
            start = event.t_ns
        if total < PREVIEW_LIMIT:
            preview.append(PreviewEvent(event.t_ns - start, event.kind, event.source))
        total += 1

        address = outbound_destination(event)
        if address is not None:
            destinations.add(address)
    return TimelineSummary(preview, total, destinations)
