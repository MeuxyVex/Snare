"""Summarize recorded events for side-by-side run comparisons."""

from collections.abc import Iterable
from dataclasses import dataclass

from snare.models import Event
from snare.network.indicators import IndicatorKind, indicator_values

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
    indicators: dict[tuple[IndicatorKind, str], int]

    @property
    def destinations(self) -> set[str]:
        return {value for kind, value in self.indicators if kind == "outbound_ip"}


def summarize_timeline(events: Iterable[Event]) -> TimelineSummary:
    start = None
    total = 0
    preview: list[PreviewEvent] = []
    indicators: dict[tuple[IndicatorKind, str], int] = {}
    for event in events:
        if start is None:
            start = event.t_ns
        if total < PREVIEW_LIMIT:
            preview.append(PreviewEvent(event.t_ns - start, event.kind, event.source))
        for key in indicator_values(event):
            indicators.setdefault(key, total)
        total += 1
    return TimelineSummary(preview, total, indicators)
