"""Relate nearby network evidence using identifiers recorded by its analyzers."""

import re
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta
from itertools import islice
from pathlib import Path
from typing import Literal

from snare.event_io import TimelineRow, read_events
from snare.models import Artifact, Event
from snare.network.suricata import ALERT_KIND

WINDOW_SECONDS = 120
MAX_RELATED = 100
ZEEK_KINDS = {
    "network.flow",
    "network.dns",
    "network.tls",
    "network.http",
    "network.file",
}
COMMUNITY_ID_V1 = re.compile(r"1:[A-Za-z0-9+/]{27}=")
Identifier = Literal["zeek_uid", "community_id"]
CorrelationKey = tuple[Identifier, str]


class RelatedRow(Artifact):
    row: TimelineRow
    matched_by: list[Identifier]


class NetworkRelations(Artifact):
    selected: TimelineRow
    window_seconds: int = WINDOW_SECONDS
    total: int
    related: list[RelatedRow]


def network_keys(event: Event) -> set[CorrelationKey]:
    keys: set[CorrelationKey] = set()
    if event.source != "network" or (
        event.kind not in ZEEK_KINDS and event.kind != ALERT_KIND
    ):
        return keys
    uid = event.data.get("uid")
    if event.kind in ZEEK_KINDS and isinstance(uid, str) and uid.strip():
        keys.add(("zeek_uid", uid))
    if event.kind == "network.file":
        uids = event.data.get("connection_uids")
        if isinstance(uids, list):
            keys.update(
                ("zeek_uid", value)
                for value in uids
                if isinstance(value, str) and value.strip()
            )
    community = event.data.get("community_id")
    if isinstance(community, str) and COMMUNITY_ID_V1.fullmatch(community):
        keys.add(("community_id", community))
    return keys


def _nearby(
    path: Path, index: int, center: datetime
) -> Iterator[tuple[int, Event, set[CorrelationKey]]]:
    window = timedelta(seconds=WINDOW_SECONDS)
    for position, candidate in enumerate(read_events(path)):
        if position == index or candidate.source != "network":
            continue
        if abs(candidate.wall_time.astimezone(UTC) - center) <= window:
            if keys := network_keys(candidate):
                yield position, candidate, keys


def related_network_events(path: Path, index: int) -> NetworkRelations | None:
    """Find matching identifiers within a bounded time window around one row."""
    with closing(read_events(path)) as events:
        event = next(islice(events, index, index + 1), None)
    if event is None:
        return None
    selected = TimelineRow(index=index, event=event)
    initial = network_keys(event)
    if not initial:
        return NetworkRelations(selected=selected, total=0, related=[])

    center = event.wall_time.astimezone(UTC)
    expanded = initial.copy()
    if len(initial) == 1:
        ((initial_kind, _),) = initial
        bridged = {
            key
            for _, _, keys in _nearby(path, index, center)
            if initial & keys
            for key in keys
            if key[0] != initial_kind
        }
        if len(bridged) == 1:
            expanded.update(bridged)

    total = 0
    matches: list[RelatedRow] = []
    for position, candidate, keys in _nearby(path, index, center):
        shared = expanded & keys
        if not shared:
            continue
        total += 1
        if len(matches) < MAX_RELATED:
            matches.append(
                RelatedRow(
                    row=TimelineRow(index=position, event=candidate),
                    matched_by=sorted({kind for kind, _ in shared}),
                )
            )
    return NetworkRelations(selected=selected, total=total, related=matches)
