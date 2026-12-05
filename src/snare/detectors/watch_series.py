"""Compare adjacent watch observations in a single recorded session."""

from collections.abc import Iterator
from dataclasses import dataclass

from snare.acquisition.watches import WATCH_CAPTURE, watch_key
from snare.models import Event, Finding


@dataclass(frozen=True)
class _Observation:
    index: int
    event: Event
    width: str
    digest: str


class WatchSeriesComparison:
    def __init__(self) -> None:
        self._rows: dict[tuple[int, str], _Observation | None] = {}

    def record(self, index: int, event: Event) -> None:
        capture = event.data.get(WATCH_CAPTURE)
        if type(capture) is not int or capture < 1:
            return
        observation = watch_key(event)
        if observation is None:
            return
        (name, width), digest = observation
        key = (capture, name)
        self._rows[key] = (
            None if key in self._rows else _Observation(index, event, width, digest)
        )

    def changes(self) -> Iterator[tuple[int, Finding, Event]]:
        for (capture, name), current in self._rows.items():
            previous = self._rows.get((capture - 1, name))
            if (
                previous is None
                or current is None
                or previous.width != current.width
                or previous.digest == current.digest
                or previous.event.wall_time >= current.event.wall_time
            ):
                continue
            index, event = current.index, current.event
            yield (
                index,
                Finding(
                    id=f"watch-series-{index:06d}",
                    type="memory.watch_transition",
                    severity="info",
                    target={
                        "name": event.data["name"],
                        "size_bytes": event.data["size_bytes"],
                        "previous_capture": capture - 1,
                        "observed_capture": capture,
                        "previous_sha256": previous.digest,
                        "sha256": current.digest,
                    },
                    destination=None,
                    behaviour=None,
                    first_seen=event.wall_time,
                    evidence=[f"timeline#{previous.index}", f"timeline#{index}"],
                    source="inventory",
                    confidence=1.0,
                ),
                event,
            )
