"""Record process start timing relative to a saved outbound flow."""

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from pydantic import AwareDatetime, JsonValue

from snare.event_io import TimelineRow
from snare.models import Artifact, Event

START_WINDOW = timedelta(seconds=60)
MAX_PROCESS_STARTS = 20


class TimedProcessStart(Artifact):
    snapshot_index: int
    pid: int
    image: str
    created_at: AwareDatetime
    seconds_before_flow: float


class FlowStartContext(Artifact):
    flow_index: int
    window_seconds: int = int(START_WINDOW.total_seconds())
    total: int
    candidates: list[TimedProcessStart]


def _recorded_time(value: JsonValue) -> datetime | None:
    if isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value)
            return stamp.astimezone(UTC) if stamp.utcoffset() is not None else None
        except (ValueError, OverflowError):
            pass
    return None


def starts_near_flow(
    index: int, flow: Event, snapshots: Iterable[TimelineRow]
) -> FlowStartContext:
    starts: dict[tuple[int, str, datetime], TimedProcessStart] = {}
    exited_before_flow: set[tuple[int, str, datetime]] = set()
    for row in snapshots:
        data = row.event.data
        pid, image = data.get("pid"), data.get("image")
        created = _recorded_time(data.get("created_at"))
        if (
            not isinstance(pid, int)
            or isinstance(pid, bool)
            or pid <= 0
            or not isinstance(image, str)
            or not image.strip()
            or created is None
            or created > row.event.wall_time
        ):
            continue
        elapsed = flow.wall_time - created
        if not timedelta(0) <= elapsed <= START_WINDOW:
            continue
        identity = (pid, image.strip().casefold(), created)
        exited = _recorded_time(data.get("exited_at"))
        if exited is not None and exited < flow.wall_time:
            exited_before_flow.add(identity)
        starts.setdefault(
            identity,
            TimedProcessStart(
                snapshot_index=row.index,
                pid=pid,
                image=image,
                created_at=created,
                seconds_before_flow=elapsed.total_seconds(),
            ),
        )
    ordered = sorted(
        (
            start
            for identity, start in starts.items()
            if identity not in exited_before_flow
        ),
        key=lambda start: (start.seconds_before_flow, start.snapshot_index),
    )
    return FlowStartContext(
        flow_index=index, total=len(ordered), candidates=ordered[:MAX_PROCESS_STARTS]
    )
