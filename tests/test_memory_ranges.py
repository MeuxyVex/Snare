from datetime import UTC, datetime

from pydantic import JsonValue

from snare.event_io import TimelineRow
from snare.memory_ranges import resolve_thread_starts
from snare.models import Event


def _row(index: int, kind: str, **data: JsonValue) -> TimelineRow:
    return TimelineRow(
        index=index,
        event=Event(
            t_ns=index,
            wall_time=datetime(2026, 11, 30, tzinfo=UTC),
            source="memory",
            kind=kind,
            data=data,
        ),
    )


def test_thread_start_range_boundaries_and_overlaps() -> None:
    contexts = resolve_thread_starts(
        [
            _row(0, "memory.thread_snapshot", start_address="0x2ff"),
            _row(1, "memory.thread_snapshot", win32_start_address="0x300"),
            _row(2, "memory.thread_snapshot", win32_start_address="0x280"),
            _row(3, "memory.thread_snapshot", win32_start_address="0x0"),
        ],
        [
            _row(4, "memory.module_snapshot", base="0x200", size=256),
            _row(5, "memory.module_snapshot", base="0x270", size=32),
            _row(
                6,
                "memory.vad_snapshot",
                start="0x100",
                end="0x300",
                image="DemoGame.exe",
                private=True,
                protection="PAGE_EXECUTE_READ",
                size=513,
            ),
            _row(7, "memory.vad_snapshot", start="0x300", end="0x100"),
        ],
    )
    assert contexts[0].address_field == "start_address"
    assert contexts[0].module_index == 4 and contexts[0].region_index == 6
    assert contexts[1].module_index is None and contexts[1].region_index == 6
    assert contexts[1].private_executable_region
    assert contexts[2].ambiguous_module and contexts[2].module_index is None
    assert not contexts[2].ambiguous_region
    assert 3 not in contexts
