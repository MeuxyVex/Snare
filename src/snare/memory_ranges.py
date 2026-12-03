"""Resolve recorded thread addresses against module and VAD metadata."""

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Sequence
from typing import Literal

from pydantic import JsonValue

from snare.detectors.regions import private_executable_key
from snare.event_io import TimelineRow
from snare.models import Artifact, Event

AddressField = Literal["win32_start_address", "start_address"]
RangeKind = Literal["module", "region"]
MAX_ADDRESS = (1 << 64) - 1


class ThreadStartContext(Artifact):
    address: str
    address_field: AddressField
    module_index: int | None
    region_index: int | None
    ambiguous_module: bool
    ambiguous_region: bool
    private_executable_region: bool = False


def _address(value: JsonValue) -> int | None:
    if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,16}", value):
        return int(value, 16)
    return None


def recorded_thread_start(event: Event) -> tuple[int, AddressField] | None:
    if (event.source, event.kind) != ("memory", "memory.thread_snapshot"):
        return None
    if address := _address(event.data.get("win32_start_address")):
        return address, "win32_start_address"
    if address := _address(event.data.get("start_address")):
        return address, "start_address"
    return None


def recorded_memory_range(event: Event) -> tuple[RangeKind, int, int] | None:
    if event.source != "memory":
        return None
    if event.kind == "memory.vad_snapshot":
        start = _address(event.data.get("start"))
        end = _address(event.data.get("end"))
        if start is not None and end is not None and start <= end:
            return "region", start, end
    elif event.kind == "memory.module_snapshot":
        start = _address(event.data.get("base"))
        size = event.data.get("size")
        if (
            start is not None
            and type(size) is int
            and 0 < size <= MAX_ADDRESS - start + 1
        ):
            return "module", start, start + size - 1
    return None


def resolve_thread_starts(
    threads: Sequence[TimelineRow], ranges: Iterable[TimelineRow]
) -> dict[int, ThreadStartContext]:
    requested = {
        row.index: request
        for row in threads
        if (request := recorded_thread_start(row.event)) is not None
    }
    if not requested:
        return {}
    addresses = sorted({address for address, _ in requested.values()})
    matches: dict[tuple[int, RangeKind], TimelineRow | None] = {}
    for row in ranges:
        memory_range = recorded_memory_range(row.event)
        if memory_range is None:
            continue
        kind, start, end = memory_range
        lower, upper = bisect_left(addresses, start), bisect_right(addresses, end)
        for address in addresses[lower:upper]:
            key = (address, kind)
            matches[key] = None if key in matches else row

    contexts = {}
    for index, (address, field) in requested.items():
        module: tuple[int, RangeKind] = (address, "module")
        region: tuple[int, RangeKind] = (address, "region")
        module_row, region_row = matches.get(module), matches.get(region)
        contexts[index] = ThreadStartContext(
            address=hex(address),
            address_field=field,
            module_index=module_row.index if module_row is not None else None,
            region_index=region_row.index if region_row is not None else None,
            ambiguous_module=module in matches and module_row is None,
            ambiguous_region=region in matches and region_row is None,
            private_executable_region=(
                region_row is not None
                and private_executable_key(region_row.event) is not None
            ),
        )
    return contexts
