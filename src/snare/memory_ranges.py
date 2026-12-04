"""Resolve recorded thread addresses against module and VAD metadata."""

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Sequence
from typing import Literal

from pydantic import JsonValue, ValidationError

from snare.acquisition.file_hashes import file_path_key
from snare.acquisition.pe_inspections import pe_inspection_key, recorded_pe_image
from snare.detectors.regions import private_executable_key
from snare.event_io import TimelineRow
from snare.models import Artifact, Event
from snare.pe import PeImage

AddressField = Literal["win32_start_address", "start_address"]
RangeKind = Literal["module", "region"]
MAX_ADDRESS = (1 << 64) - 1


class PeSectionCandidate(Artifact):
    inspection_index: int
    section_number: int
    name: str
    executable: bool


class ThreadStartContext(Artifact):
    address: str
    address_field: AddressField
    module_index: int | None
    region_index: int | None
    ambiguous_module: bool
    ambiguous_region: bool
    private_executable_region: bool = False
    module_rva: str | None = None
    module_path: str | None = None
    pe_section_candidate: PeSectionCandidate | None = None
    ambiguous_pe_section: bool = False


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
        bounds = recorded_memory_range(module_row.event) if module_row else None
        path = module_row.event.data.get("path") if module_row else None
        contexts[index] = ThreadStartContext(
            address=hex(address),
            address_field=field,
            module_index=module_row.index if module_row is not None else None,
            region_index=region_row.index if region_row is not None else None,
            ambiguous_module=module in matches and module_row is None,
            ambiguous_region=region in matches and region_row is None,
            module_rva=hex(address - bounds[1]) if bounds else None,
            module_path=path if isinstance(path, str) and file_path_key(path) else None,
            private_executable_region=(
                region_row is not None
                and private_executable_key(region_row.event) is not None
            ),
        )
    return contexts


def locate_pe_sections(
    contexts: Iterable[ThreadStartContext], events: Iterable[Event]
) -> None:
    """Attach path-based section candidates for uniquely resolved modules."""
    targets: dict[str, list[ThreadStartContext]] = {}
    for context in contexts:
        if context.module_rva is not None and context.module_path is not None:
            if key := file_path_key(context.module_path):
                targets.setdefault(key, []).append(context)
    if not targets:
        return

    inspections: dict[str, tuple[int, PeImage] | None] = {}
    for index, event in enumerate(events):
        fingerprint = pe_inspection_key(event)
        if fingerprint is None:
            continue
        (path,), _ = fingerprint
        if path not in targets:
            continue
        try:
            image = recorded_pe_image(event)
        except ValidationError:
            continue
        if path not in inspections:
            inspections[path] = (index, image)
        elif (previous := inspections[path]) is not None and (
            previous[1].image != image.image or previous[1].sections != image.sections
        ):
            inspections[path] = None

    for path, threads in targets.items():
        if path not in inspections:
            continue
        inspection = inspections[path]
        for context in threads:
            if inspection is None:
                context.ambiguous_pe_section = True
                continue
            index, image = inspection
            assert context.module_rva is not None
            rva = int(context.module_rva, 16)
            sections = [
                (number, section)
                for number, section in enumerate(image.sections, start=1)
                if section.rva <= rva < section.rva + section.virtual_size
            ]
            if len(sections) == 1:
                ((number, section),) = sections
                context.pe_section_candidate = PeSectionCandidate(
                    inspection_index=index,
                    section_number=number,
                    name=section.name,
                    executable=section.executable,
                )
            elif len(sections) > 1:
                context.ambiguous_pe_section = True
