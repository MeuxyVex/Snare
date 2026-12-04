"""Compare recorded PE section observations from two offline sessions."""

from pydantic import ValidationError

from snare.acquisition.file_hashes import file_path_key
from snare.acquisition.pe_inspections import PE_INSPECTION_KIND
from snare.models import Event, Finding
from snare.pe import PeImage, compare_pe

PeKey = tuple[str, str, int]


def _observation(event: Event) -> tuple[str, PeImage] | None:
    if (event.source, event.kind) != ("analyst", PE_INSPECTION_KIND):
        return None
    path = event.data.get("path")
    if not isinstance(path, str) or (key := file_path_key(path)) is None:
        return None
    try:
        inspection = PeImage.model_validate(
            {
                "image": {
                    field: event.data.get(field)
                    for field in ("sha256", "format", "machine", "entry_point_rva")
                },
                "sections": event.data.get("sections"),
                "size_bytes": event.data.get("size_bytes"),
            }
        )
    except ValidationError:
        return None
    return key, inspection


class RecordedPeComparison:
    def __init__(self) -> None:
        self.reference: dict[PeKey, PeImage | None] = {}
        self.emitted: set[tuple[str, str]] = set()

    def record_reference(self, event: Event) -> None:
        if (observation := _observation(event)) is None:
            return
        path, image = observation
        key = (path, image.image.format, image.image.machine)
        baseline = self.reference.setdefault(key, image)
        if baseline is not None and (
            baseline.image != image.image or baseline.sections != image.sections
        ):
            self.reference[key] = None

    def finding(self, index: int, event: Event) -> Finding | None:
        if (observation := _observation(event)) is None:
            return None
        path, image = observation
        sha256 = image.image.sha256
        baseline = self.reference.get((path, image.image.format, image.image.machine))
        identity = (path, sha256)
        if (
            baseline is None
            or baseline.image.sha256 == sha256
            or identity in self.emitted
        ):
            return None
        changes = compare_pe(baseline, image).executable_section_changes
        if not changes:
            return None
        self.emitted.add(identity)
        return Finding(
            id=f"offline-{index:06d}",
            type="file.pe_sections_changed",
            severity="info",
            target={
                "path": path,
                "sha256": sha256,
                "reference_sha256": baseline.image.sha256,
                "sections": [change.model_dump(mode="json") for change in changes],
            },
            destination=None,
            behaviour=None,
            first_seen=event.wall_time,
            evidence=[f"timeline#{index}"],
            source="static",
            confidence=1.0,
        )
