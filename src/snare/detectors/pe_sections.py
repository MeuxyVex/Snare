"""Compare recorded PE section observations from two offline sessions."""

from pydantic import ValidationError

from snare.acquisition.pe_inspections import pe_inspection_key, recorded_pe_image
from snare.models import Event, Finding
from snare.pe import PeImage, compare_pe

PeKey = tuple[str, str, int]


def _observation(event: Event) -> tuple[str, PeImage] | None:
    if (key := pe_inspection_key(event)) is None:
        return None
    try:
        inspection = recorded_pe_image(event)
    except ValidationError:
        return None
    return key[0][0], inspection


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
