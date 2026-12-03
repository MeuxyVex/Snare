"""Identify additional private executable ranges in recorded VAD inventories."""

from snare.models import Event

EXECUTABLE_PROTECTIONS = {
    "PAGE_EXECUTE",
    "PAGE_EXECUTE_READ",
    "PAGE_EXECUTE_READWRITE",
    "PAGE_EXECUTE_WRITECOPY",
}


def vad_image(event: Event) -> str | None:
    """Find the process image associated with a VAD row with usable metadata."""
    if (event.source, event.kind) != ("memory", "memory.vad_snapshot"):
        return None
    image = event.data.get("image")
    protection = event.data.get("protection")
    private = event.data.get("private")
    if (
        isinstance(image, str)
        and image.strip()
        and isinstance(protection, str)
        and protection.startswith("PAGE_")
        and isinstance(private, bool)
    ):
        return image.casefold()
    return None


def private_executable_key(event: Event) -> tuple[str, str, int] | None:
    image = vad_image(event)
    if image is None or event.data.get("private") is not True:
        return None
    protection = event.data["protection"]
    size = event.data.get("size")
    assert isinstance(protection, str)
    base_protection = protection.split("|", 1)[0].strip()
    if (
        base_protection not in EXECUTABLE_PROTECTIONS
        or not isinstance(size, int)
        or isinstance(size, bool)
        or size <= 0
    ):
        return None
    return image, base_protection, size
