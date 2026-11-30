"""Convert selected normalized observations into defensive findings."""

from ipaddress import ip_address

from pydantic import JsonValue

from snare.models import Event, Finding

UPLOAD_THRESHOLD_BYTES = 1024 * 1024


def _positive_int(value: JsonValue) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def classify(index: int, event: Event) -> Finding | None:
    """Describe the recorded observation without inferring malicious intent."""
    data = event.data
    target: dict[str, JsonValue]
    destination: dict[str, JsonValue] | None = None

    match event.source, event.kind:
        case "process", "process.handle_open":
            actor = _positive_int(data.get("source_pid"))
            pid = _positive_int(data.get("target_pid"))
            access = data.get("access")
            if (
                actor is None
                or pid is None
                or actor == pid
                or not isinstance(access, list)
            ):
                return None
            if "vm_read" not in access and "vm_write" not in access:
                return None
            finding_type, detector = "access.cross_process", "diff"
            target = {"pid": pid}
            destination = {"pid": actor}
        case "memory", "memory.image_integrity":
            pid = _positive_int(data.get("pid"))
            module = data.get("module")
            if pid is None or not isinstance(module, str) or not module.strip():
                return None
            if data.get("changed") is not True:
                return None
            finding_type, detector = "memory.image_changed", "integrity"
            target = {"pid": pid, "module": module}
        case "network", "network.flow":
            sent = _positive_int(data.get("bytes_sent"))
            address = data.get("destination_ip")
            if (
                data.get("direction") != "outbound"
                or sent is None
                or sent <= UPLOAD_THRESHOLD_BYTES
                or not isinstance(address, str)
            ):
                return None
            try:
                ip_address(address)
            except ValueError:
                return None
            finding_type, detector = "network.suspicious_upload", "network"
            target = {"destination_ip": address}
        case _:
            return None

    return Finding(
        id=f"offline-{index:06d}",
        type=finding_type,
        severity="medium",
        target=target,
        destination=destination,
        behaviour=None,
        first_seen=event.wall_time,
        evidence=[f"timeline#{index}"],
        source=detector,
        confidence=1.0,
    )
