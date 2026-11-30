"""Convert selected normalized observations into defensive findings."""

from pydantic import JsonValue

from snare.detectors.inventory import inventory_key, version_key
from snare.models import Event, Finding, Severity
from snare.network.summary import outbound_destination

UPLOAD_THRESHOLD_BYTES = 1024 * 1024


def _positive_int(value: JsonValue) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def upload_key(event: Event) -> tuple[str, int | None, str | None] | None:
    destination = outbound_destination(event)
    sent = _positive_int(event.data.get("bytes_sent"))
    if destination is None or sent is None or sent <= UPLOAD_THRESHOLD_BYTES:
        return None
    port = _positive_int(event.data.get("destination_port"))
    protocol = event.data.get("protocol")
    return (
        destination,
        port if port is not None and port <= 65535 else None,
        (protocol.strip().casefold() or None) if isinstance(protocol, str) else None,
    )


def classify(index: int, event: Event) -> Finding | None:
    """Describe the recorded observation without inferring malicious intent."""
    data = event.data
    target: dict[str, JsonValue]
    destination: dict[str, JsonValue] | None = None
    severity: Severity = "medium"

    match event.source, event.kind:
        case "memory", "memory.module_version":
            if version_key(event) is None:
                return None
            finding_type, detector, severity = "module.version_new", "inventory", "info"
            target = {
                key: data[key]
                for key in ("image", "pid", "module", "scope", "version")
                if key in data
            }
        case ("process", "process.snapshot") | ("memory", "memory.module_snapshot"):
            if inventory_key(event) is None:
                return None
            finding_type = "process.new" if event.source == "process" else "module.new"
            detector, severity = "inventory", "info"
            target = {
                key: data[key]
                for key in ("image", "pid", "module", "path", "size")
                if key in data
            }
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
            candidate = upload_key(event)
            if candidate is None:
                return None
            address, port, protocol = candidate
            finding_type, detector = "network.suspicious_upload", "network"
            target = {"destination_ip": address}
            if port is not None:
                target["destination_port"] = port
            if protocol is not None:
                target["protocol"] = protocol
        case _:
            return None

    return Finding(
        id=f"offline-{index:06d}",
        type=finding_type,
        severity=severity,
        target=target,
        destination=destination,
        behaviour=None,
        first_seen=event.wall_time,
        evidence=[f"timeline#{index}"],
        source=detector,
        confidence=1.0,
    )
