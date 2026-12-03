"""Convert selected normalized observations into defensive findings."""

from pydantic import JsonValue

from snare.acquisition.file_hashes import file_hash_key
from snare.detectors.inventory import inventory_key, version_key
from snare.detectors.regions import private_executable_key
from snare.models import Event, Finding, Severity
from snare.network.summary import outbound_destination
from snare.network.suricata import ALERT_KIND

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


def suricata_key(event: Event) -> tuple[JsonValue, ...] | None:
    if (event.source, event.kind) != ("network", ALERT_KIND):
        return None
    gid = _positive_int(event.data.get("gid"))
    signature_id = _positive_int(event.data.get("signature_id"))
    if gid is None or signature_id is None:
        return None
    return (
        gid,
        signature_id,
        event.data.get("source_ip"),
        event.data.get("destination_ip"),
        event.data.get("destination_port"),
        event.data.get("protocol"),
    )


def classify(index: int, event: Event) -> Finding | None:
    """Describe the recorded observation without inferring malicious intent."""
    data = event.data
    target: dict[str, JsonValue]
    destination: dict[str, JsonValue] | None = None
    severity: Severity = "medium"

    match event.source, event.kind:
        case "analyst", "file.hash_snapshot":
            if file_hash_key(event) is None:
                return None
            finding_type, detector, severity = "file.hash_changed", "inventory", "info"
            target = {
                key: data[key]
                for key in ("path", "sha256", "size_bytes")
                if key in data
            }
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
        case "kernel", "kernel.module_snapshot":
            if inventory_key(event) is None:
                return None
            finding_type, detector, severity = "kernel.module_new", "inventory", "info"
            target = {
                key: data[key] for key in ("module", "path", "size") if key in data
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
        case "memory", "memory.vad_snapshot":
            if private_executable_key(event) is None:
                return None
            finding_type, detector, severity = (
                "memory.private_executable",
                "vad",
                "info",
            )
            target = {
                key: data[key]
                for key in ("pid", "image", "start", "end", "size", "protection")
                if key in data
            }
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
        case "network", "network.suricata_alert":
            if suricata_key(event) is None:
                return None
            finding_type, detector, severity = ALERT_KIND, "suricata", "info"
            target = {
                key: data[key]
                for key in (
                    "gid",
                    "signature_id",
                    "signature",
                    "category",
                    "severity",
                    "source_ip",
                    "destination_ip",
                    "destination_port",
                    "protocol",
                )
                if key in data
            }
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
