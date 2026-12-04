"""Locate recorded network evidence in Wireshark."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address

from pydantic import JsonValue

from snare.models import Event
from snare.network.suricata import alert_packet_filter


@dataclass(frozen=True)
class DisplayFilter:
    label: str
    expression: str


def _endpoint(
    address: JsonValue, port: JsonValue
) -> tuple[IPv4Address | IPv6Address, int] | None:
    if (
        not isinstance(address, str)
        or "%" in address
        or not isinstance(port, int)
        or isinstance(port, bool)
        or not 0 <= port <= 65535
    ):
        return None
    try:
        return ip_address(address), port
    except ValueError:
        return None


def capture_display_filter(event: Event) -> DisplayFilter | None:
    if event.source != "network":
        return None
    if exact := alert_packet_filter(event):
        return DisplayFilter("Wireshark filter for the original capture", exact)

    protocol = event.data.get("protocol")
    if protocol not in ("tcp", "udp"):
        return None
    source = _endpoint(event.data.get("source_ip"), event.data.get("source_port"))
    destination = _endpoint(
        event.data.get("destination_ip"), event.data.get("destination_port")
    )
    if source is None or destination is None:
        return None
    src_ip, src_port = source
    dst_ip, dst_port = destination
    if src_ip.version != dst_ip.version:
        return None
    field = "ip" if src_ip.version == 4 else "ipv6"
    forward = (
        f"({field}.src == {src_ip} and {field}.dst == {dst_ip}"
        f" and {protocol}.srcport == {src_port} and {protocol}.dstport == {dst_port})"
    )
    reverse = (
        f"({field}.src == {dst_ip} and {field}.dst == {src_ip}"
        f" and {protocol}.srcport == {dst_port} and {protocol}.dstport == {src_port})"
    )
    return DisplayFilter("Wireshark conversation filter", f"{forward} or {reverse}")
