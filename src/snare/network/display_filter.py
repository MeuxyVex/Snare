"""Locate recorded network evidence in Wireshark."""

from dataclasses import dataclass

from snare.models import Event
from snare.network.endpoints import recorded_address, recorded_port
from snare.network.suricata import alert_packet_filter


@dataclass(frozen=True)
class DisplayFilter:
    label: str
    expression: str


def capture_display_filter(event: Event) -> DisplayFilter | None:
    if event.source != "network":
        return None
    if exact := alert_packet_filter(event):
        return DisplayFilter("Wireshark filter for the original capture", exact)

    protocol = event.data.get("protocol")
    if protocol not in ("tcp", "udp"):
        return None
    src_ip = recorded_address(event.data.get("source_ip"))
    dst_ip = recorded_address(event.data.get("destination_ip"))
    src_port = recorded_port(event.data.get("source_port"))
    dst_port = recorded_port(event.data.get("destination_port"))
    if (
        src_ip is None
        or dst_ip is None
        or src_port is None
        or dst_port is None
        or src_ip.version != dst_ip.version
    ):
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
