"""Validate input for offline packet capture tools."""

from pathlib import Path

PCAP_HEADERS = {"a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a"}


def packet_capture(path: Path) -> Path:
    source = path.resolve(strict=True)
    if not source.is_file():
        raise ValueError("Expected a regular PCAP or PCAPNG file.")
    with source.open("rb") as stream:
        if stream.read(4).hex() not in PCAP_HEADERS:
            raise ValueError("The capture does not have a PCAP or PCAPNG header.")
    return source
