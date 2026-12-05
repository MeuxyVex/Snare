from datetime import UTC, datetime

import pytest
from pydantic import JsonValue

from snare.models import Event
from snare.network.display_filter import capture_display_filter


def _event(kind: str = "network.flow", **overrides: JsonValue) -> Event:
    return Event(
        source="network",
        kind=kind,
        t_ns=0,
        wall_time=datetime(2026, 12, 4, tzinfo=UTC),
        data={
            "source_ip": "2001:0db8::10",
            "destination_ip": "2001:db8::20",
            "source_port": 53000,
            "destination_port": 53,
            "protocol": "udp",
            **overrides,
        },
    )


def test_ipv6_filter_preserves_address_and_port_pairs_in_both_directions() -> None:
    result = capture_display_filter(_event("network.dns"))
    assert result is not None
    assert result.expression == (
        "(ipv6.src == 2001:db8::10 and ipv6.dst == 2001:db8::20"
        " and udp.srcport == 53000 and udp.dstport == 53) or "
        "(ipv6.src == 2001:db8::20 and ipv6.dst == 2001:db8::10"
        " and udp.srcport == 53 and udp.dstport == 53000)"
    )


@pytest.mark.parametrize(
    "override",
    [
        {"source_ip": "192.0.2.10"},
        {"source_ip": "fe80::1%ethernet"},
        {"destination_ip": "2001:db8::20 or udp"},
        {"source_port": "53000"},
        {"source_port": True},
        {"destination_port": None},
        {"destination_port": 65536},
        {"protocol": "icmp"},
    ],
)
def test_filter_requires_a_valid_complete_tuple(override: dict[str, JsonValue]) -> None:
    assert capture_display_filter(_event("network.flow", **override)) is None


def test_alert_frame_has_priority_over_conversation_filter() -> None:
    exact = capture_display_filter(_event("network.suricata_alert", packet_number=42))
    assert exact is not None
    assert exact.expression == "frame.number == 42"
    fallback = capture_display_filter(_event("network.suricata_alert"))
    assert fallback is not None
    assert fallback == capture_display_filter(_event())
