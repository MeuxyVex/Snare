"""Shared endpoint fields for recorded network observations."""

from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Annotated

import typer
from pydantic import Field, JsonValue

Address = IPv4Address | IPv6Address
Port = Annotated[int, Field(strict=True, ge=0, le=65535)]
GuestIpOption = Annotated[
    list[str] | None, typer.Option(help="Guest address for classifying direction.")
]


def recorded_address(value: JsonValue) -> Address | None:
    if isinstance(value, str) and "%" not in value:
        try:
            return ip_address(value)
        except ValueError:
            pass
    return None


def recorded_port(value: JsonValue) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535:
        return value
    return None


def direction(origin: Address, responder: Address, guest_ips: set[Address]) -> str:
    if origin in guest_ips:
        return "internal" if responder in guest_ips else "outbound"
    return "inbound" if responder in guest_ips else "unknown"
