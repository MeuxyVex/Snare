"""Shared endpoint fields for recorded network observations."""

from ipaddress import IPv4Address, IPv6Address
from typing import Annotated

import typer
from pydantic import Field

Address = IPv4Address | IPv6Address
Port = Annotated[int, Field(strict=True, ge=0, le=65535)]
GuestIpOption = Annotated[
    list[str] | None, typer.Option(help="Guest address for classifying direction.")
]


def direction(origin: Address, responder: Address, guest_ips: set[Address]) -> str:
    if origin in guest_ips:
        return "internal" if responder in guest_ips else "outbound"
    return "inbound" if responder in guest_ips else "unknown"
