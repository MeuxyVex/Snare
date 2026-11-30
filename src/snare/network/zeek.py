"""Import already recorded Zeek connection and DNS telemetry."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Literal

import typer
from pydantic import BaseModel, Field, IPvAnyAddress, JsonValue, ValidationError

from snare.external import find_analysis_tool, run_tool
from snare.models import Event

EpochSeconds = Annotated[Decimal, Field(ge=0, le=253402300799, allow_inf_nan=False)]
Port = Annotated[int, Field(strict=True, ge=0, le=65535)]
ByteCount = Annotated[int, Field(strict=True, ge=0)]
LogType = Literal["conn", "dns"]
Address = IPv4Address | IPv6Address
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
NANOSECONDS = 1_000_000_000
PCAP_HEADERS = {"a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a"}
GuestIpOption = Annotated[
    list[str] | None, typer.Option(help="Guest address for classifying direction.")
]


class ZeekRecord(BaseModel):
    ts: EpochSeconds
    uid: str
    origin: IPvAnyAddress = Field(alias="id.orig_h")
    responder: IPvAnyAddress = Field(alias="id.resp_h")
    origin_port: Port | None = Field(default=None, alias="id.orig_p")
    responder_port: Port | None = Field(default=None, alias="id.resp_p")
    proto: str | None = None


class Connection(ZeekRecord):
    orig_bytes: ByteCount | None = None
    resp_bytes: ByteCount | None = None
    service: str | None = None


class Dns(ZeekRecord):
    query: str | None = None
    qtype_name: str | None = None
    rcode_name: str | None = None
    answers: list[str] | None = None


def _read_log(path: Path, kind: LogType) -> list[tuple[int, ZeekRecord]]:
    model = Connection if kind == "conn" else Dns
    rows: list[tuple[int, ZeekRecord]] = []
    with path.open("rb") as stream:
        for line_number, line in enumerate(stream, 1):
            try:
                row = model.model_validate(json.loads(line, parse_float=Decimal))
            except ValidationError as error:
                issue = error.errors(include_input=False, include_url=False)[0]
                field = ".".join(map(str, issue["loc"])) or "document"
                raise ValueError(
                    f"{path}:{line_number}: {field}: {issue['msg']}"
                ) from error
            except (UnicodeError, ValueError) as error:
                raise ValueError(
                    f"{path}:{line_number}: invalid JSON log row"
                ) from error
            rows.append((int(row.ts * NANOSECONDS), row))
    return rows


def _event(stamp: int, origin: int, row: ZeekRecord, guest_ips: set[Address]) -> Event:
    start_local = row.origin in guest_ips
    end_local = row.responder in guest_ips
    direction = "unknown"
    if start_local and not end_local:
        direction = "outbound"
    elif end_local and not start_local:
        direction = "inbound"
    elif start_local and end_local:
        direction = "internal"

    data: dict[str, JsonValue] = {
        "uid": row.uid,
        "source_ip": str(row.origin),
        "destination_ip": str(row.responder),
        "source_port": row.origin_port,
        "destination_port": row.responder_port,
        "protocol": row.proto,
        "direction": direction,
    }
    if isinstance(row, Connection):
        kind = "network.flow"
        data.update(
            bytes_sent=row.orig_bytes,
            bytes_received=row.resp_bytes,
            service=row.service,
        )
    else:
        assert isinstance(row, Dns)
        kind = "network.dns"
        answers: list[JsonValue] | None = (
            list(row.answers) if row.answers is not None else None
        )
        data.update(
            query=row.query,
            query_type=row.qtype_name,
            response_code=row.rcode_name,
            answers=answers,
        )
    return Event(
        t_ns=stamp - origin,
        wall_time=EPOCH + timedelta(microseconds=stamp // 1000),
        source="network",
        kind=kind,
        data={key: value for key, value in data.items() if value is not None},
    )


def _normalized(
    conn: Path | None, dns: Path | None, guest_ips: set[Address]
) -> Iterator[Event]:
    rows = _read_log(conn, "conn") if conn is not None else []
    if dns is not None:
        rows.extend(_read_log(dns, "dns"))
    rows.sort(key=lambda item: item[0])
    if rows:
        origin = rows[0][0]
        for stamp, row in rows:
            yield _event(stamp, origin, row, guest_ips)


def import_zeek(
    conn: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    dns: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    guest_ip: GuestIpOption = None,
) -> None:
    """Convert JSON conn.log and dns.log files into an Event JSONL timeline."""
    if conn is None and dns is None:
        raise typer.BadParameter("Pass --conn, --dns, or both.")
    try:
        guest_ips = {ip_address(address) for address in guest_ip or []}
        events = list(_normalized(conn, dns, guest_ips))
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to import Zeek logs: {error}", err=True)
        raise typer.Exit(1) from error
    for event in events:
        typer.echo(event.model_dump_json())


def import_pcap(
    capture: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    guest_ip: GuestIpOption = None,
    config: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    timeout: Annotated[int, typer.Option(min=1, max=3600)] = 120,
) -> None:
    """Run Zeek on a saved PCAP file and print its normalized timeline."""
    try:
        guest_ips = {ip_address(address) for address in guest_ip or []}
        source = capture.resolve(strict=True)
        if not source.is_file():
            raise ValueError("Expected a regular PCAP or PCAPNG file.")
        with source.open("rb") as stream:
            if stream.read(4).hex() not in PCAP_HEADERS:
                raise ValueError("The capture does not have a PCAP or PCAPNG header.")
        zeek = find_analysis_tool("zeek", config)
        with TemporaryDirectory(prefix="snare-zeek-") as temp:
            directory = Path(temp)
            run_tool(
                [zeek, "-r", str(source), "LogAscii::use_json=T"],
                label="Zeek",
                timeout=timeout,
                directory=directory,
            )
            conn, dns = directory / "conn.log", directory / "dns.log"
            events = list(
                _normalized(
                    conn if conn.is_file() else None,
                    dns if dns.is_file() else None,
                    guest_ips,
                )
            )
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to import packet capture: {error}", err=True)
        raise typer.Exit(1) from error
    for event in events:
        typer.echo(event.model_dump_json())
