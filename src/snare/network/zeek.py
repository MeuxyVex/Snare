"""Import recorded Zeek connection, DNS, HTTP, and TLS telemetry."""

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
from snare.network.pcap import packet_capture

EpochSeconds = Annotated[Decimal, Field(ge=0, le=253402300799, allow_inf_nan=False)]
Port = Annotated[int, Field(strict=True, ge=0, le=65535)]
ByteCount = Annotated[int, Field(strict=True, ge=0)]
LogType = Literal["conn", "dns", "ssl", "http"]
Address = IPv4Address | IPv6Address
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
NANOSECONDS = 1_000_000_000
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
    community_id: str | None = None


class Connection(ZeekRecord):
    orig_bytes: ByteCount | None = None
    resp_bytes: ByteCount | None = None
    service: str | None = None


class Dns(ZeekRecord):
    query: str | None = None
    qtype_name: str | None = None
    rcode_name: str | None = None
    answers: list[str] | None = None


class Tls(ZeekRecord):
    version: str | None = None
    cipher: str | None = None
    server_name: str | None = None
    next_protocol: str | None = None
    established: Annotated[bool, Field(strict=True)] | None = None
    resumed: Annotated[bool, Field(strict=True)] | None = None
    ja3: str | None = None
    ja3s: str | None = None
    ja4: str | None = None
    ja4s: str | None = None


class Http(ZeekRecord):
    host: str | None = None
    method: str | None = None
    status_code: ByteCount | None = None
    trans_depth: ByteCount | None = None
    request_body_len: ByteCount | None = None
    response_body_len: ByteCount | None = None
    version: str | None = None


LOG_MODELS: dict[LogType, type[ZeekRecord]] = {
    "conn": Connection,
    "dns": Dns,
    "ssl": Tls,
    "http": Http,
}


def _read_log(path: Path, kind: LogType) -> list[tuple[int, ZeekRecord]]:
    model = LOG_MODELS[kind]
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
        "community_id": row.community_id,
        "direction": direction,
    }
    if isinstance(row, Connection):
        kind = "network.flow"
        data.update(
            bytes_sent=row.orig_bytes,
            bytes_received=row.resp_bytes,
            service=row.service,
        )
    elif isinstance(row, Dns):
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
    elif isinstance(row, Tls):
        kind = "network.tls"
        data.update(
            version=row.version,
            cipher=row.cipher,
            server_name=row.server_name,
            alpn=row.next_protocol,
            established=row.established,
            resumed=row.resumed,
            ja3=row.ja3,
            ja3s=row.ja3s,
            ja4=row.ja4,
            ja4s=row.ja4s,
        )
    else:
        assert isinstance(row, Http)
        kind = "network.http"
        data.update(
            host=row.host,
            method=row.method,
            status_code=row.status_code,
            transaction_depth=row.trans_depth,
            request_body_bytes=row.request_body_len,
            response_body_bytes=row.response_body_len,
            version=row.version,
        )
    return Event(
        t_ns=stamp - origin,
        wall_time=EPOCH + timedelta(microseconds=stamp // 1000),
        source="network",
        kind=kind,
        data={key: value for key, value in data.items() if value is not None},
    )


def zeek_events(
    conn: Path | None,
    dns: Path | None,
    guest_ips: set[Address],
    *,
    ssl: Path | None = None,
    http: Path | None = None,
) -> Iterator[Event]:
    logs: dict[LogType, Path | None] = {
        "conn": conn,
        "dns": dns,
        "ssl": ssl,
        "http": http,
    }
    rows: list[tuple[int, ZeekRecord]] = []
    for kind, path in logs.items():
        if path is not None:
            rows.extend(_read_log(path, kind))
    rows.sort(key=lambda item: item[0])
    if rows:
        origin = rows[0][0]
        for stamp, row in rows:
            yield _event(stamp, origin, row, guest_ips)


def import_zeek(
    conn: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    dns: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    guest_ip: GuestIpOption = None,
    ssl: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    http: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
) -> None:
    """Convert JSON Zeek connection, DNS, TLS, and HTTP logs into Event JSONL."""
    if all(path is None for path in (conn, dns, ssl, http)):
        raise typer.BadParameter(
            "Pass at least one of --conn, --dns, --ssl, or --http."
        )
    try:
        guest_ips = {ip_address(address) for address in guest_ip or []}
        events = list(zeek_events(conn, dns, guest_ips, ssl=ssl, http=http))
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to import Zeek logs: {error}", err=True)
        raise typer.Exit(1) from error
    for event in events:
        typer.echo(event.model_dump_json())


def pcap_events(
    capture: Path,
    guest_ips: set[Address],
    *,
    config: Path | None,
    timeout: int,
    community_id: bool = False,
) -> list[Event]:
    """Replay a saved capture and normalize the resulting Zeek logs."""
    source = packet_capture(capture)
    zeek = find_analysis_tool("zeek", config)
    with TemporaryDirectory(prefix="snare-zeek-") as temp:
        directory = Path(temp)
        command = [zeek, "-r", str(source), "LogAscii::use_json=T"]
        if community_id:
            command.append("policy/protocols/conn/community-id-logging")
        run_tool(command, label="Zeek", timeout=timeout, directory=directory)
        conn, dns = directory / "conn.log", directory / "dns.log"
        ssl, http = directory / "ssl.log", directory / "http.log"
        return list(
            zeek_events(
                conn if conn.is_file() else None,
                dns if dns.is_file() else None,
                guest_ips,
                ssl=ssl if ssl.is_file() else None,
                http=http if http.is_file() else None,
            )
        )


def import_pcap(
    capture: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    guest_ip: GuestIpOption = None,
    config: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    timeout: Annotated[int, typer.Option(min=1, max=3600)] = 120,
    community_id: Annotated[
        bool,
        typer.Option(help="Enable Zeek Community ID logging with the default seed."),
    ] = False,
) -> None:
    """Run Zeek on a saved PCAP file and print its normalized timeline."""
    try:
        guest_ips = {ip_address(address) for address in guest_ip or []}
        events = pcap_events(
            capture,
            guest_ips,
            config=config,
            timeout=timeout,
            community_id=community_id,
        )
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to import packet capture: {error}", err=True)
        raise typer.Exit(1) from error
    for event in events:
        typer.echo(event.model_dump_json())
