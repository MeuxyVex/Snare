"""Normalize Suricata alerts and TLS observations from EVE and packet captures."""

import json
from collections.abc import Iterator
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated

import typer
from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    IPvAnyAddress,
    JsonValue,
    ValidationError,
)

from snare.event_io import rebase_wall_time
from snare.external import find_analysis_tool, run_tool
from snare.models import Event, NonEmptyStr
from snare.network.endpoints import Address, GuestIpOption, Port, direction
from snare.network.pcap import packet_capture

ALERT_KIND = "network.suricata_alert"
PositiveInt = Annotated[int, Field(strict=True, gt=0)]
Ja3 = Annotated[str, Field(pattern=r"^[A-Fa-f0-9]{32}$")]
Ja4 = Annotated[
    str, Field(pattern=r"^[A-Za-z0-9]{10}_[A-Fa-f0-9]{12}_[A-Fa-f0-9]{12}$")
]


class EveEntry(BaseModel):
    event_type: NonEmptyStr


class Signature(BaseModel):
    gid: PositiveInt
    signature_id: PositiveInt
    signature: NonEmptyStr
    rev: Annotated[int, Field(strict=True, ge=0)] | None = None
    category: str | None = None
    severity: PositiveInt | None = None
    action: str | None = None


class EveFlowEntry(EveEntry):
    timestamp: Annotated[AwareDatetime, Field(strict=True)]
    src_ip: IPvAnyAddress | None = None
    src_port: Port | None = None
    dest_ip: IPvAnyAddress | None = None
    dest_port: Port | None = None
    proto: str | None = None
    community_id: str | None = None
    pcap_cnt: PositiveInt | None = None

    def event(self, kind: str, data: dict[str, JsonValue]) -> Event:
        data.update(
            {
                "source_ip": str(self.src_ip) if self.src_ip is not None else None,
                "source_port": self.src_port,
                "destination_ip": str(self.dest_ip)
                if self.dest_ip is not None
                else None,
                "destination_port": self.dest_port,
                "protocol": self.proto.casefold() if self.proto else None,
                "community_id": self.community_id,
                "packet_number": self.pcap_cnt,
            }
        )
        return Event(
            t_ns=0,
            wall_time=self.timestamp,
            source="network",
            kind=kind,
            data={key: value for key, value in data.items() if value is not None},
        )


class EveAlert(EveFlowEntry):
    alert: Signature

    def to_event(self) -> Event:
        return self.event(ALERT_KIND, self.alert.model_dump(exclude_none=True))


class Ja3Fingerprint(BaseModel):
    hash: Ja3


class TlsMetadata(BaseModel):
    sni: str | None = None
    version: str | None = None
    session_resumed: Annotated[bool, Field(strict=True)] | None = None
    ja3: Ja3Fingerprint | None = None
    ja3s: Ja3Fingerprint | None = None
    ja4: Ja4 | None = None


class EveTls(EveFlowEntry):
    src_ip: IPvAnyAddress
    dest_ip: IPvAnyAddress
    tls: TlsMetadata

    def to_event(self, guest_ips: set[Address]) -> Event:
        return self.event(
            "network.tls",
            {
                "collector": "suricata",
                "direction": direction(self.src_ip, self.dest_ip, guest_ips),
                "server_name": self.tls.sni,
                "version": self.tls.version,
                "resumed": self.tls.session_resumed,
                "ja3": self.tls.ja3.hash.lower() if self.tls.ja3 is not None else None,
                "ja3s": self.tls.ja3s.hash.lower()
                if self.tls.ja3s is not None
                else None,
                "ja4": self.tls.ja4.lower() if self.tls.ja4 is not None else None,
            },
        )


def eve_events(path: Path, guest_ips: set[Address] | None = None) -> Iterator[Event]:
    """Read alerts and TLS rows, validating the envelope of every EVE record."""
    addresses = guest_ips if guest_ips is not None else set()
    with path.open("rb") as stream:
        for number, line in enumerate(stream, 1):
            try:
                entry = EveEntry.model_validate(json.loads(line))
                if entry.event_type == "alert":
                    yield EveAlert.model_validate_json(line).to_event()
                elif entry.event_type == "tls":
                    yield EveTls.model_validate_json(line).to_event(addresses)
            except ValidationError as error:
                issue = error.errors(include_input=False, include_url=False)[0]
                field = ".".join(map(str, issue["loc"])) or "document"
                raise ValueError(f"{path}:{number}: {field}: {issue['msg']}") from error
            except (UnicodeError, ValueError) as error:
                raise ValueError(f"{path}:{number}: invalid JSON log row") from error


def alert_packet_filter(event: Event) -> str | None:
    """Point Wireshark at the alert's frame in the original capture."""
    if event.source != "network" or event.kind != ALERT_KIND:
        return None
    number = event.data.get("packet_number")
    if (
        not isinstance(number, int)
        or isinstance(number, bool)
        or not 0 < number < 2**32
    ):
        return None
    return f"frame.number == {number}"


def import_suricata(
    eve: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    guest_ip: GuestIpOption = None,
) -> None:
    """Convert alerts and TLS observations from Suricata EVE into Event JSONL."""
    try:
        addresses = {ip_address(address) for address in guest_ip or ()}
        events = list(rebase_wall_time(eve_events(eve, addresses)))
    except (OSError, OverflowError, ValueError) as error:
        typer.echo(f"Unable to import Suricata EVE: {error}", err=True)
        raise typer.Exit(1) from error
    for event in events:
        typer.echo(event.model_dump_json())


def suricata_pcap_events(
    capture: Path,
    *,
    engine_config: Path,
    rules: Path,
    config: Path | None,
    timeout: int,
    guest_ips: set[Address] | None = None,
) -> list[Event]:
    """Replay one capture and normalize its Suricata alerts and TLS observations."""
    source = packet_capture(capture)
    executable = find_analysis_tool("suricata", config)
    with TemporaryDirectory(prefix="snare-suricata-") as temp:
        directory = Path(temp)
        run_tool(
            [
                executable,
                "-r",
                str(source),
                "-c",
                str(engine_config.resolve(strict=True)),
                "-S",
                str(rules.resolve(strict=True)),
                "-l",
                str(directory),
                "--init-errors-fatal",
            ],
            label="Suricata",
            timeout=timeout,
            directory=directory,
        )
        eve = directory / "eve.json"
        if not eve.is_file() or eve.is_symlink():
            raise ValueError(
                "Suricata did not write a regular eve.json in its log directory."
            )
        return list(rebase_wall_time(eve_events(eve, guest_ips)))


def inspect_suricata_pcap(
    capture: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    engine_config: Annotated[Path, typer.Option(exists=True, dir_okay=False)],
    rules: Annotated[Path, typer.Option(exists=True, dir_okay=False)],
    config: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    timeout: Annotated[int, typer.Option(min=1, max=3600)] = 120,
    guest_ip: GuestIpOption = None,
) -> None:
    """Run Suricata on a saved capture and print normalized alerts and TLS events."""
    try:
        events = suricata_pcap_events(
            capture,
            engine_config=engine_config,
            rules=rules,
            config=config,
            timeout=timeout,
            guest_ips={ip_address(address) for address in guest_ip or ()},
        )
    except (OSError, OverflowError, ValueError) as error:
        typer.echo(f"Unable to inspect packet capture with Suricata: {error}", err=True)
        raise typer.Exit(1) from error
    for event in events:
        typer.echo(event.model_dump_json())
