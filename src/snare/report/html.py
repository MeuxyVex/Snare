"""Render validated findings as a self-contained HTML report."""

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from jinja2 import Environment, PackageLoader, select_autoescape
from pydantic import JsonValue, ValidationError

from snare.acquisition.pe_inspections import pe_inspection_key
from snare.event_io import read_events, recorded_capture_index, select_referenced_events
from snare.file_correlation import recorded_file_digest
from snare.markers import read_markers
from snare.memory_ranges import recorded_memory_range
from snare.models import Event, Finding, Marker, Run, Severity
from snare.network.display_filter import capture_display_filter
from snare.network.endpoints import recorded_address, recorded_port
from snare.network.indicators import indicator_values
from snare.network.summary import reported_byte_count, reported_bytes_sent
from snare.network.suricata import ALERT_KIND
from snare.runs import load_findings, load_run

app = typer.Typer(help="Render saved findings as a standalone report.")
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
TEMPLATES = Environment(
    loader=PackageLoader("snare.report"),
    autoescape=select_autoescape(("html",)),
)
NETWORK_LABELS = {
    "outbound_ip": "Outbound destination IP",
    "dns_query": "DNS query",
    "dns_answer_ip": "DNS answer IP",
    "http_host": "HTTP host",
    "tls_server_name": "TLS server name",
    "ja3": "JA3",
    "ja4": "JA4",
    "suricata": "Suricata alert",
}
NETWORK_LIMIT = 20


@dataclass
class NetworkObservation:
    reference: str
    count: int = 0
    measured_flows: int = 0
    bytes_sent: int = 0
    first_measured: str | None = None


@dataclass
class NetworkGroup:
    rows: dict[str, NetworkObservation] = field(default_factory=dict)
    omitted: int = 0


@dataclass(frozen=True)
class NetworkFlow:
    reference: str
    observed_at: str
    originator: str | None
    responder: str | None
    protocol: str | None
    direction: str
    bytes_sent: int | None
    bytes_received: int | None

    @classmethod
    def from_event(cls, reference: str, event: Event) -> "NetworkFlow":
        data = event.data
        protocol = data.get("protocol")
        direction = data.get("direction")
        return cls(
            reference=reference,
            observed_at=event.wall_time.isoformat(),
            originator=_format_endpoint(data.get("source_ip"), data.get("source_port")),
            responder=_format_endpoint(
                data.get("destination_ip"), data.get("destination_port")
            ),
            protocol=protocol if isinstance(protocol, str) and protocol else None,
            direction=direction
            if isinstance(direction, str)
            and direction in ("outbound", "inbound", "internal")
            else "unknown",
            bytes_sent=reported_bytes_sent(event),
            bytes_received=reported_byte_count(data.get("bytes_received")),
        )


def _format_endpoint(address: JsonValue, port: JsonValue) -> str | None:
    ip = recorded_address(address)
    if ip is None:
        return None
    port = recorded_port(port)
    if port is not None:
        return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    return str(ip)


@dataclass
class NetworkFlows:
    rows: list[NetworkFlow] = field(default_factory=list)
    omitted: int = 0


def network_values(event: Event) -> Iterator[tuple[str, str]]:
    yield from indicator_values(event)
    if (event.source, event.kind) == ("network", ALERT_KIND):
        signature = event.data.get("signature")
        if isinstance(signature, str) and signature:
            gid = event.data.get("gid")
            sid = event.data.get("signature_id")
            yield "suricata", f"[{gid}:{sid}] {signature}" if gid and sid else signature


def observe_network(
    events: Iterable[Event],
    groups: defaultdict[str, NetworkGroup],
    evidence: dict[str, Event],
    flows: NetworkFlows,
) -> Iterator[Event]:
    for index, event in enumerate(events):
        if event.source == "network":
            reference = f"timeline#{index}"
            if event.kind == "network.flow":
                if len(flows.rows) < NETWORK_LIMIT:
                    flows.rows.append(NetworkFlow.from_event(reference, event))
                    evidence[reference] = event
                else:
                    flows.omitted += 1
            for kind, value in network_values(event):
                group = groups[kind]
                row = group.rows.get(value)
                if row is None:
                    if len(group.rows) == NETWORK_LIMIT:
                        group.omitted += 1
                        continue
                    row = group.rows[value] = NetworkObservation(reference)
                    evidence[reference] = event
                row.count += 1
                if kind == "outbound_ip":
                    size = reported_bytes_sent(event)
                    if size is not None:
                        row.measured_flows += 1
                        row.bytes_sent += size
                        if row.first_measured is None:
                            row.first_measured = reference
                            evidence[row.first_measured] = event
        yield event


def render_html(
    findings: list[Finding],
    run: Run | None = None,
    *,
    evidence: dict[str, Event] | None = None,
    network: dict[str, NetworkGroup] | None = None,
    network_flows: NetworkFlows | None = None,
    markers: tuple[Marker, ...] = (),
    show_dashboard_link: bool = False,
) -> str:
    groups: dict[Severity, dict[str, list[Finding]]] = {}
    for finding in sorted(findings, key=lambda item: (item.type, item.id)):
        groups.setdefault(finding.severity, {}).setdefault(finding.type, []).append(
            finding
        )
    return TEMPLATES.get_template("findings.html").render(
        count=len(findings),
        groups=[
            (severity, groups[severity])
            for severity in SEVERITIES
            if severity in groups
        ],
        run=run,
        evidence=evidence,
        network=[
            (kind, label, network[kind])
            for kind, label in NETWORK_LABELS.items()
            if network and kind in network
        ],
        network_limit=NETWORK_LIMIT,
        network_flows=network_flows,
        markers=markers,
        show_dashboard_link=show_dashboard_link,
        recorded_memory_range=recorded_memory_range,
        capture_display_filter=capture_display_filter,
        recorded_capture_index=recorded_capture_index,
        recorded_file_digest=recorded_file_digest,
        pe_inspection_key=pe_inspection_key,
    )


@app.command()
def render(
    findings: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    metadata: Annotated[
        Path | None,
        typer.Option(exists=True, dir_okay=False, help="Optional run metadata JSON."),
    ] = None,
    timeline: Annotated[
        Path | None,
        typer.Option(
            exists=True, dir_okay=False, help="Observed JSONL timeline for evidence."
        ),
    ] = None,
) -> None:
    """Print an HTML report from a findings JSON file."""
    try:
        page = render_report_files(findings, metadata, timeline)
    except (OSError, ValueError) as error:
        _report_failure(error)
    typer.echo(page)


@app.command("run")
def render_run(
    directory: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
) -> None:
    """Print an HTML report for a saved run directory."""
    try:
        page = render_saved_run(directory)
    except (OSError, ValueError) as error:
        _report_failure(error)
    typer.echo(page)


def _report_failure(error: Exception) -> NoReturn:
    prefix = (
        "Unable to read report input"
        if isinstance(error, OSError)
        else "Invalid report input"
    )
    typer.echo(f"{prefix}: {error}", err=True)
    raise typer.Exit(1) from error


def render_saved_run(directory: Path, *, show_dashboard_link: bool = False) -> str:
    return render_report_files(
        directory / "findings.json",
        directory / "metadata.json",
        directory / "timeline.jsonl",
        expected_run_id=directory.resolve().name,
        marker_file=directory / "markers.jsonl",
        show_dashboard_link=show_dashboard_link,
    )


def render_report_files(
    findings: Path,
    metadata: Path | None,
    timeline: Path | None,
    *,
    expected_run_id: str | None = None,
    marker_file: Path | None = None,
    show_dashboard_link: bool = False,
) -> str:
    current = findings
    try:
        entries = load_findings(findings)
        run = None
        if metadata is not None:
            current = metadata
            run = load_run(metadata, expected_id=expected_run_id)
        evidence = None
        network: defaultdict[str, NetworkGroup] = defaultdict(NetworkGroup)
        flows = NetworkFlows()
        if timeline is not None:
            network_evidence: dict[str, Event] = {}
            events = observe_network(
                read_events(timeline), network, network_evidence, flows
            )
            evidence = select_referenced_events(
                events, (ref for entry in entries for ref in entry.evidence)
            )
            evidence.update(network_evidence)
        markers = tuple(read_markers(marker_file)) if marker_file is not None else ()
    except ValidationError as error:
        diagnostics = []
        for issue in error.errors(include_input=False, include_url=False):
            field = ".".join(map(str, issue["loc"])) or "document"
            diagnostics.append(f"  {field}: {issue['msg']}")
        raise ValueError(f"{current}\n" + "\n".join(diagnostics)) from error
    return render_html(
        entries,
        run,
        evidence=evidence,
        network=network,
        network_flows=flows,
        markers=markers,
        show_dashboard_link=show_dashboard_link,
    )
