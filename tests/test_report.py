import json
from datetime import UTC, datetime
from pathlib import Path

from pydantic import JsonValue
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

FIXTURE = (
    Path(__file__).parent / "fixtures" / "detectors" / "v1" / "expected-findings.json"
)
RUNNER = CliRunner()


def test_offline_report_includes_synthetic_findings_and_evidence() -> None:
    result = RUNNER.invoke(app, ["report", "render", str(FIXTURE)])
    assert result.exit_code == 0, result.output
    page = result.stdout
    assert "<!doctype html>" in page
    assert '<meta http-equiv="Content-Security-Policy"' in page
    assert "default-src 'none'; style-src 'unsafe-inline'" in page
    assert "3 findings" in page
    assert 'class="medium">Medium</h2>' in page
    assert "<script" not in page
    assert "https://" not in page
    for finding in json.loads(FIXTURE.read_bytes()):
        assert f"<h3>{finding['type']}</h3>" in page
        assert f"<code>{finding['id']}</code>" in page
        assert f"<code>{finding['evidence'][0]}</code>" in page


def test_report_displays_metadata_and_escapes_untrusted_text(tmp_path: Path) -> None:
    metadata = tmp_path / "metadata.json"
    metadata.write_text(
        json.dumps(
            {
                "run_id": "20261130-120000-baseline-a1b2c3d4",
                "profile": "<img src=x onerror=alert(1)>",
                "mode": "baseline",
                "network": "cut",
                "started_at": "2026-11-30T12:00:00Z",
                "snare_version": "0.1.0",
            }
        ),
        encoding="utf-8",
    )
    result = RUNNER.invoke(
        app, ["report", "render", str(FIXTURE), "--metadata", str(metadata)]
    )
    assert result.exit_code == 0, result.output
    assert "20261130-120000-baseline-a1b2c3d4" in result.stdout
    assert "&lt;img src=x onerror=alert(1)&gt;" in result.stdout
    assert "<img" not in result.stdout


def test_report_rejects_invalid_findings_without_partial_output(tmp_path: Path) -> None:
    invalid = tmp_path / "findings.json"
    invalid.write_text("[{}]", encoding="utf-8")
    result = RUNNER.invoke(app, ["report", "render", str(invalid)])

    assert result.exit_code == 1
    assert not result.stdout
    assert "0.id:" in result.stderr


def test_report_links_available_evidence_and_marks_missing_events(
    tmp_path: Path,
) -> None:
    timeline = tmp_path / "observed.jsonl"
    first_three = (
        (FIXTURE.parent / "observed.jsonl").read_text(encoding="utf-8").splitlines()[:3]
    )
    third = json.loads(first_three[2])
    third["data"]["note"] = "<script>alert(1)</script>"
    first_three[2] = json.dumps(third)
    timeline.write_text("\n".join(first_three), encoding="utf-8")

    result = RUNNER.invoke(
        app, ["report", "render", str(FIXTURE), "--timeline", str(timeline)]
    )

    assert result.exit_code == 0, result.output
    assert 'href="#timeline-2"' in result.stdout
    assert '<article id="timeline-2">' in result.stdout
    assert "process.handle_open" in result.stdout
    assert "<script" not in result.stdout
    assert r"\u003cscript\u003e" in result.stdout
    assert result.stdout.count("Event unavailable") == 2
    assert 'href="#timeline-3"' not in result.stdout


def test_report_rejects_invalid_timeline_without_partial_output(tmp_path: Path) -> None:
    timeline = tmp_path / "bad.jsonl"
    timeline.write_text("not JSON", encoding="utf-8")
    result = RUNNER.invoke(
        app, ["report", "render", str(FIXTURE), "--timeline", str(timeline)]
    )

    assert result.exit_code == 1
    assert not result.stdout
    assert f"{timeline}:1:" in result.stderr


def test_report_lists_flows_with_counts_filters_and_original_indices(
    tmp_path: Path,
) -> None:
    findings = tmp_path / "findings.json"
    findings.write_text("[]", encoding="utf-8")
    timestamp = datetime(2026, 11, 30, 12, tzinfo=UTC)

    def flow(index: int, data: dict[str, JsonValue]) -> Event:
        return Event(
            t_ns=index,
            wall_time=timestamp,
            source="network",
            kind="network.flow",
            data=data,
        )

    marker = Event(
        t_ns=0, wall_time=timestamp, source="analyst", kind="marker.note", data={}
    )
    events = [
        marker,
        flow(
            1,
            {
                "direction": "inbound",
                "protocol": "udp",
                "source_ip": "2001:db8::20",
                "source_port": 53,
                "destination_ip": "2001:db8::10",
                "destination_port": 42000,
                "bytes_sent": 0,
                "bytes_received": 1024,
            },
        ),
        flow(
            2,
            {
                "source_ip": "192.0.2.1",
                "source_port": True,
                "destination_ip": "unparsed",
                "destination_port": 70000,
                "bytes_sent": False,
                "bytes_received": -1,
            },
        ),
        *(flow(index, {}) for index in range(3, 24)),
    ]
    timeline = tmp_path / "timeline.jsonl"
    timeline.write_text(
        "\n".join(event.model_dump_json() for event in events), encoding="utf-8"
    )
    args = ["report", "render", str(findings), "--timeline", str(timeline)]
    result = RUNNER.invoke(app, args)
    assert result.exit_code == 0, result.output
    html = result.stdout
    table = html.split('<table aria-labelledby="recorded-flows">')[1].split("</table>")[
        0
    ]
    first, second, *_ = table.split("<tbody>")[1].split("</tr>")
    assert "[2001:db8::20]:53" in first and "[2001:db8::10]:42000" in first
    assert "<td>0</td>" in first and "<td>1,024</td>" in first
    assert "inbound" in first and 'href="#timeline-1"' in first
    assert 'class="flow-endpoint">192.0.2.1</code>' in second and "unknown" in second
    assert second.count("Unavailable") == 3 and 'href="#timeline-2"' in second
    assert '<article id="timeline-1">' in html
    assert html.count("Wireshark conversation filter") == 1
    assert (
        "(ipv6.src == 2001:db8::20 and ipv6.dst == 2001:db8::10"
        " and udp.srcport == 53 and udp.dstport == 42000)" in html
    )
    assert 'href="#timeline-20"' in table and 'href="#timeline-21"' not in table
    assert "3 more flows in the timeline." in html
    assert '<article id="timeline-21">' not in html
    assert 'aria-label="Outbound destination IP"' not in html

    timeline.write_text(marker.model_dump_json(), encoding="utf-8")
    isolated = RUNNER.invoke(app, args)
    assert isolated.exit_code == 0, isolated.output
    assert 'id="network-observations"' not in isolated.stdout
