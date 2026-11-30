import json
from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.detectors.offline import UPLOAD_THRESHOLD_BYTES, classify
from snare.models import Event
from snare.timeline import findings_with_events

FIXTURE = Path(__file__).parent / "fixtures" / "detectors" / "v1"
RUNNER = CliRunner()


def test_analyze_matches_expected_findings_and_renders_html() -> None:
    arguments = [
        "timeline",
        "analyze",
        str(FIXTURE / "baseline.jsonl"),
        str(FIXTURE / "observed.jsonl"),
    ]
    expected = json.loads((FIXTURE / "expected-findings.json").read_bytes())
    result = RUNNER.invoke(app, arguments)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == expected

    report = RUNNER.invoke(app, arguments + ["--format", "html"])
    assert report.exit_code == 0, report.output
    assert "3 findings" in report.stdout
    for finding in expected:
        ref = finding["evidence"][0]
        anchor = ref.replace("#", "-")
        assert f'<a href="#{anchor}"><code>{ref}</code></a>' in report.stdout
        assert f'<article id="{anchor}">' in report.stdout
    assert "process.handle_open" in report.stdout


def test_analyze_ignores_matches_already_in_baseline() -> None:
    observed = str(FIXTURE / "observed.jsonl")
    result = RUNNER.invoke(app, ["timeline", "analyze", observed, observed])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == []


def test_outbound_flow_at_threshold_does_not_trigger() -> None:
    flow = Event.model_validate(
        {
            "t_ns": 42,
            "wall_time": "2026-11-30T12:00:00Z",
            "source": "network",
            "kind": "network.flow",
            "data": {
                "direction": "outbound",
                "bytes_sent": UPLOAD_THRESHOLD_BYTES,
                "destination_ip": "192.0.2.20",
            },
        }
    )
    assert classify(0, flow) is None


def test_large_flow_comparison_ignores_per_connection_identifiers() -> None:
    reference = Event.model_validate(
        {
            "t_ns": 0,
            "wall_time": "2026-11-30T12:00:00Z",
            "source": "network",
            "kind": "network.flow",
            "data": {
                "direction": "outbound",
                "destination_ip": "192.0.2.20",
                "destination_port": 443,
                "protocol": "tcp",
                "bytes_sent": UPLOAD_THRESHOLD_BYTES + 1,
                "source_port": 49152,
                "uid": "reference",
            },
        }
    )
    observed = reference.model_copy(
        update={
            "data": {
                **reference.data,
                "source_port": 49153,
                "uid": "observed",
                "bytes_sent": UPLOAD_THRESHOLD_BYTES + 2,
            }
        }
    )
    assert list(findings_with_events([reference], [observed])) == []

    small = reference.model_copy(
        update={"data": {**reference.data, "bytes_sent": UPLOAD_THRESHOLD_BYTES}}
    )
    [(index, finding, _)] = findings_with_events([small], [observed])
    assert index == 0
    assert finding.type == "network.suspicious_upload"
    assert finding.target == {
        "destination_ip": "192.0.2.20",
        "destination_port": 443,
        "protocol": "tcp",
    }
