import json
from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

RUNNER = CliRunner()


def test_network_summary_handles_missing_and_zero_counts(tmp_path: Path) -> None:
    def row(kind: str, values: dict[str, object]) -> str:
        return Event.model_validate(
            {
                "t_ns": 0,
                "wall_time": "2026-11-30T12:00:00Z",
                "source": "network",
                "kind": kind,
                "data": values,
            }
        ).model_dump_json()

    rows = [
        row("network.flow", {"destination_ip": "192.0.2.20", "direction": "outbound"}),
        row(
            "network.flow",
            {"destination_ip": "192.0.2.30", "direction": "outbound", "bytes_sent": 0},
        ),
        row(
            "network.flow",
            {
                "destination_ip": "192.0.2.30",
                "direction": "outbound",
                "bytes_sent": True,
            },
        ),
        row("network.flow", {"destination_ip": "192.0.2.40", "direction": "unknown"}),
        row(
            "network.dns",
            {
                "query": "Demo.Example.",
                "query_type": "AAAA",
                "answers": ["2001:0db8::1"],
            },
        ),
        row(
            "network.dns",
            {"query": "demo.example", "query_type": "AAAA", "answers": ["2001:db8::1"]},
        ),
        row(
            "network.dns",
            {"query": "demo.example", "query_type": "TXT", "answers": ["192.0.2.100"]},
        ),
    ]
    timeline = tmp_path / "events.jsonl"
    timeline.write_text("\n".join(rows) + "\n", encoding="utf-8")

    result = RUNNER.invoke(app, ["network", "summarize", str(timeline)])
    assert result.exit_code == 0, result.output
    summary = json.loads(result.stdout)
    assert summary["outbound_destinations"] == [
        {
            "address": "192.0.2.20",
            "flows": 1,
            "flows_with_byte_count": 0,
            "reported_bytes": None,
        },
        {
            "address": "192.0.2.30",
            "flows": 2,
            "flows_with_byte_count": 1,
            "reported_bytes": 0,
        },
    ]
    assert summary["dns_questions"] == [
        {"query": "demo.example", "events": 3, "answer_addresses": ["2001:db8::1"]}
    ]
