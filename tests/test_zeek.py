from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

FIXTURE = Path(__file__).parent / "fixtures" / "network" / "zeek"
RUNNER = CliRunner()
COMMAND = [
    "network",
    "import-zeek",
    "--conn",
    str(FIXTURE / "conn.log"),
    "--dns",
    str(FIXTURE / "dns.log"),
]


def test_zeek_import_sorts_logs_and_preserves_direction() -> None:
    result = RUNNER.invoke(app, COMMAND + ["--guest-ip", "192.0.2.10"])
    assert result.exit_code == 0, result.output
    events = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    assert [event.t_ns for event in events] == [0, 1, 2]
    assert [event.kind for event in events] == [
        "network.dns",
        "network.flow",
        "network.flow",
    ]
    assert [event.data["direction"] for event in events] == [
        "outbound",
        "inbound",
        "outbound",
    ]
    assert events[0].data["query"] == "demo.example"
    assert events[-1].data["bytes_sent"] == 2_097_152
    assert "bytes_sent" not in events[1].data


def test_direction_stays_unknown_without_guest_addresses() -> None:
    result = RUNNER.invoke(app, COMMAND)
    assert result.exit_code == 0, result.output
    assert all(
        Event.model_validate_json(line).data["direction"] == "unknown"
        for line in result.stdout.splitlines()
    )


def test_bad_zeek_row_produces_no_partial_output(tmp_path: Path) -> None:
    bad = tmp_path / "dns.log"
    bad.write_text(
        (FIXTURE / "dns.log").read_text(encoding="utf-8") + '{"ts":"NaN"}\n',
        encoding="utf-8",
    )
    result = RUNNER.invoke(
        app,
        [
            "network",
            "import-zeek",
            "--conn",
            str(FIXTURE / "conn.log"),
            "--dns",
            str(bad),
        ],
    )
    assert result.exit_code == 1
    assert not result.stdout
    assert "dns.log:2: ts:" in result.stderr
