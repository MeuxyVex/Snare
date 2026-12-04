from pathlib import Path
from shutil import copyfile

import pytest
from pydantic import JsonValue
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event
from snare.network.suricata import alert_packet_filter, eve_events

RUNNER = CliRunner()
EVE = Path(__file__).parent / "fixtures" / "network" / "suricata" / "observed.jsonl"


def test_import_eve_sorts_alerts_and_preserves_packet_reference() -> None:
    result = RUNNER.invoke(app, ["network", "import-suricata", str(EVE)])
    assert result.exit_code == 0, result.output
    events = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    assert [event.data["signature_id"] for event in events] == [9000001, 9000002]
    assert [event.t_ns for event in events] == [0, 200_000]
    assert events[1].data["packet_number"] == 42
    assert events[1].data["protocol"] == "tcp"
    assert "payload" not in events[1].data


@pytest.mark.parametrize("number", [None, True, -1, 0, 2**32, 42.0, "42", "1 || ip"])
def test_alert_packet_filter_requires_a_positive_frame_number(
    number: JsonValue,
) -> None:
    event = next(eve_events(EVE))
    event.data["packet_number"] = number
    assert alert_packet_filter(event) is None


def test_import_eve_rejects_incomplete_alert_without_output(tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.json"
    invalid.write_bytes(EVE.read_bytes() + b'\n{"event_type":"alert"}\n')
    result = RUNNER.invoke(app, ["network", "import-suricata", str(invalid)])
    assert result.exit_code == 1
    assert not result.stdout
    assert "invalid.json:4:" in result.stderr


@pytest.mark.parametrize("write_eve", [True, False])
def test_suricata_uses_offline_capture_and_cleans_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, write_eve: bool
) -> None:
    capture = tmp_path / "recorded traffic.pcapng"
    capture.write_bytes(bytes.fromhex("0a0d0d0a"))
    config = tmp_path / "suricata.yaml"
    rules = tmp_path / "local rules.rules"
    config.touch()
    rules.touch()
    directories: list[Path] = []

    def run(args: list[str], *, label: str, timeout: int, directory: Path) -> str:
        assert args == [
            "suricata",
            "-r",
            str(capture.resolve()),
            "-c",
            str(config.resolve()),
            "-S",
            str(rules.resolve()),
            "-l",
            str(directory),
            "--init-errors-fatal",
        ]
        assert label == "Suricata" and timeout == 120
        assert directory != capture.parent and directory.is_dir()
        directories.append(directory)
        if write_eve:
            copyfile(EVE, directory / "eve.json")
        return ""

    monkeypatch.setattr(
        "snare.network.suricata.find_analysis_tool", lambda *_: "suricata"
    )
    monkeypatch.setattr("snare.network.suricata.run_tool", run)
    result = RUNNER.invoke(
        app,
        [
            "network",
            "inspect-suricata-pcap",
            str(capture),
            "--engine-config",
            str(config),
            "--rules",
            str(rules),
        ],
    )
    assert directories and not directories[0].exists()
    if write_eve:
        assert result.exit_code == 0, result.output
        assert len(result.stdout.splitlines()) == 2
    else:
        assert result.exit_code == 1
        assert not result.stdout
        assert "did not write a regular eve.json" in result.stderr
