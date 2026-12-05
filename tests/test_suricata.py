import json
from pathlib import Path
from shutil import copyfile

import pytest
from pydantic import JsonValue
from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.models import Event
from snare.network.indicators import collect_indicators
from snare.network.suricata import alert_packet_filter, eve_events

RUNNER = CliRunner()
EVE = Path(__file__).parent / "fixtures" / "network" / "suricata" / "observed.jsonl"


def _tls_row() -> dict[str, JsonValue]:
    return {
        "event_type": "tls",
        "timestamp": "2026-11-30T12:00:00.500000+0000",
        "src_ip": "192.0.2.10",
        "src_port": 45231,
        "dest_ip": "198.51.100.20",
        "dest_port": 443,
        "proto": "TCP",
        "community_id": "1:bXNtSxuU1DCtRfMeMOqqj4QeaPM=",
        "pcap_cnt": 23,
        "tls": {
            "sni": "Updates.Demo.Example.",
            "version": "TLS 1.2",
            "session_resumed": False,
            "ja3": {"hash": "A" * 32, "string": "771,1,2,3,4"},
            "ja3s": {"hash": "B" * 32, "string": "771,47,0"},
            "ja4": "t12d1516h2_0123456789AB_CDEF01234567",
        },
    }


def test_import_eve_tls_exports_observed_fingerprints(tmp_path: Path) -> None:
    eve = tmp_path / "eve.json"
    eve.write_text(json.dumps(_tls_row()) + "\n", encoding="utf-8")
    args = ["network", "import-suricata", str(eve)]
    output = RUNNER.invoke(app, [*args, "--guest-ip", "192.0.2.10"])
    assert output.exit_code == 0, output.output
    event = Event.model_validate_json(output.stdout)
    assert event.kind == "network.tls" and event.source == "network"
    assert event.data == {
        "collector": "suricata",
        "direction": "outbound",
        "server_name": "Updates.Demo.Example.",
        "version": "TLS 1.2",
        "resumed": False,
        "ja3": "a" * 32,
        "ja3s": "b" * 32,
        "ja4": "t12d1516h2_0123456789ab_cdef01234567",
        "source_ip": "192.0.2.10",
        "source_port": 45231,
        "destination_ip": "198.51.100.20",
        "destination_port": 443,
        "protocol": "tcp",
        "community_id": "1:bXNtSxuU1DCtRfMeMOqqj4QeaPM=",
        "packet_number": 23,
    }
    indicators = collect_indicators("20261130-120000-offline-aabbccdd", [event])
    assert {row.kind for row in indicators.indicators} >= {
        "ja3",
        "ja4",
        "tls_server_name",
    }
    assert all(row.evidence == ["timeline#0"] for row in indicators.indicators)
    for addresses, expected in [
        ([], "unknown"),
        (["198.51.100.20"], "inbound"),
        (["192.0.2.10", "198.51.100.20"], "internal"),
    ]:
        opts = [token for address in addresses for token in ("--guest-ip", address)]
        classified = RUNNER.invoke(app, [*args, *opts])
        assert classified.exit_code == 0, classified.output
        assert (
            Event.model_validate_json(classified.stdout).data["direction"] == expected
        )


def test_import_eve_rejects_invalid_tls_without_partial_output(tmp_path: Path) -> None:
    eve = tmp_path / "eve.json"
    row = _tls_row()
    row["tls"] = {"ja3": {"hash": "invalid"}}
    eve.write_bytes(EVE.read_bytes() + json.dumps(row).encode("utf-8") + b"\n")
    output = RUNNER.invoke(app, ["network", "import-suricata", str(eve)])
    assert output.exit_code == 1 and not output.stdout
    assert "tls.ja3.hash" in output.stderr


def test_recorded_eve_tls_reaches_the_saved_report(tmp_path: Path) -> None:
    fixture_dir = EVE.parents[2]
    source = (fixture_dir / "recorded-session.toml").read_text(encoding="utf-8")
    absolute = fixture_dir.resolve().as_posix()
    manifest_text = (
        source.replace('"memory/', f'"{absolute}/memory/')
        .replace('"network/', f'"{absolute}/network/')
        .replace(f'"{absolute}/network/suricata/observed.jsonl"', '"eve.json"')
    )
    manifest = tmp_path / "session.toml"
    manifest.write_text(manifest_text, encoding="utf-8")
    (tmp_path / "eve.json").write_text(json.dumps(_tls_row()) + "\n", encoding="utf-8")
    saved = RUNNER.invoke(
        app,
        [
            "runs",
            "import-recording",
            str(manifest),
            "--runs-dir",
            str(tmp_path / "runs"),
        ],
    )
    assert saved.exit_code == 0, saved.output
    run = Path(saved.stdout.strip())
    events = list(read_events(run / "timeline.jsonl"))
    tls_index = next(
        i for i, event in enumerate(events) if event.data.get("collector") == "suricata"
    )
    assert events[tls_index].data["direction"] == "outbound"
    result = RUNNER.invoke(app, ["network", "export-indicators", str(run)])
    assert result.exit_code == 0, result.output
    indicators = json.loads(result.stdout)["indicators"]
    assert any(
        item["kind"] == "ja3"
        and item["value"] == "a" * 32
        and f"timeline#{tls_index}" in item["evidence"]
        for item in indicators
    )
    report = RUNNER.invoke(app, ["report", "run", str(run)])
    assert report.exit_code == 0, report.output
    assert "a" * 32 in report.stdout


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
