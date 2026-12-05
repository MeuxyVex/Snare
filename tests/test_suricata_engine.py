"""Exercise the real Suricata replay path on generated, offline test traffic."""

import os
import struct
from pathlib import Path

import pytest
from pcap_fixture import BODY, write_probe_capture
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event
from snare.network.suricata import ALERT_KIND, alert_packet_filter

ET_TEST_SID = 2100498


def _udp_frame(payload: bytes, identification: int) -> bytes:
    ethernet = bytes.fromhex("020000000002 020000000001 0800")
    udp = struct.pack("!4H", 43210, 54321, 8 + len(payload), 0)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(udp) + len(payload),
        identification,
        0,
        64,
        17,
        0,
        bytes((192, 0, 2, 10)),
        bytes((198, 51, 100, 20)),
    )
    total = sum(struct.unpack("!10H", ip))
    checksum = ~((total & 0xFFFF) + (total >> 16)) & 0xFFFF
    ip = ip[:10] + struct.pack("!H", checksum) + ip[12:]
    return ethernet + ip + udp + payload


def _write_udp_capture(path: Path, payload: bytes) -> None:
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with path.open("wb") as output:
        output.write(header)
        for index, body in enumerate((b"unrelated packet", payload), start=1):
            frame = _udp_frame(body, index)
            output.write(
                struct.pack("<IIII", 1796040000, index, len(frame), len(frame))
            )
            output.write(frame)


def _inspect_capture(capture: Path, rules: Path, executable: str) -> list[Event]:
    tmp_path = capture.parent
    config = tmp_path / "snare.toml"
    example = Path(__file__).resolve().parents[1] / "snare.example.toml"
    config.write_text(
        example.read_text(encoding="utf-8").replace(
            'suricata = "suricata"', f"suricata = '{Path(executable).resolve()}'"
        ),
        encoding="utf-8",
    )
    engine_config = tmp_path / "suricata.yaml"
    engine_config.write_text(
        "%YAML 1.1\n---\n"
        "outputs:\n"
        "  - eve-log:\n"
        "      enabled: yes\n"
        "      filetype: regular\n"
        "      filename: eve.json\n"
        "      community-id: yes\n"
        "      types: [alert]\n",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        [
            "network",
            "inspect-suricata-pcap",
            str(capture),
            "--config",
            str(config),
            "--engine-config",
            str(engine_config),
            "--rules",
            str(rules),
            "--timeout",
            "30",
        ],
    )
    assert result.exit_code == 0, result.output
    return [Event.model_validate_json(line) for line in result.stdout.splitlines()]


@pytest.mark.parametrize("matches", [True, False])
def test_real_suricata_replays_saved_capture(tmp_path: Path, matches: bool) -> None:
    executable = os.environ.get("SNARE_TEST_SURICATA")
    if not executable:
        pytest.skip("Set SNARE_TEST_SURICATA to run against a real Suricata binary")
    capture = tmp_path / "traffic.pcap"
    _write_udp_capture(
        capture, b"snare-offline-check" if matches else b"ordinary payload"
    )
    rules = tmp_path / "local.rules"
    rules.write_text(
        'alert udp any any -> any 54321 (msg:"Snare replay test"; '
        'content:"snare-offline-check"; sid:9000100; rev:1;)\n',
        encoding="utf-8",
    )
    alerts = _inspect_capture(capture, rules, executable)
    if matches:
        (alert,) = alerts
        assert alert.kind == ALERT_KIND
        assert alert.data["signature_id"] == 9000100
        assert alert.data["destination_ip"] == "198.51.100.20"
        assert alert.data["destination_port"] == 54321
        assert alert.data["packet_number"] == 2
        assert alert_packet_filter(alert) == "frame.number == 2"
        assert "community_id" in alert.data
    else:
        assert alerts == []


@pytest.mark.parametrize("matches", [True, False])
def test_real_suricata_replays_http_with_et_open(tmp_path: Path, matches: bool) -> None:
    executable = os.environ.get("SNARE_TEST_SURICATA")
    rule_path = os.environ.get("SNARE_TEST_SURICATA_ET_RULES")
    if not executable or not rule_path:
        pytest.skip("Set SNARE_TEST_SURICATA and SNARE_TEST_SURICATA_ET_RULES")

    with Path(rule_path).open(encoding="utf-8") as source:
        test_rules = [
            line
            for line in source
            if line.startswith("alert ") and f"sid:{ET_TEST_SID};" in line
        ]
    assert len(test_rules) == 1, (
        f"Expected one enabled ET Open rule with SID {ET_TEST_SID}"
    )
    rules = tmp_path / "et-test.rules"
    rules.write_text(test_rules[0], encoding="utf-8")
    capture = tmp_path / "http.pcap"
    body = b"Synthetic IDS test output: uid=0(root)\r\n" if matches else BODY
    write_probe_capture(capture, body)
    alerts = _inspect_capture(capture, rules, executable)
    if matches:
        (alert,) = alerts
        assert alert.kind == ALERT_KIND
        assert alert.data["signature_id"] == ET_TEST_SID
        assert alert.data["protocol"] == "tcp"
        assert alert.data["source_ip"] == "198.51.100.20"
        assert alert.data["source_port"] == 80
        assert alert.data["destination_ip"] == "192.0.2.10"
        assert alert.data["destination_port"] == 42002
        # The engine may evaluate reassembled data after the HTTP response frame.
        packet_number = alert.data["packet_number"]
        assert packet_number in range(7, 12)
        assert alert_packet_filter(alert) == f"frame.number == {packet_number}"
        assert alert.data["community_id"] == "1:bK99VsOft9MS6XLrguO/nWHbCoM="
    else:
        assert alerts == []
