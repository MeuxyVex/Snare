"""Replay a generated capture through a configured Zeek executable."""

import os
from pathlib import Path

import pytest
from pcap_fixture import BODY, HOST, write_probe_capture
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event


def test_real_zeek_replays_dns_http_and_file_metadata(tmp_path: Path) -> None:
    executable = os.environ.get("SNARE_TEST_ZEEK")
    if not executable:
        pytest.skip("Set SNARE_TEST_ZEEK to run against a real Zeek executable")
    capture = tmp_path / "synthetic traffic.pcap"
    write_probe_capture(capture)
    template = Path(__file__).resolve().parents[1] / "snare.example.toml"
    config = tmp_path / "snare.toml"
    config.write_text(
        template.read_text(encoding="utf-8").replace(
            'zeek = "zeek"', f"zeek = '{Path(executable).resolve()}'"
        ),
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        app,
        [
            "network",
            "import-pcap",
            str(capture),
            "--config",
            str(config),
            "--guest-ip",
            "192.0.2.10",
            "--community-id",
        ],
    )
    assert result.exit_code == 0, result.output
    events = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    (dns,) = (event for event in events if event.kind == "network.dns")
    (http,) = (event for event in events if event.kind == "network.http")
    (file,) = (event for event in events if event.kind == "network.file")
    flows = {
        event.data.get("uid"): event for event in events if event.kind == "network.flow"
    }
    assert len(flows) == 2
    expected = [
        (dns, "1:rkciWCv2ui23oimeJNMUCy2TEOE="),
        (http, "1:bK99VsOft9MS6XLrguO/nWHbCoM="),
    ]
    for observation, community_id in expected:
        uid = observation.data["uid"]
        assert isinstance(uid, str) and uid
        flow = flows[uid]
        assert flow.data["direction"] == observation.data["direction"] == "outbound"
        assert (
            flow.data["destination_ip"]
            == observation.data["destination_ip"]
            == "198.51.100.20"
        )
        assert flow.data["community_id"] == community_id
    assert dns.data["query"] == HOST and dns.data["answers"] == ["198.51.100.20"]
    assert http.data["host"] == HOST and http.data["status_code"] == 200
    assert http.data["response_body_bytes"] == len(BODY)
    assert file.data["seen_bytes"] == len(BODY) and file.data["missing_bytes"] == 0
    assert file.data["connection_uids"] == [http.data["uid"]]
    assert [event.t_ns for event in events] == sorted(event.t_ns for event in events)
