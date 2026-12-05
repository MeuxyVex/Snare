from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import JsonValue

from snare.models import Event
from snare.network.correlation import NetworkRelations, related_network_events
from snare.runs import load_run, save_run
from snare.web.dashboard import create_dashboard

METADATA = Path(__file__).parent / "fixtures" / "memory" / "recorded-run.json"
FLOW_ID = "1:AAAAAAAAAAAAAAAAAAAAAAAAAAA="
OTHER_ID = "1:BBBBBBBBBBBBBBBBBBBBBBBBBBB="


def _event(kind: str, second: int, **data: JsonValue) -> Event:
    return Event(
        source="network",
        kind=kind,
        t_ns=second * 1_000_000_000,
        wall_time=datetime(2026, 11, 30, 12, tzinfo=UTC) + timedelta(seconds=second),
        data={**data, "destination_ip": "198.51.100.20"},
    )


def test_tls_and_suricata_link_through_the_zeek_connection(tmp_path: Path) -> None:
    run = save_run(
        tmp_path,
        load_run(METADATA),
        [
            _event("network.tls", 0, uid="local-connection"),
            _event(
                "network.flow",
                1,
                uid="local-connection",
                community_id=FLOW_ID,
                source_ip="192.0.2.10",
                source_port=45231,
                destination_port=443,
                protocol="tcp",
            ),
            _event("network.suricata_alert", 2, community_id=FLOW_ID, packet_number=42),
            _event(
                "network.suricata_alert", 3, community_id=OTHER_ID, packet_number=True
            ),
            _event("network.suricata_alert", 300, community_id=FLOW_ID),
        ],
        [],
    )
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        url = f"/api/v1/runs/{run.name}/timeline/0/related"
        result = client.get(url)
        assert result.status_code == 200
        correlation = NetworkRelations.model_validate(result.json())
        assert correlation.total == 2
        assert [entry.row.index for entry in correlation.related] == [1, 2]
        assert correlation.related[1].matched_by == ["community_id"]
        reverse = client.get(f"/api/v1/runs/{run.name}/timeline/2/related")
        assert [x["row"]["index"] for x in reverse.json()["related"]] == [0, 1]
        assert (
            client.get(f"/api/v1/runs/{run.name}/timeline/5/related").status_code == 404
        )

        browser_url = f"/runs/{run.name}/timeline/0/related"
        timeline = client.get(f"/runs/{run.name}/timeline")
        assert f'href="{browser_url}"' in timeline.text
        assert timeline.text.count("Wireshark filter for the original capture") == 1
        assert "<code>frame.number == 42</code>" in timeline.text
        assert "Wireshark conversation filter" in timeline.text
        report = client.get(browser_url)
        assert report.status_code == 200
        assert f"/runs/{run.name}/timeline?offset=2#event-2" in report.text
        assert "Community ID" in report.text
        assert "<code>frame.number == 42</code>" in report.text
        assert "Wireshark conversation filter" in report.text
        alert_page = client.get(f"/runs/{run.name}/timeline/2/related")
        assert "<code>frame.number == 42</code>" in alert_page.text


def test_overlapping_flow_ids_do_not_bridge_multiple_zeek_connections(
    tmp_path: Path,
) -> None:
    run = save_run(
        tmp_path,
        load_run(METADATA),
        [
            _event("network.suricata_alert", 0, community_id=FLOW_ID),
            _event("network.flow", 1, uid="conn-a", community_id=FLOW_ID),
            _event("network.flow", 2, uid="conn-b", community_id=FLOW_ID),
            _event("network.tls", 3, uid="conn-a"),
        ],
        [],
    )
    result = related_network_events(run / "timeline.jsonl", 0)
    assert result is not None
    assert [entry.row.index for entry in result.related] == [1, 2]


def test_file_with_multiple_uids_links_each_flow_without_merging_them(
    tmp_path: Path,
) -> None:
    run = save_run(
        tmp_path,
        load_run(METADATA),
        [
            _event("network.flow", 0, uid="conn-a"),
            _event("network.flow", 1, uid="conn-b"),
            _event("network.file", 2, connection_uids=["conn-a", "conn-b"]),
        ],
        [],
    )
    timeline = run / "timeline.jsonl"
    result = related_network_events(timeline, 0)
    assert result is not None
    assert [entry.row.index for entry in result.related] == [2]
    file = related_network_events(timeline, 2)
    assert file is not None
    assert [entry.row.index for entry in file.related] == [0, 1]
