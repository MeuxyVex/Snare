import json
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from snare.cli import app
from snare.compare import compare_findings
from snare.event_io import read_events
from snare.models import Event
from snare.runs import load_findings, load_run, save_run
from snare.web.dashboard import create_dashboard
from snare.web.timeline_summary import PREVIEW_LIMIT, summarize_timeline

FIXTURE = Path(__file__).parent / "fixtures" / "detectors" / "v1"


def test_compare_counts_duplicates_and_ignores_local_identifiers() -> None:
    access, image, network = load_findings(FIXTURE / "expected-findings.json")
    repeat = access.model_copy(update={"id": "different", "evidence": ["timeline#9"]})
    changes = compare_findings([access, image], [repeat, access, network])
    assert changes.unchanged == [repeat]
    assert changes.added == [access, network]
    assert changes.removed == [image]


def test_saved_runs_compare_in_cli_and_dashboard(tmp_path: Path) -> None:
    metadata = load_run(FIXTURE / "metadata.json")
    baseline = metadata.model_copy(
        update={"run_id": "20261120-120000-baseline-a1b2c3d4", "mode": "baseline"}
    )
    left = save_run(tmp_path, baseline, read_events(FIXTURE / "baseline.jsonl"), [])
    findings = load_findings(FIXTURE / "expected-findings.json")
    right = save_run(
        tmp_path, metadata, read_events(FIXTURE / "observed.jsonl"), findings
    )

    cli = CliRunner()
    result = cli.invoke(app, ["compare", str(left), str(right)])
    assert result.exit_code == 0, result.output
    groups = json.loads(result.stdout)
    assert groups["added"] == [item.model_dump(mode="json") for item in findings]
    assert groups["removed"] == groups["unchanged"] == []
    same = cli.invoke(app, ["compare", str(right), str(right)])
    assert same.exit_code == 0, same.output
    same_groups = json.loads(same.stdout)
    assert same_groups["added"] == same_groups["removed"] == []
    assert len(same_groups["unchanged"]) == 3

    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        home = client.get("/")
        assert 'action="/compare"' in home.text
        page = client.get("/compare", params={"left": left.name, "right": right.name})
        assert page.status_code == 200
        assert 'Added <span class="muted">(3)' in page.text
        assert "No removed findings." in page.text
        assert f'href="/runs/{left.name}"' in page.text
        assert f'href="/runs/{right.name}"' in page.text
        assert "Showing 2 of 2 events" in page.text
        assert "Showing 5 of 5 events" in page.text
        assert "+200 ns" in page.text
        assert "Only in compared run (1)" in page.text
        assert "<code>192.0.2.20</code>" in page.text
        invalid = client.get(
            "/compare", params={"left": "../outside", "right": right.name}
        )
        assert invalid.status_code == 404

        (left / "timeline.jsonl").write_text("invalid JSON", encoding="utf-8")
        incomplete = client.get(
            "/compare", params={"left": left.name, "right": right.name}
        )
        assert incomplete.status_code == 200
        assert "Timeline unavailable." in incomplete.text
        assert "Both timelines are needed" in incomplete.text
        assert 'Added <span class="muted">(3)' in incomplete.text


def test_network_summary_includes_records_beyond_the_preview() -> None:
    event = next(read_events(FIXTURE / "baseline.jsonl"))
    flows = [
        Event.model_validate(
            {
                "t_ns": 1000 + index,
                "wall_time": event.wall_time,
                "source": "network",
                "kind": "network.flow",
                "data": {"direction": direction, "destination_ip": address},
            }
        )
        for index, (direction, address) in enumerate(
            [
                ("outbound", "2001:db8::1"),
                ("outbound", "2001:0db8::1"),
                ("inbound", "192.0.2.5"),
                ("outbound", "not-an-address"),
            ]
        )
    ]
    summary = summarize_timeline(
        [event.model_copy(update={"t_ns": 100 + i}) for i in range(PREVIEW_LIMIT)]
        + flows
    )
    assert [item.offset_ns for item in summary.preview] == list(range(PREVIEW_LIMIT))
    assert summary.total == PREVIEW_LIMIT + len(flows)
    assert summary.destinations == {"2001:db8::1"}


def test_compare_tls_indicators_link_to_both_saved_timelines(tmp_path: Path) -> None:
    metadata = load_run(FIXTURE / "metadata.json")
    baseline = metadata.model_copy(
        update={"run_id": "20261120-120000-baseline-a1b2c3d4", "mode": "baseline"}
    )
    earlier = next(read_events(FIXTURE / "baseline.jsonl"))
    prefix = [earlier.model_copy(update={"t_ns": i}) for i in range(PREVIEW_LIMIT)]
    tls = Event(
        t_ns=PREVIEW_LIMIT,
        wall_time=earlier.wall_time,
        source="network",
        kind="network.tls",
        data={"direction": "outbound", "server_name": "Shared.Example."},
    )
    dns = Event(
        t_ns=PREVIEW_LIMIT + 1,
        wall_time=earlier.wall_time,
        source="network",
        kind="network.dns",
        data={"direction": "outbound", "query": "observed.example"},
    )
    left = save_run(tmp_path, baseline, [*prefix, tls], [])
    right = save_run(tmp_path, metadata, [*prefix, tls, dns], [])

    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        result = client.get("/compare", params={"left": left.name, "right": right.name})
        assert result.status_code == 200
        dns_tls = result.text.split('id="indicator-comparison"', maxsplit=1)[1]
        assert "Shared (1)" in dns_tls
        assert "Only in compared run (1)" in dns_tls
        assert "shared.example" in dns_tls
        assert "observed.example" in dns_tls
        for run in (left, right):
            href = (
                f"/runs/{run.name}/timeline?offset={PREVIEW_LIMIT}"
                f"#event-{PREVIEW_LIMIT}"
            )
            assert href in dns_tls
        evidence = client.get(f"/runs/{right.name}/timeline?offset={PREVIEW_LIMIT + 1}")
        assert f'id="event-{PREVIEW_LIMIT + 1}"' in evidence.text
        assert "observed.example" in evidence.text
