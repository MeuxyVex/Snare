from datetime import datetime
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import JsonValue
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event
from snare.network.indicators import IndicatorExport
from snare.runs import load_run, save_run
from snare.web.dashboard import create_dashboard

METADATA = Path(__file__).parent / "fixtures" / "memory" / "recorded-run.json"


def _timeline() -> list[Event]:
    rows: list[tuple[str, dict[str, JsonValue]]] = [
        (
            "network.dns",
            {
                "direction": "outbound",
                "query": "Demo.Example.",
                "query_type": "AAAA",
                "answers": ["2001:DB8::1", "2001:0db8:0::1", "alias.example"],
            },
        ),
        ("network.flow", {"direction": "inbound", "destination_ip": "192.0.2.10"}),
        ("network.dns", {"direction": "unknown", "query": "ambiguous.example"}),
        ("network.flow", {"direction": "outbound", "destination_ip": "2001:0DB8::1"}),
        ("network.dns", {"direction": "outbound", "query": "demo.example"}),
        ("network.flow", {"direction": "outbound", "destination_ip": "invalid"}),
    ]
    return [
        Event(
            source="network",
            kind=kind,
            t_ns=index,
            wall_time=datetime.fromisoformat(f"2026-11-30T12:00:0{5 - index}Z"),
            data=data,
        )
        for index, (kind, data) in enumerate(rows)
    ]


def test_indicator_exports_have_matching_evidence(tmp_path: Path) -> None:
    timeline = _timeline()
    run = save_run(tmp_path, load_run(METADATA), timeline, [])
    result = CliRunner().invoke(app, ["network", "export-indicators", str(run)])
    assert result.exit_code == 0, result.output
    exported = IndicatorExport.model_validate_json(result.stdout)
    assert exported.run_id == run.name
    indicators = {(item.kind, item.value): item for item in exported.indicators}
    assert set(indicators) == {
        ("dns_answer_ip", "2001:db8::1"),
        ("dns_query", "demo.example"),
        ("outbound_ip", "2001:db8::1"),
    }
    query = indicators["dns_query", "demo.example"]
    assert query.evidence == ["timeline#0", "timeline#4"]
    assert query.first_seen == timeline[4].wall_time
    assert query.last_seen == timeline[0].wall_time
    assert indicators["dns_answer_ip", "2001:db8::1"].evidence == ["timeline#0"]
    assert indicators["outbound_ip", "2001:db8::1"].evidence == ["timeline#3"]

    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        response = client.get(f"/api/v1/runs/{run.name}/indicators")
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == exported.model_dump(mode="json")
        evidence = client.get(f"/api/v1/runs/{run.name}/timeline?offset=4&limit=1")
        assert evidence.json()["items"][0]["event"]["data"]["query"] == "demo.example"
        page = client.get(f"/runs/{run.name}/indicators")
        assert page.status_code == 200
        assert f'href="/api/v1/runs/{run.name}/indicators"' in page.text
        assert "demo.example" in page.text
        route = f"/runs/{run.name}/timeline?offset=4"
        assert f'href="{route}#event-4"' in page.text
        row = client.get(route)
        assert 'id="event-4"' in row.text
        assert "demo.example" in row.text


def test_indicator_export_is_atomic_on_invalid_timeline(tmp_path: Path) -> None:
    run = save_run(tmp_path, load_run(METADATA), _timeline(), [])
    with (run / "timeline.jsonl").open("a", encoding="utf-8") as stream:
        stream.write("invalid\n")

    result = CliRunner().invoke(app, ["network", "export-indicators", str(run)])
    assert result.exit_code == 1
    assert not result.stdout
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        response = client.get(f"/api/v1/runs/{run.name}/indicators")
        assert response.status_code == 422
        assert response.json() == {"detail": "Could not read saved analysis files."}
