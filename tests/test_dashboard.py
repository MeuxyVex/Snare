import json
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import TypeAdapter

from snare.event_io import read_events
from snare.models import Finding
from snare.runs import load_run, save_run
from snare.web.dashboard import create_dashboard

FIXTURE = Path(__file__).parent / "fixtures" / "detectors" / "v1"


def test_dashboard_lists_run_and_opens_report(tmp_path: Path) -> None:
    run = load_run(FIXTURE / "metadata.json").model_copy(
        update={"profile": "<script>test</script>"}
    )
    findings = TypeAdapter(list[Finding]).validate_json(
        (FIXTURE / "expected-findings.json").read_bytes()
    )
    directory = save_run(
        tmp_path, run, read_events(FIXTURE / "observed.jsonl"), findings
    )
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        home = client.get("/")
        assert home.status_code == 200
        assert home.headers["cache-control"] == "no-store"
        assert "default-src 'none'" in home.headers["content-security-policy"]
        assert f'href="/runs/{directory.name}"' in home.text
        assert "&lt;script&gt;test&lt;/script&gt;" in home.text
        assert "<script>" not in home.text

        report = client.get(f"/runs/{directory.name}")
        assert report.status_code == 200
        assert '<a href="/">← Saved runs</a>' in report.text
        assert 'href="#timeline-4"' in report.text
        assert "3 findings" in report.text
        assert f'href="/runs/{directory.name}/timeline"' in report.text
        assert f'href="/runs/{directory.name}/indicators"' in report.text


def test_empty_dashboard_and_invalid_requests(tmp_path: Path) -> None:
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        assert "No saved runs yet." in client.get("/").text
        assert client.get("/runs/missing").status_code == 404
        assert client.get("/runs/20261120-120000-cheat-a1b2c3d4").status_code == 404
        assert client.get("/docs").status_code == 404
        assert client.post("/").status_code == 405
        assert client.get("/", headers={"Host": "outside.example"}).status_code == 400


def test_dashboard_reports_bad_artifact_without_showing_local_paths(
    tmp_path: Path,
) -> None:
    directory = save_run(
        tmp_path,
        load_run(FIXTURE / "metadata.json"),
        read_events(FIXTURE / "observed.jsonl"),
        [],
    )
    (directory / "findings.json").write_text(json.dumps([{}]), encoding="utf-8")
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        report = client.get(f"/runs/{directory.name}")
        assert report.status_code == 422
        assert "Could not open this run." in report.text
        assert str(tmp_path) not in report.text


def test_dashboard_timeline_keeps_evidence_indices_across_pages(tmp_path: Path) -> None:
    events = list(read_events(FIXTURE / "observed.jsonl"))
    timeline = [
        events[0].model_copy(
            update={"t_ns": index, "data": {"note": "<script>example</script>"}}
        )
        for index in range(34)
    ]
    directory = save_run(tmp_path, load_run(FIXTURE / "metadata.json"), timeline, [])
    url = f"/runs/{directory.name}/timeline"
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        first = client.get(url)
        assert first.status_code == 200
        assert first.headers["cache-control"] == "no-store"
        assert 'id="event-29"' in first.text and 'id="event-30"' not in first.text
        assert '?offset=30" rel="next"' in first.text
        assert "<script>example</script>" not in first.text

        second = client.get(f"{url}?offset=30")
        assert second.status_code == 200
        assert 'id="event-30"' in second.text and 'id="event-33"' in second.text
        assert '?offset=0"' in second.text
        assert 'rel="next"' not in second.text
        assert (
            "No recorded events at this offset" in client.get(f"{url}?offset=34").text
        )
        assert client.get(f"{url}?offset=-1").status_code == 422

        (directory / "timeline.jsonl").unlink()
        assert client.get(url).status_code == 422
        assert client.get(f"/runs/{directory.name}/indicators").status_code == 422
        (directory / "metadata.json").unlink()
        assert client.get(url).status_code == 404
