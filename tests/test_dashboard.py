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
