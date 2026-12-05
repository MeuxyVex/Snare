import json
from pathlib import Path
from urllib.parse import urlencode

from fastapi.testclient import TestClient
from pydantic import TypeAdapter

from snare.event_io import read_events
from snare.models import Event, Finding
from snare.report.explain import FindingContext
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
        assert f'href="/runs/{directory.name}/verification"' in report.text
        assert f'href="/runs/{directory.name}/report.html"' in report.text
        download = client.get(f"/runs/{directory.name}/report.html")
        assert download.status_code == 200
        assert download.headers["content-disposition"] == (
            f'attachment; filename="snare-{directory.name}.html"'
        )
        assert 'href="#timeline-4"' in download.text
        assert '<meta http-equiv="Content-Security-Policy"' in download.text
        assert f"/runs/{directory.name}/" not in download.text
        assert "<script>" not in download.text


def test_empty_dashboard_and_invalid_requests(tmp_path: Path) -> None:
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        assert "No saved runs yet." in client.get("/").text
        assert client.get("/runs/missing").status_code == 404
        assert client.get("/runs/missing/report.html").status_code == 404
        assert client.get("/runs/20261120-120000-cheat-a1b2c3d4").status_code == 404
        assert client.get("/docs").status_code == 404
        assert client.post("/").status_code == 405
        assert client.get("/", headers={"Host": "outside.example"}).status_code == 400


def test_upload_finding_review_shows_recorded_process_timing(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from snare.cli import app
    from snare.runs import load_findings

    fixture = FIXTURE.parents[1] / "recorded-session.toml"
    imported = CliRunner().invoke(
        app, ["runs", "import-recording", str(fixture), "--runs-dir", str(tmp_path)]
    )
    assert imported.exit_code == 0, imported.output
    run = Path(imported.stdout.strip())
    finding = next(
        row
        for row in load_findings(run / "findings.json")
        if row.type == "network.suspicious_upload"
    )
    path = f"/runs/{run.name}/finding-context"
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        review = client.get(path, params={"finding_id": finding.id, "radius": 0})
        assert review.status_code == 200
        assert "Process starts near the upload" in review.text
        assert "DemoHelper.exe" in review.text and "30 s before" in review.text
        assert "Flow ownership requires separate evidence." in review.text
        response = client.get(f"/api/v1{path}", params={"finding_id": finding.id})
        context = FindingContext.model_validate(response.json())
        (timing,) = context.upload_timing
        assert timing.total == 2 and timing.candidates[0].pid == 4400
        assert context.finding.evidence == finding.evidence


def test_dashboard_reviews_finding_evidence_and_supports_opaque_ids(
    tmp_path: Path,
) -> None:
    original = TypeAdapter(list[Finding]).validate_json(
        (FIXTURE / "expected-findings.json").read_bytes()
    )[0]
    finding = original.model_copy(
        update={
            "id": "case/<script>?review&a",
            "evidence": ["timeline#02", "timeline#999", "notes/reference.txt"],
        }
    )
    events = list(read_events(FIXTURE / "observed.jsonl"))
    events[2] = events[2].model_copy(
        update={"data": {"text": "<script>evidence</script>"}}
    )
    run = save_run(tmp_path, load_run(FIXTURE / "metadata.json"), events, [finding])
    run_url = f"/runs/{run.name}"
    path = run_url + "/finding-context"
    query = urlencode({"finding_id": finding.id})
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        report = client.get(run_url)
        assert f'href="{path}?{query}"' in report.text
        assert path not in client.get(f"{run_url}/report.html").text
        review = client.get(f"{path}?{query}")
        assert (
            review.status_code == 200 and review.headers["cache-control"] == "no-store"
        )
        assert "Linked evidence" in review.text and "Nearby event" in review.text
        assert (
            'href="#review-event-2"' in review.text
            and 'id="review-event-2"' in review.text
        )
        assert 'href="' + run_url + '/timeline?offset=2#event-2"' in review.text
        assert "timeline#02" in review.text and "timeline#999" in review.text
        assert "notes/reference.txt" in review.text
        assert "<script>" not in review.text
        assert r"\u003cscript\u003eevidence" in review.text

        api = client.get(f"/api/v1{path}?{query}&radius=0")
        assert api.status_code == 200 and api.headers["cache-control"] == "no-store"
        result = FindingContext.model_validate(api.json())
        assert result.finding == finding and result.context_radius == 0
        (row,) = result.timeline
        assert row.index == 2 and row.event == events[2]
        assert row.evidence_references == ["timeline#02"]
        assert result.unresolved_timeline_references == ["timeline#999"]
        assert client.get(f"{path}?{query}&radius=11").status_code == 422
        assert client.get(f"{path}?finding_id=absent").status_code == 404
        assert client.get(f"/api/v1{path}?finding_id=absent").status_code == 404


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


def test_filter_timeline_preserves_positions_and_queries(tmp_path: Path) -> None:
    timestamp = next(read_events(FIXTURE / "observed.jsonl")).wall_time
    timeline = [
        Event(
            source="memory" if index % 2 else "process",
            kind="memory.vad_snapshot" if index % 2 else "process.snapshot",
            wall_time=timestamp,
            t_ns=index,
            data={
                "pid": True if index == 1 else 1,
                "capture_index": 2 if index % 2 else True,
            },
        )
        for index in range(66)
    ]
    run = save_run(tmp_path, load_run(FIXTURE / "metadata.json"), timeline, [])
    filters: dict[str, str | int] = {
        "source": "memory",
        "kind": "memory.vad_snapshot",
        "pid": 1,
    }
    html_path = f"/runs/{run.name}/timeline"
    api_path = f"/api/v1/runs/{run.name}/timeline"
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        api = client.get(api_path, params={**filters, "limit": 2})
        assert api.status_code == 200
        assert [row["index"] for row in api.json()["items"]] == [3, 5]
        assert api.json()["next_offset"] == 7
        following = client.get(api_path, params={**filters, "offset": 7, "limit": 2})
        assert [row["index"] for row in following.json()["items"]] == [7, 9]
        assert client.get(api_path, params={"pid": "true"}).status_code == 422

        first = client.get(html_path, params=filters)
        assert first.status_code == 200
        assert 'id="event-1"' not in first.text
        assert 'id="event-3"' in first.text
        suffix = "&amp;source=memory&amp;kind=memory.vad_snapshot&amp;pid=1"
        assert f'?offset=63{suffix}" rel="next"' in first.text
        last = client.get(html_path, params={**filters, "offset": 63})
        assert 'id="event-63"' in last.text
        assert f'?offset=3{suffix}" rel="prev"' in last.text
        assert 'rel="next"' not in last.text

        combined = client.get(api_path, params={**filters, "capture": 2, "limit": 2})
        assert [row["index"] for row in combined.json()["items"]] == [3, 5]
        assert combined.json()["next_offset"] == 7
        assert client.get(api_path, params={"capture": "0"}).status_code == 422
        assert client.get(api_path, params={"capture": "true"}).status_code == 422
        assert client.get(api_path, params={"capture": "1"}).json()["items"] == []
        captured = client.get(html_path, params={**filters, "capture": 2})
        assert captured.status_code == 200
        assert f'?offset=63{suffix}&amp;capture=2" rel="next"' in captured.text
        assert '<input name="capture" type="hidden" value="2">' in captured.text
        assert '<a href="?capture=2">Memory capture 2</a>' in captured.text
        last_capture = client.get(
            html_path, params={**filters, "capture": 2, "offset": 63}
        )
        assert f'?offset=3{suffix}&amp;capture=2" rel="prev"' in last_capture.text
        assert 'id="event-63"' in last_capture.text
