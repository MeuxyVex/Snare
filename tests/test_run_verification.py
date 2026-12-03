from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.markers import add_marker
from snare.models import Marker
from snare.run_verification import RunVerification
from snare.runs import load_findings, load_run, save_run
from snare.web.dashboard import create_dashboard

FIXTURE = Path(__file__).parent / "fixtures" / "detectors" / "v1"


def test_verify_saved_run_counts_artifacts_without_writing(tmp_path: Path) -> None:
    events = list(read_events(FIXTURE / "observed.jsonl"))
    findings = load_findings(FIXTURE / "expected-findings.json")
    findings[0].evidence.extend(["timeline#0002", "network/observation.json"])
    run = save_run(tmp_path, load_run(FIXTURE / "metadata.json"), events, findings)
    (run / "network").mkdir()
    (run / "network" / "observation.json").write_text("{}", encoding="utf-8")
    add_marker(
        run / "markers.jsonl",
        Marker(
            t_ns=events[0].t_ns, wall_time=events[0].wall_time, text="Synthetic note"
        ),
    )
    before = {file: file.read_bytes() for file in run.rglob("*") if file.is_file()}
    result = CliRunner().invoke(app, ["runs", "verify", str(run)])
    assert result.exit_code == 0, result.output
    summary = RunVerification.model_validate_json(result.stdout)
    assert summary.ok and not summary.issues
    assert summary.run_id == run.name
    assert (summary.events, summary.findings, summary.markers) == (5, 3, 1)
    assert {
        file: file.read_bytes() for file in run.rglob("*") if file.is_file()
    } == before

    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        response = client.get(f"/api/v1/runs/{run.name}/verification")
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == summary.model_dump(mode="json")
        page = client.get(f"/runs/{run.name}/verification")
        assert page.status_code == 200
        assert "all finding references resolve" in page.text
        assert "5 events" in page.text
        unknown = client.get("/api/v1/runs/invalid/verification")
        assert unknown.status_code == 404


def test_verify_reports_unresolved_references_and_duplicate_ids(tmp_path: Path) -> None:
    findings = load_findings(FIXTURE / "expected-findings.json")
    findings[0].evidence.extend(["timeline#" + "9" * 5000, "network/absent.json"])
    findings.append(findings[-1])
    run = save_run(tmp_path, load_run(FIXTURE / "metadata.json"), [], findings)
    result = CliRunner().invoke(app, ["runs", "verify", str(run)])
    assert result.exit_code == 1
    summary = RunVerification.model_validate_json(result.stdout)
    assert not summary.ok
    assert {issue.code for issue in summary.issues} == {
        "duplicate_finding_id",
        "missing_timeline_row",
        "unavailable_artifact",
    }
    assert any(issue.reference == "network/absent.json" for issue in summary.issues)
    assert any(len(issue.reference or "") > 5000 for issue in summary.issues)

    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        page = client.get(f"/runs/{run.name}/verification")
        assert page.status_code == 200
        assert "Duplicate finding ID" in page.text
        assert "network/absent.json" in page.text
        assert str(tmp_path) not in page.text

    (run / "timeline.jsonl").write_text("invalid\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["runs", "verify", str(run)])
    assert result.exit_code == 1 and not result.stdout
    assert "timeline.jsonl:1:" in result.stderr
