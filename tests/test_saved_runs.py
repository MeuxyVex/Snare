import json
from pathlib import Path
from shutil import copyfile

from typer.testing import CliRunner

from snare.cli import app

RUNNER = CliRunner()
FIXTURE = Path(__file__).parent / "fixtures" / "detectors" / "v1"
EARLY = "20261130-110000-baseline-a1b2c3d4"
LATE = "20261130-120000-cheat-a1b2c3d4"


def write_run(root: Path, run_id: str, start: str) -> Path:
    directory = root / run_id
    directory.mkdir(parents=True)
    metadata = {
        "run_id": run_id,
        "profile": "synthetic-demo",
        "mode": run_id.split("-")[2],
        "network": "cut",
        "started_at": start,
        "snare_version": "0.1.0",
    }
    (directory / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    return directory


def test_list_orders_runs_by_their_actual_start_time(tmp_path: Path) -> None:
    write_run(tmp_path, LATE, "2026-11-30T12:00:00+02:00")
    write_run(tmp_path, EARLY, "2026-11-30T11:00:00Z")
    (tmp_path / "scratch").mkdir()
    (tmp_path / "index.sqlite").touch()

    result = RUNNER.invoke(app, ["runs", "list", "--runs-dir", str(tmp_path)])

    assert result.exit_code == 0, result.output
    assert [run["run_id"] for run in json.loads(result.stdout)] == [EARLY, LATE]


def test_list_reports_invalid_metadata_without_partial_json(tmp_path: Path) -> None:
    directory = write_run(tmp_path, EARLY, "2026-11-30T11:00:00Z")
    (directory / "metadata.json").write_text("{}", encoding="utf-8")

    result = RUNNER.invoke(app, ["runs", "list", "--runs-dir", str(tmp_path)])

    assert result.exit_code == 1
    assert not result.stdout
    assert "metadata.json: run_id:" in result.stderr


def test_report_run_renders_metadata_findings_and_evidence(tmp_path: Path) -> None:
    directory = write_run(tmp_path, LATE, "2026-11-30T12:00:00Z")
    copyfile(FIXTURE / "expected-findings.json", directory / "findings.json")
    copyfile(FIXTURE / "observed.jsonl", directory / "timeline.jsonl")

    result = RUNNER.invoke(app, ["report", "run", str(directory)])

    assert result.exit_code == 0, result.output
    assert LATE in result.stdout
    assert "3 findings" in result.stdout
    assert 'href="#timeline-2"' in result.stdout
    assert "process.handle_open" in result.stdout
    assert not (directory / "report").exists()


def test_report_run_reports_missing_artifact(tmp_path: Path) -> None:
    directory = write_run(tmp_path, LATE, "2026-11-30T12:00:00Z")
    copyfile(FIXTURE / "expected-findings.json", directory / "findings.json")

    result = RUNNER.invoke(app, ["report", "run", str(directory)])

    assert result.exit_code == 1
    assert not result.stdout
    assert "timeline.jsonl" in result.stderr
