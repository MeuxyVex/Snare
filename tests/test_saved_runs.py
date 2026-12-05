import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path
from shutil import copyfile

import pytest
from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.models import Event
from snare.runs import load_run, save_run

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


def test_offline_comparison_saves_a_run_once(tmp_path: Path) -> None:
    metadata = FIXTURE / "metadata.json"
    arguments = [
        "timeline",
        "save-run",
        str(FIXTURE / "baseline.jsonl"),
        str(FIXTURE / "observed.jsonl"),
        "--metadata",
        str(metadata),
        "--runs-dir",
        str(tmp_path),
    ]
    result = RUNNER.invoke(app, arguments)
    assert result.exit_code == 0, result.output
    directory = Path(result.stdout.strip())
    assert directory == tmp_path / load_run(metadata).run_id
    assert list(read_events(directory / "timeline.jsonl")) == list(
        read_events(FIXTURE / "observed.jsonl")
    )
    expected = json.loads((FIXTURE / "expected-findings.json").read_bytes())
    assert json.loads((directory / "findings.json").read_bytes()) == expected
    listed = RUNNER.invoke(app, ["runs", "list", "--runs-dir", str(tmp_path)])
    assert listed.exit_code == 0, listed.output
    assert [run["run_id"] for run in json.loads(listed.stdout)] == [directory.name]
    report = RUNNER.invoke(app, ["report", "run", str(directory)])
    assert report.exit_code == 0, report.output
    assert 'href="#timeline-4"' in report.stdout

    before = {path.name: path.read_bytes() for path in directory.iterdir()}
    duplicate = RUNNER.invoke(app, arguments)
    assert duplicate.exit_code == 1
    assert {path.name: path.read_bytes() for path in directory.iterdir()} == before


def test_interrupted_save_removes_incomplete_run_directory(tmp_path: Path) -> None:
    run = load_run(FIXTURE / "metadata.json")

    def interrupted_events() -> Iterator[Event]:
        yield next(read_events(FIXTURE / "observed.jsonl"))
        raise OSError("simulated interruption")

    with pytest.raises(OSError, match="simulated interruption"):
        save_run(tmp_path, run, interrupted_events(), [])

    assert not (tmp_path / run.run_id).exists()
    assert not (tmp_path / "index.sqlite").exists()


def test_index_recovers_copied_changed_and_removed_run_metadata(tmp_path: Path) -> None:
    run = load_run(FIXTURE / "metadata.json")
    saved = save_run(tmp_path, run, [], [])
    index = tmp_path / "index.sqlite"
    copied_id = EARLY if run.run_id != EARLY else LATE
    copied = write_run(tmp_path, copied_id, "2026-11-30T11:00:00Z")
    arguments = ["--runs-dir", str(tmp_path)]

    with closing(sqlite3.connect(index)) as db:
        assert db.execute("SELECT run_id FROM runs").fetchall() == [(run.run_id,)]
    listed = RUNNER.invoke(app, ["runs", "list", *arguments])
    assert listed.exit_code == 0, listed.output
    assert {row["run_id"] for row in json.loads(listed.stdout)} == {
        run.run_id,
        copied_id,
    }
    result = RUNNER.invoke(app, ["runs", "reindex", *arguments])
    assert result.exit_code == 0 and json.loads(result.stdout) == {"indexed": 2}

    metadata = copied / "metadata.json"
    before = metadata.stat()
    text = metadata.read_text(encoding="utf-8").replace(
        "synthetic-demo", "synthetic-test"
    )
    metadata.write_text(text, encoding="utf-8")
    os.utime(metadata, ns=(before.st_atime_ns, before.st_mtime_ns))
    (saved / "metadata.json").unlink()
    listed = RUNNER.invoke(app, ["runs", "list", *arguments])
    assert listed.exit_code == 0, listed.output
    (record,) = json.loads(listed.stdout)
    assert record["run_id"] == copied_id and record["profile"] == "synthetic-test"
    result = RUNNER.invoke(app, ["runs", "reindex", *arguments])
    assert result.exit_code == 0 and json.loads(result.stdout) == {"indexed": 1}
    with closing(sqlite3.connect(index)) as db:
        assert db.execute("SELECT run_id FROM runs").fetchall() == [(copied_id,)]


def test_index_rebuild_rolls_back_on_invalid_metadata(tmp_path: Path) -> None:
    run = load_run(FIXTURE / "metadata.json")
    save_run(tmp_path, run, [], [])
    invalid_id = EARLY if run.run_id != EARLY else LATE
    invalid = write_run(tmp_path, invalid_id, "2026-11-30T11:00:00Z")
    (invalid / "metadata.json").write_text("{}", encoding="utf-8")
    result = RUNNER.invoke(app, ["runs", "reindex", "--runs-dir", str(tmp_path)])
    assert result.exit_code == 1 and "metadata.json: run_id:" in result.stderr
    with closing(sqlite3.connect(tmp_path / "index.sqlite")) as db:
        assert db.execute("SELECT run_id FROM runs").fetchall() == [(run.run_id,)]


def test_foreign_index_does_not_prevent_saving_or_listing_runs(tmp_path: Path) -> None:
    index = tmp_path / "index.sqlite"
    with closing(sqlite3.connect(index)) as db, db:
        db.execute("CREATE TABLE unrelated (value TEXT)")
        db.execute("INSERT INTO unrelated VALUES ('preserve')")
    run = load_run(FIXTURE / "metadata.json")
    save_run(tmp_path, run, [], [])
    args = ["--runs-dir", str(tmp_path)]
    listed = RUNNER.invoke(app, ["runs", "list", *args])
    assert listed.exit_code == 0
    assert json.loads(listed.stdout)[0]["run_id"] == run.run_id
    result = RUNNER.invoke(app, ["runs", "reindex", *args])
    assert result.exit_code == 1 and "does not belong to Snare" in result.stderr
    with closing(sqlite3.connect(index)) as db:
        assert db.execute("SELECT value FROM unrelated").fetchall() == [("preserve",)]
