import json
from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.markers import read_markers
from snare.runs import load_run, save_run

RUNNER = CliRunner()
FIXTURE = Path(__file__).parent / "fixtures" / "detectors" / "v1"


def saved_run(root: Path) -> Path:
    return save_run(
        root,
        load_run(FIXTURE / "metadata.json"),
        read_events(FIXTURE / "observed.jsonl"),
        [],
    )


def test_markers_persist_in_event_order_without_changing_timeline(
    tmp_path: Path,
) -> None:
    directory = saved_run(tmp_path)
    timeline = directory / "timeline.jsonl"
    original = timeline.read_bytes()
    commands = ["marker", "add", str(directory)]
    second = RUNNER.invoke(
        app, commands + ["<script>alert(1)</script>", "--event", "4"]
    )
    first = RUNNER.invoke(app, commands + ["Review later", "--event", "2"])
    assert second.exit_code == 0, second.output
    assert first.exit_code == 0, first.output
    assert json.loads(first.stdout)["t_ns"] == 200
    assert [item.t_ns for item in read_markers(directory / "markers.jsonl")] == [
        200,
        300,
    ]
    assert timeline.read_bytes() == original

    report = RUNNER.invoke(app, ["report", "run", str(directory)])
    assert report.exit_code == 0, report.output
    assert "Analyst markers" in report.stdout
    assert report.stdout.index("Review later") < report.stdout.index("&lt;script&gt;")
    assert "<script>" not in report.stdout

    annotated = RUNNER.invoke(app, ["marker", "timeline", str(directory)])
    assert annotated.exit_code == 0, annotated.output
    events = [json.loads(line) for line in annotated.stdout.splitlines()]
    assert [event["t_ns"] for event in events] == [100, 150, 200, 200, 250, 300, 300]
    assert events[2]["kind"] == "process.handle_open"
    assert events[3]["source"] == "analyst"
    assert events[3]["data"]["text"] == "Review later"
    assert timeline.read_bytes() == original


def test_missing_event_does_not_create_marker_file(tmp_path: Path) -> None:
    directory = saved_run(tmp_path)
    result = RUNNER.invoke(
        app, ["marker", "add", str(directory), "Note", "--event", "99"]
    )
    assert result.exit_code == 1
    assert "timeline#99" in result.stderr
    assert not (directory / "markers.jsonl").exists()


def test_locked_run_refuses_edit(tmp_path: Path) -> None:
    directory = saved_run(tmp_path)
    lock = directory / ".markers.lock"
    lock.touch()
    result = RUNNER.invoke(
        app, ["marker", "add", str(directory), "Note", "--event", "2"]
    )
    assert result.exit_code == 1
    assert "Marker changes are locked" in result.stderr
    assert lock.is_file()
    assert not (directory / "markers.jsonl").exists()
