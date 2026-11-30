from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

RUNNER = CliRunner()


def row(kind: str, wall_time: str, t_ns: int) -> str:
    return Event.model_validate(
        {
            "t_ns": t_ns,
            "wall_time": wall_time,
            "source": "process",
            "kind": kind,
            "data": {},
        }
    ).model_dump_json()


def test_merge_rebases_utc_clock_and_preserves_tie_order(tmp_path: Path) -> None:
    left, right = tmp_path / "left.jsonl", tmp_path / "right.jsonl"
    left.write_text(
        row("left-later", "2026-11-30T12:00:00.000001Z", 10)
        + "\n"
        + row("left-first", "2026-11-30T12:00:00Z", 20),
        encoding="utf-8-sig",
    )
    right.write_text(
        row("right-first", "2026-11-30T13:00:00+01:00", 50), encoding="utf-8"
    )
    result = RUNNER.invoke(app, ["timeline", "merge-recorded", str(left), str(right)])

    assert result.exit_code == 0, result.output
    entries = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    assert [event.kind for event in entries] == [
        "left-first",
        "right-first",
        "left-later",
    ]
    assert [event.t_ns for event in entries] == [0, 0, 1000]


def test_merge_reports_bad_input_without_partial_output(tmp_path: Path) -> None:
    left, right = tmp_path / "left.jsonl", tmp_path / "right.jsonl"
    left.write_text(row("valid", "2026-11-30T12:00:00Z", 0), encoding="utf-8")
    right.write_text("invalid JSON", encoding="utf-8")

    result = RUNNER.invoke(app, ["timeline", "merge-recorded", str(left), str(right)])
    assert result.exit_code == 1
    assert not result.stdout
    assert f"{right}:1:" in result.stderr
