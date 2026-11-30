from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

FIXTURE = Path(__file__).parent / "fixtures" / "memory" / "pslist.json"
RUNNER = CliRunner()


def test_import_pslist_keeps_capture_and_creation_times_separate() -> None:
    result = RUNNER.invoke(
        app,
        [
            "memory",
            "import-pslist",
            str(FIXTURE),
            "--observed-at",
            "2026-11-30T13:00:00+01:00",
        ],
    )
    assert result.exit_code == 0, result.output
    events = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    assert [item.data["pid"] for item in events] == [4, 4200]
    assert all(item.t_ns == 0 and item.kind == "process.snapshot" for item in events)
    assert events[-1].wall_time.isoformat() == "2026-11-30T12:00:00+00:00"
    assert events[-1].data["created_at"] == "2026-11-30T11:59:00+00:00"


def test_bad_inventory_reports_row_without_partial_output(tmp_path: Path) -> None:
    data = tmp_path / "bad.json"
    data.write_text(
        '[{"PID":4,"PPID":0,"ImageFileName":"System"},{"PID":"bad"}]', encoding="utf-8"
    )
    result = RUNNER.invoke(
        app,
        ["memory", "import-pslist", str(data), "--observed-at", "2026-11-30T12:00:00Z"],
    )
    assert result.exit_code == 1
    assert not result.stdout
    assert "1.PID:" in result.stderr
