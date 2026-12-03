import json
from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

FIXTURE = Path(__file__).parent / "fixtures" / "memory" / "threads-observed.json"
BASE_ARGS = ["memory", "import-threads", "--observed-at", "2026-11-30T12:00:00Z"]


def test_thread_import_preserves_addresses_and_missing_fields() -> None:
    result = CliRunner().invoke(app, [*BASE_ARGS, str(FIXTURE)])
    assert result.exit_code == 0, result.output
    events = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    assert [event.data["tid"] for event in events] == [5031, 5032, 5040]
    assert events[0].kind == "memory.thread_snapshot"
    assert events[0].data["start_address"] == hex(18446735277684948992)
    assert events[0].data["win32_start_address"] == hex(3145750)
    assert events[2].data == {"pid": 4400, "tid": 5040}


def test_malformed_thread_inventory_has_no_partial_timeline(tmp_path: Path) -> None:
    data = json.loads(FIXTURE.read_bytes())
    data[-1]["StartAddress"] = 1 << 64
    source = tmp_path / "invalid.json"
    source.write_text(json.dumps(data), encoding="utf-8")
    result = CliRunner().invoke(app, [*BASE_ARGS, str(source)])
    assert result.exit_code == 1
    assert not result.stdout
    assert "2.StartAddress" in result.stderr
