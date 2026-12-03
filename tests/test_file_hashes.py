import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

RUNNER = CliRunner()
FIXTURE = Path(__file__).parent / "fixtures" / "memory" / "file-hashes-observed.json"
CAPTURE = "2026-11-30T13:00:00+01:00"


def test_file_hashes_import_uses_only_exported_metadata() -> None:
    result = RUNNER.invoke(
        app, ["static", "import-file-hashes", str(FIXTURE), "--observed-at", CAPTURE]
    )
    assert result.exit_code == 0, result.output
    events = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    assert len(events) == 4
    assert events[0].wall_time.isoformat() == "2026-11-30T12:00:00+00:00"
    assert events[0].data == {
        "path": "c:/demo/assets.dll",
        "sha256": "c" * 64,
        "size_bytes": 4096,
    }
    assert events[1].data["sha256"] == events[0].data["sha256"]


@pytest.mark.parametrize(
    ("field", "value"),
    [("sha256", "invalid"), ("path", "relative.dll"), ("size_bytes", -1)],
)
def test_malformed_file_export_emits_no_events(
    tmp_path: Path, field: str, value: object
) -> None:
    files = json.loads(FIXTURE.read_bytes())
    files[-1][field] = value
    source = tmp_path / "files.json"
    source.write_text(json.dumps(files), encoding="utf-8")
    result = RUNNER.invoke(
        app, ["static", "import-file-hashes", str(source), "--observed-at", CAPTURE]
    )
    assert result.exit_code == 1
    assert not result.stdout
    assert f"3.{field}" in result.stderr
