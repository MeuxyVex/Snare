import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.models import Event
from snare.timeline import findings_with_events

FIXTURE = Path(__file__).parent / "fixtures" / "memory"
TIME = "2026-11-30T12:00:00Z"


def test_handle_recording_reports_only_additional_read_or_write_rights(
    tmp_path: Path,
) -> None:
    assets = FIXTURE.resolve().as_posix()
    metadata = json.loads((FIXTURE / "recorded-run.json").read_bytes())
    metadata["network"] = "cut"
    (tmp_path / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    manifest = tmp_path / "recording.toml"
    manifest.write_text(
        f'version = 1\nmetadata = "metadata.json"\n'
        f"[baseline]\nmemory_observed_at = {TIME}\n"
        f'pslist = "{assets}/pslist.json"\nhandles = "{assets}/handles-baseline.json"\n'
        f"[observed]\nmemory_observed_at = {TIME}\n"
        f'pslist = "{assets}/pslist.json"\n'
        f'handles = "{assets}/handles-observed.json"\n',
        encoding="utf-8",
    )
    root = tmp_path / "runs"
    runner = CliRunner()
    args = ["runs", "import-recording", str(manifest), "--runs-dir", str(root)]
    preview = runner.invoke(app, [*args, "--check"])
    assert preview.exit_code == 0, preview.output
    assert json.loads(preview.stdout)["findings_by_type"] == {"access.cross_process": 1}
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    run = Path(result.stdout.strip())
    (finding,) = json.loads((run / "findings.json").read_bytes())
    assert finding["target"] == {
        "pid": 201,
        "image": "Viewer.exe",
        "access": ["vm_write"],
    }
    assert finding["destination"] == {"pid": 101, "image": "Reader.exe"}
    events = list(read_events(run / "timeline.jsonl"))
    position = int(finding["evidence"][0].split("#")[1])
    assert events[position].kind == "process.handle_snapshot"
    assert events[position].data["handle_value"] == "0x34"
    assert events[position].data["access"] == ["vm_read", "vm_write"]
    assert [event.kind for event in events].count("process.handle_snapshot") == 4
    assert list(findings_with_events([], events)) == []


def test_handle_dump_replay_and_inventory_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dump = tmp_path / "memory.elf"
    dump.touch()

    def run(args: list[str], **kwargs: object) -> str:
        assert args[1] == "--offline" and args[-1] == "windows.handles"
        assert Path(args[args.index("-f") + 1]) == dump
        return "[]"

    monkeypatch.setattr(
        "snare.acquisition.volatility.find_analysis_tool", lambda *_: "vol"
    )
    monkeypatch.setattr("snare.acquisition.volatility.run_tool", run)
    result = CliRunner().invoke(
        app,
        [
            "memory",
            "inspect-dump",
            str(dump),
            "--plugin",
            "handles",
            "--observed-at",
            TIME,
        ],
    )
    assert result.exit_code == 0, result.output
    event = Event.model_validate_json(result.stdout)
    assert event.kind == "process.handle_inventory" and event.data["row_count"] == 0
