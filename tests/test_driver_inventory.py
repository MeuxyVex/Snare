import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event
from snare.timeline import findings_with_events

TIME = "2026-11-30T12:00:00Z"


def test_driver_scans_match_names_and_preserve_original_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reference = tmp_path / "drivers.json"
    reference.write_text(
        json.dumps([{"Offset": 100, "Name": r"\Driver\Known", "Start": 200}]),
        encoding="utf-8",
    )
    runner = CliRunner()
    imported = runner.invoke(
        app, ["memory", "import-driverscan", str(reference), "--observed-at", TIME]
    )
    assert imported.exit_code == 0, imported.output
    baseline = [
        Event.model_validate_json(line) for line in imported.stdout.splitlines()
    ]
    dump = tmp_path / "demo.elf"
    dump.touch()

    def replay(args: list[str], **kwargs: object) -> str:
        assert args[1] == "--offline" and args[-1] == "windows.driverscan"
        return json.dumps(
            [
                {"Offset": 400, "Driver Name": r"\DRIVER\KNOWN", "Start": 800},
                {"Offset": 401, "Name": r"\Driver\Changed", "Start": 0, "Size": 0},
                {"Offset": 402, "Driver Name": r"\Driver\Changed", "Start": 1200},
                {"Offset": 403, "Name": None},
            ]
        )

    monkeypatch.setattr(
        "snare.acquisition.volatility.find_analysis_tool", lambda *_: "vol"
    )
    monkeypatch.setattr("snare.acquisition.volatility.run_tool", replay)
    output = runner.invoke(
        app,
        [
            "memory",
            "inspect-dump",
            str(dump),
            "--plugin",
            "driverscan",
            "--observed-at",
            TIME,
        ],
    )
    assert output.exit_code == 0, output.output
    observed = [Event.model_validate_json(line) for line in output.stdout.splitlines()]
    assert observed[0].kind == "kernel.driver_inventory"
    assert observed[0].data == {"row_count": 4}
    assert list(findings_with_events([], observed)) == []
    (result,) = findings_with_events(baseline, observed)
    index, finding, event = result
    assert index == 2 and finding.type == "driver.new"
    assert finding.target == {"name": r"\Driver\Changed", "size": 0}
    assert finding.evidence == ["timeline#2"] and event.data["offset"] == "0x191"
