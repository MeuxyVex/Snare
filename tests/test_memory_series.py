import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.web.dashboard import create_dashboard

FIXTURE = Path(__file__).parent / "fixtures"


def _recording(directory: Path) -> tuple[Path, str]:
    run = json.loads((FIXTURE / "memory" / "recorded-run.json").read_bytes())
    run["network"] = "cut"
    (directory / "metadata.json").write_text(json.dumps(run), encoding="utf-8")
    blocks = ["version = 1", 'metadata = "metadata.json"']
    for side, hour in (("baseline", 8), ("observed", 12)):
        for index in (1, 2):
            file = f"{side}-{index}.elf"
            (directory / file).write_bytes(file.encode())
            blocks.extend(
                [
                    f"[[{side}.memory_series]]",
                    f'path = "{file}"',
                    f"observed_at = 2026-11-30T{hour:02d}:00:0{index}Z",
                ]
            )
    return directory / "recording.toml", "\n".join(blocks) + "\n"


def test_series_matches_inventory_only_at_corresponding_capture_positions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest, content = _recording(tmp_path)
    manifest.write_text(content, encoding="utf-8")
    called: list[str] = []

    def volatility(
        args: list[str], *, label: str, timeout: int, directory: Path
    ) -> str:
        assert args[1] == "--offline"
        assert args[-1] == "windows.pslist"
        path = Path(args[args.index("-f") + 1])
        called.append(path.name)
        names = {
            "baseline-1.elf": ["Alpha.exe"],
            "baseline-2.elf": ["Beta.exe"],
            "observed-1.elf": ["Beta.exe"],
            "observed-2.elf": ["Beta.exe", "Alpha.exe"],
        }[path.name]
        return json.dumps(
            [
                {"PID": pid, "PPID": 4, "ImageFileName": image, "__children": []}
                for pid, image in enumerate(names, start=1000)
            ]
        )

    monkeypatch.setattr(
        "snare.acquisition.volatility.find_analysis_tool", lambda *_: "vol"
    )
    monkeypatch.setattr("snare.acquisition.volatility.run_tool", volatility)
    runs = tmp_path / "runs"
    args = ["runs", "import-recording", str(manifest), "--runs-dir", str(runs)]
    runner = CliRunner()
    fingerprint = runner.invoke(app, [*args, "--fingerprint-inputs"])
    assert fingerprint.exit_code == 0, fingerprint.output
    assert {
        key
        for key in json.loads(fingerprint.stdout)["files"]
        if ".memory_series." in key
    } == {
        "baseline.memory_series.1",
        "baseline.memory_series.2",
        "observed.memory_series.1",
        "observed.memory_series.2",
    }
    assert called == []
    preview = runner.invoke(app, [*args, "--check"])
    assert preview.exit_code == 0, preview.output
    assert json.loads(preview.stdout)["findings_by_type"] == {"process.new": 2}
    assert not runs.exists()
    outcome = runner.invoke(app, args)
    assert outcome.exit_code == 0, outcome.output
    assert (
        called
        == ["baseline-1.elf", "baseline-2.elf", "observed-1.elf", "observed-2.elf"] * 2
    )
    saved = Path(outcome.stdout.strip())
    events = list(read_events(saved / "timeline.jsonl"))
    findings = json.loads((saved / "findings.json").read_bytes())
    assert [event.data["capture_index"] for event in events] == [1, 2, 2]
    assert [event.t_ns for event in events] == [0, 1_000_000_000, 1_000_000_000]
    assert [finding["target"]["image"] for finding in findings] == [
        "Beta.exe",
        "Alpha.exe",
    ]
    assert [finding["evidence"] for finding in findings] == [
        ["timeline#0"],
        ["timeline#2"],
    ]
    with TestClient(create_dashboard(runs), base_url="http://127.0.0.1") as client:
        report = client.get(f"/runs/{saved.name}")
        assert f'href="/runs/{saved.name}/timeline?capture=2"' in report.text
        assert 'href="#timeline-2"' in report.text
        standalone = client.get(f"/runs/{saved.name}/report.html")
        assert "Memory capture 2" in standalone.text
        assert "?capture=2" not in standalone.text


@pytest.mark.parametrize(
    ("change", "diagnostic"),
    [
        ("time", "timestamps must be strictly increasing"),
        ("path", "Use a different dump path"),
        ("inventory", "Use the same inventory plugins"),
        ("count", "same number of memory_series captures"),
    ],
)
def test_series_requires_comparable_capture_coverage(
    tmp_path: Path, change: str, diagnostic: str
) -> None:
    manifest, content = _recording(tmp_path)
    if change == "time":
        content = content.replace("12:00:02Z", "12:00:01Z")
    elif change == "path":
        content = content.replace("observed-2.elf", "observed-1.elf")
    elif change == "inventory":
        content += 'plugins = ["pslist", "threads"]\n'
    elif change == "count":
        content = content.rsplit("[[observed.memory_series]]", 1)[0]
    manifest.write_text(content, encoding="utf-8")
    result = CliRunner().invoke(
        app, ["runs", "import-recording", str(manifest), "--check"]
    )
    assert result.exit_code == 1 and diagnostic in result.stderr
