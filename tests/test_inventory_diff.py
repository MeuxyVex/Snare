import json
from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events

RUNNER = CliRunner()
FIXTURE = Path(__file__).parent / "fixtures" / "memory"
CAPTURE = "2026-11-30T12:00:00Z"


def snapshot(root: Path, name: str, pslist: str, dlllist: str) -> Path:
    paths = []
    for plugin, fixture in (("pslist", pslist), ("dlllist", dlllist)):
        result = RUNNER.invoke(
            app,
            [
                "memory",
                f"import-{plugin}",
                str(FIXTURE / fixture),
                "--observed-at",
                CAPTURE,
            ],
        )
        assert result.exit_code == 0, result.output
        output = root / f"{name}-{plugin}.jsonl"
        output.write_text(result.stdout, encoding="utf-8")
        paths.append(str(output))
    merged = RUNNER.invoke(app, ["timeline", "merge-recorded", *paths])
    assert merged.exit_code == 0, merged.output
    timeline = root / f"{name}.jsonl"
    timeline.write_text(merged.stdout, encoding="utf-8")
    return timeline


def test_snapshot_inventories_detect_additions_and_ignore_relocated_rows(
    tmp_path: Path,
) -> None:
    baseline = snapshot(tmp_path, "baseline", "pslist.json", "dlllist-baseline.json")
    observed = snapshot(
        tmp_path, "observed", "pslist-observed.json", "dlllist-observed.json"
    )
    result = RUNNER.invoke(app, ["timeline", "analyze", str(baseline), str(observed)])
    assert result.exit_code == 0, result.output
    findings = json.loads(result.stdout)
    assert [finding["type"] for finding in findings] == ["process.new", "module.new"]
    assert {finding["severity"] for finding in findings} == {"info"}
    assert findings[0]["target"]["image"] == "DemoHelper.exe"
    assert findings[1]["target"]["module"] == "DemoExtension.dll"
    events = list(read_events(observed))
    for finding in findings:
        index = int(finding["evidence"][0].removeprefix("timeline#"))
        assert events[index].data["pid"] == finding["target"]["pid"]

    missing = tmp_path / "empty.jsonl"
    missing.touch()
    result = RUNNER.invoke(app, ["timeline", "analyze", str(missing), str(observed)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == []


def test_version_comparison_requires_known_reference_and_deduplicates(
    tmp_path: Path,
) -> None:
    for name in ("baseline", "observed"):
        result = RUNNER.invoke(
            app,
            [
                "memory",
                "import-verinfo",
                str(FIXTURE / f"verinfo-{name}.json"),
                "--observed-at",
                CAPTURE,
            ],
        )
        assert result.exit_code == 0, result.output
        (tmp_path / f"{name}.jsonl").write_text(result.stdout, encoding="utf-8")
    result = RUNNER.invoke(
        app,
        [
            "timeline",
            "analyze",
            str(tmp_path / "baseline.jsonl"),
            str(tmp_path / "observed.jsonl"),
        ],
    )
    assert result.exit_code == 0, result.output
    findings = json.loads(result.stdout)
    assert len(findings) == 1
    finding = findings[0]
    assert finding["type"] == "module.version_new"
    assert finding["target"]["version"] == "1.0.0.3"
    assert finding["evidence"] == ["timeline#0"]


def test_invalid_vad_range_rejects_the_whole_inventory(tmp_path: Path) -> None:
    path = tmp_path / "vad.json"
    rows = json.loads((FIXTURE / "vadinfo-baseline.json").read_bytes())
    rows[-1]["End VPN"] = rows[-1]["Start VPN"] - 1
    path.write_text(json.dumps(rows), encoding="utf-8")
    result = RUNNER.invoke(
        app, ["memory", "import-vadinfo", str(path), "--observed-at", CAPTURE]
    )
    assert result.exit_code == 1
    assert not result.stdout
    assert "End VPN precedes Start VPN" in result.stderr
