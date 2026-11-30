import json
from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events

FIXTURE = Path(__file__).parent / "fixtures"
TIME = "2026-11-30T12:00:00Z"
RUNNER = CliRunner()


def run(*args: str) -> str:
    result = RUNNER.invoke(app, list(args))
    assert result.exit_code == 0, result.output
    return result.stdout


def recorded_timeline(root: Path, name: str) -> Path:
    observed = name == "observed"
    memory = FIXTURE / "memory"
    network = FIXTURE / "network" / "zeek"
    input_specs = [
        [
            "memory",
            "import-pslist",
            str(memory / ("pslist-observed.json" if observed else "pslist.json")),
            "--observed-at",
            TIME,
        ],
        [
            "memory",
            "import-dlllist",
            str(memory / f"dlllist-{name}.json"),
            "--observed-at",
            TIME,
        ],
        [
            "memory",
            "import-verinfo",
            str(memory / f"verinfo-{name}.json"),
            "--observed-at",
            TIME,
        ],
        [
            "network",
            "import-zeek",
            "--conn",
            str(network / ("conn.log" if observed else "conn-baseline.log")),
            "--dns",
            str(network / "dns.log"),
            "--guest-ip",
            "192.0.2.10",
        ],
    ]
    sources = []
    for index, spec in enumerate(input_specs):
        path = root / f"{name}-{index}.jsonl"
        path.write_text(run(*spec), encoding="utf-8-sig")
        sources.append(str(path))
    timeline = root / f"{name}.jsonl"
    timeline.write_text(run("timeline", "merge-recorded", *sources), encoding="utf-8")
    return timeline


def test_recorded_lab_exports_reach_saved_report(tmp_path: Path) -> None:
    baseline = recorded_timeline(tmp_path, "baseline")
    observed = recorded_timeline(tmp_path, "observed")
    folder = Path(
        run(
            "timeline",
            "save-run",
            str(baseline),
            str(observed),
            "--metadata",
            str(FIXTURE / "memory" / "recorded-run.json"),
            "--runs-dir",
            str(tmp_path / "runs"),
        ).strip()
    )
    findings = json.loads((folder / "findings.json").read_bytes())
    expected = {
        "process.new": "process.snapshot",
        "module.new": "memory.module_snapshot",
        "module.version_new": "memory.module_version",
        "network.suspicious_upload": "network.flow",
    }
    assert len(findings) == len(expected)
    events = list(read_events(folder / "timeline.jsonl"))
    html = run("report", "run", str(folder))
    for finding in findings:
        reference = finding["evidence"][0]
        prefix, _, row = reference.partition("#")
        assert prefix == "timeline"
        assert events[int(row)].kind == expected.pop(finding["type"])
        assert f'href="#timeline-{row}"' in html
    assert not expected
    network = json.loads(run("network", "summarize", str(folder / "timeline.jsonl")))
    assert network["outbound_destinations"][0]["reported_bytes"] == 2_097_152
    assert network["dns_questions"][0]["query"] == "demo.example"
