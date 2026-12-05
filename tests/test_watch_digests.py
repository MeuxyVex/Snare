import json
from hashlib import sha256
from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.detectors.watch_series import WatchSeriesComparison
from snare.event_io import read_events
from snare.runs import load_findings
from snare.timeline import findings_with_events

FIXTURES = Path(__file__).parent / "fixtures"


def test_named_memory_watch_changes_in_recorded_run(tmp_path: Path) -> None:
    reference = [
        {"name": "Core state", "size_bytes": 32, "sha256": "A" * 64},
        {"name": "Stable state", "size_bytes": 32, "sha256": "b" * 64},
        {"name": "Resize", "size_bytes": 32, "sha256": "c" * 64},
    ]
    observed = [
        {"name": "core STATE", "size_bytes": 32, "sha256": "D" * 64},
        {"name": "Stable state", "size_bytes": 32, "sha256": "B" * 64},
        {"name": "Resize", "size_bytes": 64, "sha256": "c" * 64},
        {"name": "New watch", "size_bytes": 8, "sha256": "a" * 64},
    ]
    first, second = tmp_path / "baseline.json", tmp_path / "observed.json"
    first.write_text(json.dumps(reference), encoding="utf-8-sig")
    second.write_text(json.dumps(observed), encoding="utf-8")
    root = FIXTURES.resolve().as_posix()
    manifest = tmp_path / "session.toml"
    source = (FIXTURES / "recorded-session.toml").read_text(encoding="utf-8")
    source = source.replace('"memory/', f'"{root}/memory/').replace(
        '"network/', f'"{root}/network/'
    )
    manifest.write_text(
        source
        + """
[baseline.watch_digests]
path = "baseline.json"
observed_at = 2026-11-30T12:00:00.500000Z

[observed.watch_digests]
path = "observed.json"
observed_at = 2026-11-30T12:00:00.500000Z
""",
        encoding="utf-8",
    )
    runner = CliRunner()
    args = ["runs", "import-recording", str(manifest)]
    inputs = runner.invoke(app, [*args, "--fingerprint-inputs"])
    assert inputs.exit_code == 0, inputs.output
    fingerprints = json.loads(inputs.stdout)["files"]
    assert (
        fingerprints["baseline.watch_digests"] == sha256(first.read_bytes()).hexdigest()
    )
    assert (
        fingerprints["observed.watch_digests"]
        == sha256(second.read_bytes()).hexdigest()
    )
    saved = runner.invoke(app, [*args, "--runs-dir", str(tmp_path / "runs")])
    assert saved.exit_code == 0, saved.output
    run = Path(saved.stdout.strip())
    (finding,) = [
        result
        for result in load_findings(run / "findings.json")
        if result.type == "memory.watch_changed"
    ]
    assert finding.target == {
        "name": "core STATE",
        "size_bytes": 32,
        "sha256": "d" * 64,
        "reference_sha256": "a" * 64,
    }
    index = int(finding.evidence[0].removeprefix("timeline#"))
    events = list(read_events(run / "timeline.jsonl"))
    assert events[index].kind == "memory.watch_snapshot"
    report = runner.invoke(app, ["report", "run", str(run)])
    assert report.exit_code == 0, report.output
    assert f'href="#timeline-{index}"' in report.stdout

    seen = events[index]
    baselines = [
        seen.model_copy(update={"data": {**seen.data, "sha256": digest * 64}})
        for digest in ("a", "b")
    ]
    assert not list(findings_with_events(baselines, [seen]))

    second.write_text(
        json.dumps([observed[0], {**observed[0], "name": "CORE state"}]),
        encoding="utf-8",
    )
    rejected = runner.invoke(app, [*args, "--check"])
    assert rejected.exit_code == 1 and "Watch names must be unique" in rejected.stderr

    second.write_text(json.dumps([observed[0]]), encoding="utf-8")
    imported = runner.invoke(
        app,
        [
            "memory",
            "import-watch-digests",
            str(second),
            "--observed-at",
            "2026-11-30T12:00:00.5Z",
        ],
    )
    assert imported.exit_code == 0, imported.output
    assert json.loads(imported.stdout)["data"] == seen.data


def test_watch_series_links_both_adjacent_captures(tmp_path: Path) -> None:
    snapshots = [
        [("State", 8, "a"), ("Gap", 8, "a"), ("Resize", 8, "a")],
        [("state", 8, "b"), ("Resize", 16, "b")],
        [("STATE", 8, "b"), ("Gap", 8, "b")],
        [("State", 8, "c")],
    ]
    root = FIXTURES.resolve().as_posix()
    source = (FIXTURES / "recorded-session.toml").read_text(encoding="utf-8")
    source = source.replace('"memory/', f'"{root}/memory/').replace(
        '"network/', f'"{root}/network/'
    )
    tables = []
    for i, rows in enumerate(snapshots, start=1):
        path = tmp_path / f"capture-{i}.json"
        path.write_text(
            json.dumps(
                [
                    {"name": name, "size_bytes": width, "sha256": digit * 64}
                    for name, width, digit in rows
                ]
            ),
            encoding="utf-8",
        )
        tables.append(f"""
[[observed.watch_series]]
path = "{path.name}"
observed_at = 2026-11-30T12:00:00.{i}Z
""")
    manifest = tmp_path / "session.toml"
    document = source + "".join(tables)
    manifest.write_text(document, encoding="utf-8")
    runner = CliRunner()
    args = ["runs", "import-recording", str(manifest)]
    inputs = runner.invoke(app, [*args, "--fingerprint-inputs"])
    assert inputs.exit_code == 0, inputs.output
    for i in range(1, 5):
        assert (
            json.loads(inputs.stdout)["files"][f"observed.watch_series.{i}"]
            == sha256((tmp_path / f"capture-{i}.json").read_bytes()).hexdigest()
        )
    saved = runner.invoke(app, [*args, "--runs-dir", str(tmp_path / "runs")])
    assert saved.exit_code == 0, saved.output
    run = Path(saved.stdout.strip())
    timeline = run / "timeline.jsonl"
    events = list(read_events(timeline))
    changes = [
        item
        for item in load_findings(run / "findings.json")
        if item.type.startswith("memory.watch_")
    ]
    assert [item.type for item in changes] == ["memory.watch_transition"] * 2
    assert [item.target["observed_capture"] for item in changes] == [2, 4]
    empty = tmp_path / "empty.jsonl"
    empty.touch()
    report = runner.invoke(
        app, ["timeline", "analyze", str(empty), str(timeline), "--format", "html"]
    )
    assert report.exit_code == 0, report.output
    for finding in changes:
        before, after = [int(ref.removeprefix("timeline#")) for ref in finding.evidence]
        assert (
            events[before].data["watch_capture"] == finding.target["previous_capture"]
        )
        assert events[after].data["watch_capture"] == finding.target["observed_capture"]
        assert events[before].data["sha256"] == finding.target["previous_sha256"]
        assert events[after].data["sha256"] == finding.target["sha256"]
        assert f'id="timeline-{before}"' in report.stdout
        assert f'id="timeline-{after}"' in report.stdout

    duplicate = WatchSeriesComparison()
    first, second = [int(ref.removeprefix("timeline#")) for ref in changes[0].evidence]
    duplicate.record(first, events[first])
    duplicate.record(first + 1, events[first])
    duplicate.record(second, events[second])
    assert not list(duplicate.changes())

    manifest.write_text(
        document.replace("12:00:00.2Z", "12:00:00.1Z"), encoding="utf-8"
    )
    rejected = runner.invoke(app, [*args, "--check"])
    assert rejected.exit_code == 1 and "strictly increasing" in rejected.stderr
