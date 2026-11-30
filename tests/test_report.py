import json
from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app

FIXTURE = (
    Path(__file__).parent / "fixtures" / "detectors" / "v1" / "expected-findings.json"
)
RUNNER = CliRunner()


def test_offline_report_includes_synthetic_findings_and_evidence() -> None:
    result = RUNNER.invoke(app, ["report", "render", str(FIXTURE)])
    assert result.exit_code == 0, result.output
    page = result.stdout
    assert "<!doctype html>" in page
    assert "3 findings" in page
    assert 'class="medium">Medium</h2>' in page
    assert "<script" not in page
    assert "https://" not in page
    for finding in json.loads(FIXTURE.read_bytes()):
        assert f"<h3>{finding['type']}</h3>" in page
        assert f"<code>{finding['id']}</code>" in page
        assert f"<code>{finding['evidence'][0]}</code>" in page


def test_report_displays_metadata_and_escapes_untrusted_text(tmp_path: Path) -> None:
    metadata = tmp_path / "metadata.json"
    metadata.write_text(
        json.dumps(
            {
                "run_id": "20261130-120000-baseline-a1b2c3d4",
                "profile": "<img src=x onerror=alert(1)>",
                "mode": "baseline",
                "network": "cut",
                "started_at": "2026-11-30T12:00:00Z",
                "snare_version": "0.1.0",
            }
        ),
        encoding="utf-8",
    )
    result = RUNNER.invoke(
        app, ["report", "render", str(FIXTURE), "--metadata", str(metadata)]
    )
    assert result.exit_code == 0, result.output
    assert "20261130-120000-baseline-a1b2c3d4" in result.stdout
    assert "&lt;img src=x onerror=alert(1)&gt;" in result.stdout
    assert "<img" not in result.stdout


def test_report_rejects_invalid_findings_without_partial_output(tmp_path: Path) -> None:
    invalid = tmp_path / "findings.json"
    invalid.write_text("[{}]", encoding="utf-8")
    result = RUNNER.invoke(app, ["report", "render", str(invalid)])

    assert result.exit_code == 1
    assert not result.stdout
    assert "0.id:" in result.stderr


def test_report_links_available_evidence_and_marks_missing_events(
    tmp_path: Path,
) -> None:
    timeline = tmp_path / "observed.jsonl"
    first_three = (
        (FIXTURE.parent / "observed.jsonl").read_text(encoding="utf-8").splitlines()[:3]
    )
    third = json.loads(first_three[2])
    third["data"]["note"] = "<script>alert(1)</script>"
    first_three[2] = json.dumps(third)
    timeline.write_text("\n".join(first_three), encoding="utf-8")

    result = RUNNER.invoke(
        app, ["report", "render", str(FIXTURE), "--timeline", str(timeline)]
    )

    assert result.exit_code == 0, result.output
    assert 'href="#timeline-2"' in result.stdout
    assert '<article id="timeline-2">' in result.stdout
    assert "process.handle_open" in result.stdout
    assert "<script" not in result.stdout
    assert r"\u003cscript\u003e" in result.stdout
    assert result.stdout.count("Event unavailable") == 2
    assert 'href="#timeline-3"' not in result.stdout


def test_report_rejects_invalid_timeline_without_partial_output(tmp_path: Path) -> None:
    timeline = tmp_path / "bad.jsonl"
    timeline.write_text("not JSON", encoding="utf-8")
    result = RUNNER.invoke(
        app, ["report", "render", str(FIXTURE), "--timeline", str(timeline)]
    )

    assert result.exit_code == 1
    assert not result.stdout
    assert f"{timeline}:1:" in result.stderr
