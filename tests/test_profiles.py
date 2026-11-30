import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from snare.cli import app

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "detectors" / "v1"
PROFILE = FIXTURE / "profile.yaml"
RUNNER = CliRunner()


def test_demo_profile_validates_against_exported_schema(tmp_path: Path) -> None:
    checked = RUNNER.invoke(app, ["profile", "check", str(PROFILE)])
    assert checked.exit_code == 0, checked.output
    assert "synthetic-demo 1.0" in checked.stdout

    exported = RUNNER.invoke(app, ["schema", "export", "--output-dir", str(tmp_path)])
    assert exported.exit_code == 0, exported.output
    name = "profile.schema.json"
    schema = (tmp_path / name).read_text(encoding="utf-8")
    assert schema == (ROOT / "schemas" / name).read_text(encoding="utf-8")
    Draft202012Validator(json.loads(schema)).validate(
        yaml.safe_load(PROFILE.read_text(encoding="utf-8"))
    )


@pytest.mark.parametrize(
    ("contents", "diagnostic"),
    [
        ("rules: [", "line 1"),
        (
            "game: demo\nversion: '1'\n"
            "rules: [{when: {type: memory.image_changed}, means: unknown}]",
            "rules.0.means",
        ),
    ],
)
def test_invalid_profile_reports_a_location(
    tmp_path: Path, contents: str, diagnostic: str
) -> None:
    profile = tmp_path / "invalid.yaml"
    profile.write_text(contents, encoding="utf-8")
    result = RUNNER.invoke(app, ["profile", "check", str(profile)])
    assert result.exit_code == 1
    assert diagnostic in result.stderr
    assert not result.stdout


def test_profile_labels_live_in_analysis_outputs_and_saved_report(
    tmp_path: Path,
) -> None:
    inputs = [
        str(FIXTURE / "baseline.jsonl"),
        str(FIXTURE / "observed.jsonl"),
        "--profile",
        str(PROFILE),
    ]
    result = RUNNER.invoke(app, ["timeline", "analyze", *inputs])
    assert result.exit_code == 0, result.output
    actual = json.loads(result.stdout)
    expected = json.loads((FIXTURE / "expected-findings.json").read_bytes())
    expected[1]["behaviour"] = "memory_patch"
    assert actual == expected

    saved = RUNNER.invoke(
        app,
        [
            "timeline",
            "save-run",
            *inputs,
            "--metadata",
            str(FIXTURE / "metadata.json"),
            "--runs-dir",
            str(tmp_path),
        ],
    )
    assert saved.exit_code == 0, saved.output
    directory = saved.stdout.strip()
    assert json.loads((Path(directory) / "findings.json").read_bytes()) == expected
    report = RUNNER.invoke(app, ["report", "run", directory])
    assert report.exit_code == 0, report.output
    assert "memory_patch" in report.stdout
    assert 'href="#timeline-3"' in report.stdout
