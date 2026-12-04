import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Finding
from snare.profiles import ProfileExplanation, label_finding, load_profile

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


def test_profile_explain_preserves_rule_order_and_existing_labels(
    tmp_path: Path,
) -> None:
    profile = tmp_path / "selected.yaml"
    profile.write_text(
        """
game: demo
version: "1"
rules:
  - when: {type: access.cross_process, target: {pid: true}}
    means: esp
  - when: {type: access.cross_process, target: {detail: null}}
    means: radar
  - when:
      type: access.cross_process
      target: {pid: 1, note: null}
      destination: {pid: 42}
    means: memory_patch
  - when: {type: access.cross_process}
    means: injection
""",
        encoding="utf-8",
    )
    fixture = json.loads((FIXTURE / "expected-findings.json").read_bytes())
    original = Finding.model_validate(
        {
            **fixture[0],
            "type": "access.cross_process",
            "target": {"pid": 1, "note": None},
            "destination": {"pid": 42},
            "behaviour": "overlay",
        }
    )
    findings = tmp_path / "findings.json"
    findings.write_text(
        json.dumps([original.model_dump(mode="json")]), encoding="utf-8"
    )
    recorded = findings.read_bytes()
    result = RUNNER.invoke(app, ["profile", "explain", str(profile), str(findings)])
    assert result.exit_code == 0, result.output
    explanation = ProfileExplanation.model_validate_json(result.stdout)
    (row,) = explanation.findings
    assert row.recorded_behaviour == "overlay"
    assert [(rule.number, rule.means) for rule in row.matching_rules] == [
        (3, "memory_patch"),
        (4, "injection"),
    ]
    assert findings.read_bytes() == recorded
    rules = load_profile(profile)
    assert label_finding(original, rules) is original
    unlabeled = original.model_copy(update={"behaviour": None})
    assert label_finding(unlabeled, rules).behaviour == "memory_patch"
    unknown_actor = unlabeled.model_copy(update={"destination": None})
    assert label_finding(unknown_actor, rules).behaviour == "injection"


def test_timeline_analysis_honours_target_conditions(tmp_path: Path) -> None:
    profile = tmp_path / "targets.yaml"
    profile.write_text(
        """
game: demo
version: "1"
rules:
  - when: {type: network.suspicious_upload, target: {destination_ip: 192.0.2.20}}
    means: stealer
""",
        encoding="utf-8",
    )
    result = RUNNER.invoke(
        app,
        [
            "timeline",
            "analyze",
            str(FIXTURE / "baseline.jsonl"),
            str(FIXTURE / "observed.jsonl"),
            "--profile",
            str(profile),
        ],
    )
    assert result.exit_code == 0, result.output
    (network,) = (
        finding
        for finding in json.loads(result.stdout)
        if finding["type"] == "network.suspicious_upload"
    )
    assert network["behaviour"] == "stealer"
