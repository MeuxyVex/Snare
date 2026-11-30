import json
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from snare.cli import app
from snare.compare import compare_findings
from snare.event_io import read_events
from snare.runs import load_findings, load_run, save_run
from snare.web.dashboard import create_dashboard

FIXTURE = Path(__file__).parent / "fixtures" / "detectors" / "v1"


def test_compare_counts_duplicates_and_ignores_local_identifiers() -> None:
    access, image, network = load_findings(FIXTURE / "expected-findings.json")
    repeat = access.model_copy(update={"id": "different", "evidence": ["timeline#9"]})
    changes = compare_findings([access, image], [repeat, access, network])
    assert changes.unchanged == [repeat]
    assert changes.added == [access, network]
    assert changes.removed == [image]


def test_saved_runs_compare_in_cli_and_dashboard(tmp_path: Path) -> None:
    metadata = load_run(FIXTURE / "metadata.json")
    baseline = metadata.model_copy(
        update={"run_id": "20261120-120000-baseline-a1b2c3d4", "mode": "baseline"}
    )
    left = save_run(tmp_path, baseline, read_events(FIXTURE / "baseline.jsonl"), [])
    findings = load_findings(FIXTURE / "expected-findings.json")
    right = save_run(
        tmp_path, metadata, read_events(FIXTURE / "observed.jsonl"), findings
    )

    cli = CliRunner()
    result = cli.invoke(app, ["compare", str(left), str(right)])
    assert result.exit_code == 0, result.output
    groups = json.loads(result.stdout)
    assert groups["added"] == [item.model_dump(mode="json") for item in findings]
    assert groups["removed"] == groups["unchanged"] == []
    same = cli.invoke(app, ["compare", str(right), str(right)])
    assert same.exit_code == 0, same.output
    same_groups = json.loads(same.stdout)
    assert same_groups["added"] == same_groups["removed"] == []
    assert len(same_groups["unchanged"]) == 3

    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        home = client.get("/")
        assert 'action="/compare"' in home.text
        page = client.get("/compare", params={"left": left.name, "right": right.name})
        assert page.status_code == 200
        assert 'Added <span class="muted">(3)' in page.text
        assert "No removed findings." in page.text
        assert f'href="/runs/{left.name}"' in page.text
        assert f'href="/runs/{right.name}"' in page.text
        invalid = client.get(
            "/compare", params={"left": "../outside", "right": right.name}
        )
        assert invalid.status_code == 404
