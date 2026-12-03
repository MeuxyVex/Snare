import hashlib
import shutil
from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.run_fingerprint import FingerprintChanges, RunFingerprint
from snare.runs import load_run, save_run

FIXTURE = Path(__file__).parent / "fixtures" / "detectors" / "v1"


def test_fingerprint_detects_changes_after_copying_a_run(tmp_path: Path) -> None:
    run = save_run(
        tmp_path / "original",
        load_run(FIXTURE / "metadata.json"),
        read_events(FIXTURE / "observed.jsonl"),
        [],
    )
    runner = CliRunner()
    snapshot = runner.invoke(app, ["runs", "fingerprint", str(run)])
    assert snapshot.exit_code == 0, snapshot.output
    fingerprint = RunFingerprint.model_validate_json(snapshot.stdout)
    assert fingerprint.run_id == run.name
    assert (
        fingerprint.files["timeline.jsonl"]
        == hashlib.sha256((run / "timeline.jsonl").read_bytes()).hexdigest()
    )

    proof = tmp_path / "fingerprint.json"
    proof.write_text(snapshot.stdout, encoding="utf-8-sig")
    copied = shutil.copytree(run, tmp_path / "copy" / run.name)
    args = ["runs", "fingerprint", str(copied), "--against", str(proof)]
    check = runner.invoke(app, args)
    assert check.exit_code == 0, check.output
    assert FingerprintChanges.model_validate_json(check.stdout).matches

    (copied / "metadata.json").unlink()
    with (copied / "timeline.jsonl").open("ab") as stream:
        stream.write(b"\n")
    (copied / "markers.jsonl").touch()
    check = runner.invoke(app, args)
    assert check.exit_code == 1
    changes = FingerprintChanges.model_validate_json(check.stdout)
    assert not changes.matches
    assert changes.changed == ["timeline.jsonl"]
    assert changes.missing == ["metadata.json"]
    assert changes.added == ["markers.jsonl"]
