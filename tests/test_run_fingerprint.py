import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest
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


def test_real_cosign_verifies_transferred_run_and_rejects_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executable = os.environ.get("SNARE_TEST_COSIGN")
    if not executable:
        pytest.skip("Set SNARE_TEST_COSIGN to run against a real Cosign executable")
    monkeypatch.setenv("COSIGN_PASSWORD", "snare-test-only")
    for name in ("trusted", "unrelated"):
        subprocess.run(
            [executable, "generate-key-pair", "--output-key-prefix", name],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            timeout=30,
        )
    original = save_run(
        tmp_path / "original",
        load_run(FIXTURE / "metadata.json"),
        read_events(FIXTURE / "observed.jsonl"),
        [],
    )
    copied = shutil.copytree(original, tmp_path / "copied" / original.name)
    runner = CliRunner()
    fingerprint = runner.invoke(app, ["runs", "fingerprint", str(original)])
    assert fingerprint.exit_code == 0, fingerprint.output
    proof = tmp_path / "fingerprint.json"
    proof.write_text(fingerprint.stdout, encoding="utf-8-sig")
    bundle = tmp_path / "fingerprint.sigstore.json"
    sign = [
        "runs",
        "sign-fingerprint",
        str(proof),
        "--key",
        str(tmp_path / "trusted.key"),
        "--bundle",
        str(bundle),
        "--cosign",
        executable,
    ]
    signed = runner.invoke(app, sign)
    assert signed.exit_code == 0, signed.output
    original_bundle = bundle.read_bytes()
    duplicate = runner.invoke(app, sign)
    assert duplicate.exit_code == 1 and bundle.read_bytes() == original_bundle
    verify = [
        "runs",
        "verify-signature",
        str(copied),
        str(proof),
        "--bundle",
        str(bundle),
        "--cosign",
        executable,
    ]
    trusted_args = [*verify, "--key", str(tmp_path / "trusted.pub")]
    verified = runner.invoke(app, trusted_args)
    assert verified.exit_code == 0, verified.output
    assert FingerprintChanges.model_validate_json(verified.stdout).matches

    wrong = runner.invoke(app, [*verify, "--key", str(tmp_path / "unrelated.pub")])
    assert wrong.exit_code == 1 and not wrong.stdout
    raw = proof.read_bytes()
    proof.write_bytes(raw + b"\n")
    altered = runner.invoke(app, trusted_args)
    assert (
        altered.exit_code == 1
        and "Cosign signature verification failed" in altered.stderr
    )
    proof.write_bytes(raw)

    (copied / "findings.json").write_text("[]\n\n", encoding="utf-8")
    modified = runner.invoke(app, trusted_args)
    assert modified.exit_code == 1, modified.output
    result = FingerprintChanges.model_validate_json(modified.stdout)
    assert result.changed == ["findings.json"] and not result.matches
