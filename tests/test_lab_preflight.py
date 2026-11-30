import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from snare.cli import app

RUNNER = CliRunner()
CONFIG = Path(__file__).resolve().parents[1] / "snare.example.toml"
DOMAIN = "<domain><name>snare-windows</name><devices/></domain>"
SNAPSHOT = (
    f"<domainsnapshot><name>clean</name><state>shutoff</state>{DOMAIN}</domainsnapshot>"
)


def test_preflight_checks_saved_definition_and_snapshot_read_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executable = "/usr/bin/virsh"
    prefix = [executable, "--readonly", "--connect", "qemu:///system"]
    expected = {
        ("domstate", "snare-windows"): "shut off\n",
        ("dumpxml", "snare-windows", "--inactive"): DOMAIN,
        ("snapshot-dumpxml", "snare-windows", "clean"): SNAPSHOT,
    }
    called = []

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert args[:4] == prefix
        assert kwargs["timeout"] == 10
        assert kwargs["check"] is True
        command = tuple(args[4:])
        called.append(command)
        return subprocess.CompletedProcess(args, 0, stdout=expected[command])

    monkeypatch.setattr("snare.lab_preflight.shutil.which", lambda _: executable)
    monkeypatch.setattr("snare.external.subprocess.run", run)
    result = RUNNER.invoke(app, ["vm", "preflight", "--config", str(CONFIG)])
    assert result.exit_code == 0, result.output
    assert called == list(expected)
    assert json.loads(result.stdout)["passed"] is True


def test_preflight_reports_active_and_snapshot_drift(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unsafe = DOMAIN.replace(
        "<devices/>", '<devices><interface type="network"/></devices>'
    )
    replies = {
        ("domstate", "snare-windows"): "running",
        ("dumpxml", "snare-windows", "--inactive"): DOMAIN,
        ("dumpxml", "snare-windows"): unsafe,
        ("snapshot-dumpxml", "snare-windows", "clean"): SNAPSHOT.replace(
            "shutoff", "running"
        ),
    }
    monkeypatch.setattr("snare.lab_preflight.shutil.which", lambda _: "/usr/bin/virsh")
    monkeypatch.setattr(
        "snare.lab_preflight._query", lambda _, __, *command: replies[command]
    )

    result = RUNNER.invoke(app, ["vm", "preflight", "--config", str(CONFIG)])

    assert result.exit_code == 1
    document = json.loads(result.stdout)
    assert not document["passed"]
    assert document["checks"]["saved_domain"] == []
    assert "Guest network interface" in document["checks"]["effective_domain"][0]
    assert "while the guest was shut off" in document["checks"]["clean_snapshot"][0]


def test_preflight_rejects_remote_libvirt_before_querying(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = tmp_path / "snare.toml"
    config.write_text(
        CONFIG.read_text(encoding="utf-8").replace(
            "qemu:///system", "qemu+ssh://example/system"
        ),
        encoding="utf-8",
    )

    def unexpected(*_: object) -> None:
        pytest.fail("Remote configuration attempted to locate virsh")

    monkeypatch.setattr("snare.lab_preflight.shutil.which", unexpected)
    result = RUNNER.invoke(app, ["vm", "preflight", "--config", str(config)])
    assert result.exit_code == 1
    assert "requires a local" in result.stderr
