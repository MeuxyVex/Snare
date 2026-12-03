import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from snare.cli import app

RUNNER = CliRunner()
CONFIG = Path(__file__).resolve().parents[1] / "snare.example.toml"
DOMAIN = """
<domain type="kvm">
  <name>snare-windows</name>
  <uuid>4fc3bbe1-7c43-4939-8bbd-15aeec53004d</uuid>
  <devices>
    <disk type="file" device="disk">
      <driver name="qemu" type="qcow2"/>
      <source file="/var/lib/libvirt/images/snare.qcow2"/>
      <target dev="sda" bus="sata"/>
      <backingStore/>
    </disk>
    <disk type="file" device="cdrom"><target dev="sdb" bus="sata"/></disk>
  </devices>
</domain>
"""
SNAPSHOT = (
    '<domainsnapshot><name>clean</name><state>shutoff</state><memory snapshot="no"/>'
    f'<disks><disk name="sda" snapshot="internal"/></disks>{DOMAIN}</domainsnapshot>'
)


def test_baseline_checks_work_from_xml_without_libvirt(tmp_path: Path) -> None:
    domain = tmp_path / "domain.xml"
    snapshot = tmp_path / "snapshot.xml"
    domain.write_text(DOMAIN, encoding="utf-8")
    snapshot.write_text(SNAPSHOT, encoding="utf-8")
    response = RUNNER.invoke(app, ["vm", "check-baseline", str(domain), str(snapshot)])
    assert response.exit_code == 0, response.output
    assert "Offline baseline XML checks passed" in response.stdout


@pytest.mark.parametrize(
    ("domain_change", "snapshot_change", "message"),
    [
        (
            DOMAIN.replace("snare.qcow2", "other.qcow2"),
            SNAPSHOT,
            "system disk path or target differs",
        ),
        (
            DOMAIN.replace(
                '<target dev="sdb"',
                '<source file="/var/lib/install.iso"/><target dev="sdb"',
            ),
            SNAPSHOT,
            "mounted installation media",
        ),
        (
            DOMAIN,
            SNAPSHOT.replace('snapshot="internal"', 'snapshot="external"'),
            "internal snapshot",
        ),
        (
            DOMAIN,
            SNAPSHOT.replace('snapshot="no"', 'snapshot="external"'),
            "includes memory state",
        ),
        (
            DOMAIN.replace(
                "<backingStore/>",
                '<backingStore type="file"><source file="/tmp/base"/></backingStore>',
            ),
            SNAPSHOT,
            "backing store",
        ),
    ],
)
def test_baseline_rejects_unsupported_or_changed_layout(
    tmp_path: Path, domain_change: str, snapshot_change: str, message: str
) -> None:
    domain, snapshot = tmp_path / "domain.xml", tmp_path / "snapshot.xml"
    domain.write_text(domain_change, encoding="utf-8")
    snapshot.write_text(snapshot_change, encoding="utf-8")
    response = RUNNER.invoke(app, ["vm", "check-baseline", str(domain), str(snapshot)])
    assert response.exit_code == 1
    assert message in response.stdout


def test_preflight_can_apply_the_same_layout_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replies = {
        ("domstate", "snare-windows"): "shut off",
        ("dumpxml", "snare-windows", "--inactive"): DOMAIN.replace(
            "snare.qcow2", "changed.qcow2"
        ),
        ("snapshot-dumpxml", "snare-windows", "clean"): SNAPSHOT,
    }
    monkeypatch.setattr("snare.lab_preflight.shutil.which", lambda _: "virsh")
    monkeypatch.setattr(
        "snare.lab_preflight._query", lambda _, __, *args: replies[args]
    )
    result = RUNNER.invoke(
        app, ["vm", "preflight", "--config", str(CONFIG), "--check-layout"]
    )
    assert result.exit_code == 1, result.output
    checks = json.loads(result.stdout)["checks"]
    assert checks["saved_domain"] == []
    assert checks["clean_snapshot"] == []
    assert "system disk path or target differs" in checks["baseline_layout"][0]
