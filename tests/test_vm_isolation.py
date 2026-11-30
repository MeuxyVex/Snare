from pathlib import Path

import pytest
from typer.testing import CliRunner

from snare.cli import app

RUNNER = CliRunner()


def test_generated_guest_passes_offline_checks(tmp_path: Path) -> None:
    rendered = RUNNER.invoke(
        app, ["vm", "render-xml", "--disk", "/var/lib/libvirt/images/guest.qcow2"]
    )
    assert rendered.exit_code == 0, rendered.output
    file = tmp_path / "domain.xml"
    file.write_text(rendered.stdout, encoding="utf-8")

    checked = RUNNER.invoke(app, ["vm", "check-xml", str(file)])
    assert checked.exit_code == 0, checked.output


@pytest.mark.parametrize(
    ("device", "diagnostic"),
    [
        ('<interface type="network"/>', "Guest network interface"),
        ('<filesystem type="mount"/>', "Host file sharing"),
        ('<hostdev type="pci"/>', "Host device passthrough"),
        ('<graphics type="vnc"><listen type="address"/></graphics>', "must not expose"),
        (
            '<graphics type="spice"><listen type="none"/></graphics>',
            "Disable SPICE clipboard",
        ),
        ('<disk type="network"/>', "outside the local file policy"),
    ],
)
def test_device_policy_reports_isolation_drift(
    tmp_path: Path, device: str, diagnostic: str
) -> None:
    file = tmp_path / "domain.xml"
    file.write_text(f"<domain><devices>{device}</devices></domain>", encoding="utf-8")
    result = RUNNER.invoke(app, ["vm", "check-xml", str(file)])

    assert result.exit_code == 1
    assert diagnostic in result.stderr


def test_domain_check_rejects_document_type_declarations(tmp_path: Path) -> None:
    file = tmp_path / "domain.xml"
    file.write_text("<!DOCTYPE domain><domain/>", encoding="utf-8")
    result = RUNNER.invoke(app, ["vm", "check-xml", str(file)])
    assert result.exit_code == 1
    assert "document type declaration" in result.stderr
