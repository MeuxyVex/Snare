import platform
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

import snare.doctor as diagnostics
from snare.cli import app
from snare.doctor import DoctorCheck, DoctorReport
from snare.lab_preflight import QUERY_TIMEOUT

EXAMPLE = Path(__file__).parents[1] / "snare.example.toml"


def _checks(report: DoctorReport) -> dict[str, DoctorCheck]:
    return {check.name: check for check in report.checks}


def test_offline_doctor_does_not_require_lab_or_external_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(shutil, "which", lambda _: None)
    runner = CliRunner()
    result = runner.invoke(app, ["doctor", "--format", "json"])
    assert result.exit_code == 0, result.output
    report = DoctorReport.model_validate_json(result.stdout)
    assert report.passed and report.host == "Windows"
    assert _checks(report)["configuration"].status == "skip"
    assert _checks(report)["tools.volatility"].status == "warn"
    assert "kvm" not in _checks(report)

    lab = runner.invoke(app, ["doctor", "--mode", "lab", "--config", str(EXAMPLE)])
    assert lab.exit_code == 1
    assert "FAIL lab.platform" in lab.stdout
    assert "SKIP kvm" in lab.stdout


def test_linux_lab_doctor_uses_only_readonly_local_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        shutil,
        "which",
        lambda command: "virsh" if command == "virsh" else None,
    )
    monkeypatch.setattr(
        diagnostics,
        "_kvm_check",
        lambda: DoctorCheck(name="kvm", status="pass", detail="Test access"),
    )
    cpuinfo = tmp_path / "cpuinfo"
    cpuinfo.write_text(
        "vendor_id : AuthenticAMD\nflags : svm sse4_2\n", encoding="utf-8"
    )
    groups = tmp_path / "groups"
    (groups / "42").mkdir(parents=True)
    (groups / "ignored").mkdir()
    monkeypatch.setattr(diagnostics, "CPU_INFO", cpuinfo)
    monkeypatch.setattr(diagnostics, "IOMMU_GROUPS", groups)

    calls = []

    def fake_tool(args: list[str], *, label: str, timeout: int) -> str:
        calls.append(args)
        assert label == "virsh uri" and timeout == QUERY_TIMEOUT
        return "qemu:///system\n"

    monkeypatch.setattr(diagnostics, "run_tool", fake_tool)
    report = diagnostics.diagnose_host(EXAMPLE, "lab")
    checks = _checks(report)
    assert report.passed
    assert checks["cpu.virtualization"].status == "pass"
    assert checks["iommu"].detail.startswith("1 IOMMU")
    assert checks["libvirt"].status == "pass"
    assert calls == [["virsh", "--readonly", "--connect", "qemu:///system", "uri"]]

    remote = tmp_path / "remote.toml"
    remote.write_text(
        EXAMPLE.read_text(encoding="utf-8").replace(
            "qemu:///system", "qemu+ssh://example.invalid/system"
        ),
        encoding="utf-8",
    )
    report = diagnostics.diagnose_host(remote, "lab")
    assert not report.passed
    assert _checks(report)["libvirt"].status == "fail"
    assert len(calls) == 1


def test_doctor_rejects_a_regular_kvm_path_and_reports_config_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    device = tmp_path / "kvm"
    device.touch()
    monkeypatch.setattr(diagnostics, "KVM_DEVICE", device)
    assert diagnostics._kvm_check().status == "fail"
    config = tmp_path / "invalid.toml"
    config.write_text('tools = "private payload"\n', encoding="utf-8")
    result = CliRunner().invoke(
        app, ["doctor", "--config", str(config), "--format", "json"]
    )
    assert result.exit_code == 1
    assert "private payload" not in result.stdout
    assert (
        _checks(DoctorReport.model_validate_json(result.stdout))["configuration"].status
        == "fail"
    )
