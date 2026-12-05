"""Diagnose the local workstation or the Linux KVM lab host."""

import os
import platform
import shutil
from pathlib import Path
from stat import S_ISCHR
from typing import Annotated, Literal

import typer
from pydantic import ValidationError

from snare.config import SnareSettings, ToolsConfig, load_config, missing_tools
from snare.external import run_tool
from snare.lab_preflight import LOCAL_QEMU_URIS, QUERY_TIMEOUT
from snare.models import Artifact

DoctorMode = Literal["offline", "lab"]
CheckStatus = Literal["pass", "fail", "warn", "skip"]
DEFAULT_TOOLS = ToolsConfig(
    volatility="vol", memprocfs="memprocfs", zeek="zeek", suricata="suricata"
)
CPU_INFO = Path("/proc/cpuinfo")
KVM_DEVICE = Path("/dev/kvm")
IOMMU_GROUPS = Path("/sys/kernel/iommu_groups")


class DoctorCheck(Artifact):
    name: str
    status: CheckStatus
    detail: str


class DoctorReport(Artifact):
    mode: DoctorMode
    host: str
    passed: bool
    checks: list[DoctorCheck]


def _configuration(
    configured: Path | None, mode: DoctorMode
) -> tuple[SnareSettings | None, DoctorCheck]:
    file = configured if configured is not None else Path("snare.toml")
    try:
        settings = load_config(file)
    except FileNotFoundError:
        if configured is None and mode == "offline":
            return None, DoctorCheck(
                name="configuration",
                status="skip",
                detail="No snare.toml found. Checking the default tool names.",
            )
        return None, DoctorCheck(
            name="configuration",
            status="fail",
            detail=f"{file} is missing. Use snare.example.toml as a starting point.",
        )
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        return None, DoctorCheck(
            name="configuration",
            status="fail",
            detail=f"{file} · {field}: {issue['msg']}",
        )
    except (OSError, ValueError) as error:
        return None, DoctorCheck(name="configuration", status="fail", detail=str(error))
    return settings, DoctorCheck(name="configuration", status="pass", detail=str(file))


def _cpu_check() -> DoctorCheck:
    try:
        flags: set[str] = set()
        for line in CPU_INFO.read_text(encoding="utf-8").splitlines():
            name, _, value = line.partition(":")
            if name.strip() == "flags":
                flags.update(value.split())
    except (OSError, UnicodeError) as error:
        return DoctorCheck(name="cpu.virtualization", status="warn", detail=str(error))
    virtualization = sorted(flags & {"vmx", "svm"})
    if virtualization:
        return DoctorCheck(
            name="cpu.virtualization",
            status="pass",
            detail="Visible flags " + ", ".join(virtualization),
        )
    return DoctorCheck(
        name="cpu.virtualization",
        status="warn",
        detail="No VT-x or AMD-V flag visible in /proc/cpuinfo.",
    )


def _kvm_check() -> DoctorCheck:
    try:
        if not S_ISCHR(KVM_DEVICE.stat().st_mode):
            raise ValueError("/dev/kvm is not a character device.")
        descriptor = os.open(KVM_DEVICE, os.O_RDWR)
        os.close(descriptor)
    except (OSError, ValueError) as error:
        return DoctorCheck(name="kvm", status="fail", detail=str(error))
    return DoctorCheck(
        name="kvm", status="pass", detail="/dev/kvm is accessible to this user."
    )


def _iommu_check() -> DoctorCheck:
    try:
        count = sum(
            entry.name.isdecimal() and entry.is_dir()
            for entry in IOMMU_GROUPS.iterdir()
        )
    except OSError:
        count = 0
    if count:
        return DoctorCheck(
            name="iommu", status="pass", detail=f"{count} IOMMU groups visible."
        )
    return DoctorCheck(
        name="iommu",
        status="warn",
        detail="No IOMMU groups visible. Groups are needed for PCI device assignment.",
    )


def _libvirt_check(settings: SnareSettings | None) -> DoctorCheck:
    if settings is None:
        return DoctorCheck(
            name="libvirt", status="skip", detail="A valid configuration is required."
        )
    uri = settings.libvirt.uri
    if uri not in LOCAL_QEMU_URIS:
        return DoctorCheck(
            name="libvirt",
            status="fail",
            detail="Use a local qemu:///system or qemu:///session URI.",
        )
    executable = shutil.which("virsh")
    if executable is None:
        return DoctorCheck(
            name="libvirt", status="fail", detail="virsh is unavailable on PATH."
        )
    try:
        connected = run_tool(
            [executable, "--readonly", "--connect", uri, "uri"],
            label="virsh uri",
            timeout=QUERY_TIMEOUT,
        ).strip()
        if connected != uri:
            raise ValueError("virsh returned an unexpected connection URI.")
    except (OSError, ValueError) as error:
        return DoctorCheck(name="libvirt", status="fail", detail=str(error))
    return DoctorCheck(
        name="libvirt", status="pass", detail=f"Read-only connection to {uri}."
    )


def diagnose_host(config: Path | None, mode: DoctorMode) -> DoctorReport:
    host = platform.system()
    settings, configuration = _configuration(config, mode)
    checks = [configuration]
    tools = settings.tools if settings is not None else DEFAULT_TOOLS
    config_dir = (
        (config or Path("snare.toml")).resolve().parent if settings else Path.cwd()
    )
    unavailable = missing_tools(tools, config_dir)
    checks.extend(
        DoctorCheck(
            name=f"tools.{name}",
            status="warn" if name in unavailable else "pass",
            detail=f"{command} is unavailable."
            if name in unavailable
            else f"{command} is available.",
        )
        for name, command in tools
    )
    if mode == "lab":
        checks.append(
            DoctorCheck(
                name="lab.platform",
                status="pass" if host == "Linux" else "fail",
                detail="Linux host"
                if host == "Linux"
                else "The KVM lab requires a Linux host.",
            )
        )
        if host == "Linux":
            checks.extend(
                [_cpu_check(), _kvm_check(), _iommu_check(), _libvirt_check(settings)]
            )
        else:
            checks.extend(
                DoctorCheck(
                    name=name, status="skip", detail="Check on the Linux lab host."
                )
                for name in ("cpu.virtualization", "kvm", "iommu", "libvirt")
            )
    return DoctorReport(
        mode=mode,
        host=host,
        passed=all(check.status != "fail" for check in checks),
        checks=checks,
    )


def doctor(
    config: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    mode: Annotated[
        DoctorMode, typer.Option(help="Check offline or Linux lab readiness.")
    ] = "offline",
    output_format: Annotated[
        Literal["text", "json"], typer.Option("--format")
    ] = "text",
) -> None:
    """Check local configuration, external tools and optional KVM lab access."""
    report = diagnose_host(config, mode)
    if output_format == "json":
        typer.echo(report.model_dump_json(indent=2))
    else:
        typer.echo(f"Snare {mode} checks on {report.host}")
        for check in report.checks:
            typer.echo(f"{check.status.upper():4} {check.name}  {check.detail}")
    if not report.passed:
        raise typer.Exit(1)
