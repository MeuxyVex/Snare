"""Read-only preflight for Snare's local offline libvirt guest."""

import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated
from uuid import UUID
from xml.etree.ElementTree import Element, ParseError

import typer

from snare.config import SnareSettings, load_config
from snare.external import run_tool
from snare.lab_baseline import baseline_layout_issues
from snare.vm_isolation import GUEST_NAME_PATTERN, device_issues, parse_domain_xml

LOCAL_QEMU_URIS = {"qemu:///system", "qemu:///session"}
QUERY_TIMEOUT = 10


def _query(executable: str, uri: str, *command: str) -> str:
    return run_tool(
        [executable, "--readonly", "--connect", uri, *command],
        label=f"virsh {command[0]}",
        timeout=QUERY_TIMEOUT,
    )


def _check_domain(domain: Element, expected_name: str) -> list[str]:
    issues = device_issues(domain)
    if domain.findtext("name") != expected_name:
        issues.append("Domain name does not match the configured guest.")
    return issues


@dataclass(frozen=True)
class GuestInspection:
    state: str
    checks: dict[str, list[str]]
    executable: str
    uri: str
    uuid: str | None

    def current_state(self, domain_uuid: str) -> str:
        return _query(self.executable, self.uri, "domstate", domain_uuid).strip()

    def verified_uuid(self) -> str:
        issues = [issue for group in self.checks.values() for issue in group]
        if issues:
            raise ValueError("Lab preflight failed. " + " ".join(issues))
        if self.uuid is None:
            raise ValueError(
                "The guest definitions and baseline must share the same UUID."
            )
        return str(UUID(self.uuid))

    def has_managed_save(self, domain_uuid: str) -> bool:
        saved = _query(
            self.executable,
            self.uri,
            "list",
            "--inactive",
            "--with-managed-save",
            "--uuid",
        )
        return domain_uuid in saved.lower().split()

    def has_internal_snapshot(self, domain_uuid: str, name: str) -> bool:
        snapshots = _query(
            self.executable,
            self.uri,
            "snapshot-list",
            domain_uuid,
            "--internal",
            "--inactive",
            "--name",
        )
        return name in snapshots.splitlines()

    def current_snapshot(self, domain_uuid: str) -> str:
        return _query(
            self.executable, self.uri, "snapshot-current", domain_uuid, "--name"
        ).strip()


def inspect_guest(
    settings: SnareSettings, *, check_layout: bool = False
) -> GuestInspection:
    uri, name, snapshot_name = (
        settings.libvirt.uri,
        settings.vm.name,
        settings.vm.clean_snapshot,
    )
    if uri not in LOCAL_QEMU_URIS:
        raise ValueError(
            "Preflight requires a local qemu:///system or qemu:///session URI."
        )
    if settings.network.default_mode != "cut":
        raise ValueError(
            "Preflight applies to the offline guest with network.default_mode=cut."
        )
    if not re.fullmatch(GUEST_NAME_PATTERN, name) or not re.fullmatch(
        GUEST_NAME_PATTERN, snapshot_name
    ):
        raise ValueError("VM and snapshot names must use letters, digits, ., _, or -.")
    if name.isdecimal():
        raise ValueError("Use a VM name rather than a numeric libvirt domain ID.")

    executable = shutil.which("virsh")
    if executable is None:
        raise ValueError(
            "virsh is unavailable. Run preflight on the configured Linux lab host."
        )

    state = _query(executable, uri, "domstate", name).strip()
    if not state:
        raise ValueError("virsh did not report a guest state.")
    saved = parse_domain_xml(_query(executable, uri, "dumpxml", name, "--inactive"))
    checks = {"saved_domain": _check_domain(saved, name)}
    effective_uuid = None
    if state != "shut off":
        effective = parse_domain_xml(_query(executable, uri, "dumpxml", name))
        checks["effective_domain"] = _check_domain(effective, name)
        effective_uuid = effective.findtext("uuid")

    snapshot = parse_domain_xml(
        _query(executable, uri, "snapshot-dumpxml", name, snapshot_name)
    )
    if snapshot.tag != "domainsnapshot" or snapshot.findtext("name") != snapshot_name:
        raise ValueError("virsh did not return the configured snapshot.")
    baseline_issues = []
    if snapshot.findtext("state") != "shutoff":
        baseline_issues.append(
            "Baseline snapshot was not captured while the guest was shut off."
        )
    baseline = snapshot.find("domain")
    if baseline is None:
        baseline_issues.append("Baseline snapshot has no saved domain definition.")
    else:
        baseline_issues.extend(_check_domain(baseline, name))
    checks["clean_snapshot"] = baseline_issues
    if check_layout:
        checks["baseline_layout"] = baseline_layout_issues(saved, snapshot)
    saved_uuid = saved.findtext("uuid")
    baseline_uuid = baseline.findtext("uuid") if baseline is not None else None
    identity = (
        saved_uuid
        if saved_uuid == baseline_uuid
        and (state == "shut off" or saved_uuid == effective_uuid)
        else None
    )
    return GuestInspection(state, checks, executable, uri, identity)


def preflight(
    config: Annotated[
        Path, typer.Option("--config", "-c", help="Path to the Snare TOML file.")
    ] = Path("snare.toml"),
    check_layout: Annotated[
        bool,
        typer.Option(help="Also check the documented single-disk baseline layout."),
    ] = False,
) -> None:
    """Check saved and active VM configuration and the clean snapshot."""
    try:
        settings = load_config(config)
        guest = inspect_guest(settings, check_layout=check_layout)
    except (OSError, ParseError, ValueError) as error:
        typer.echo(f"Unable to check the lab guest: {error}", err=True)
        raise typer.Exit(1) from error
    result = {
        "guest": settings.vm.name,
        "state": guest.state,
        "snapshot": settings.vm.clean_snapshot,
        "passed": not any(guest.checks.values()),
        "checks": guest.checks,
    }
    typer.echo(json.dumps(result, indent=2))
    if any(guest.checks.values()):
        raise typer.Exit(1)
