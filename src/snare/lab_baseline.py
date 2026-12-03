"""Validate the disk layout for the documented offline lab baseline."""

from pathlib import Path, PurePosixPath
from typing import Annotated
from xml.etree.ElementTree import Element, ParseError

import typer

from snare.vm_isolation import device_issues, parse_domain_xml

XmlFile = Annotated[Path, typer.Argument(exists=True, dir_okay=False)]


def _system_disk(
    domain: Element, label: str, issues: list[str]
) -> tuple[str, str] | None:
    devices = domain.findall("./devices/disk")
    if any(
        disk.get("device") == "cdrom" and disk.find("./source[@file]") is not None
        for disk in devices
    ):
        issues.append(f"{label} has mounted installation media.")
    if any(
        domain.find(path) is not None
        for path in (
            "./os[@firmware='efi']",
            "./os/loader[@type='pflash']",
            "./os/nvram",
            "./devices/tpm",
        )
    ):
        issues.append(f"{label} has UEFI or TPM state outside the baseline layout.")
    disks = [disk for disk in devices if disk.get("device") != "cdrom"]
    if len(disks) != 1:
        issues.append(f"{label} must have one system disk for this baseline layout.")
        return None
    disk = disks[0]
    if (
        disk.get("device") != "disk"
        or disk.get("type") != "file"
        or disk.find("./driver[@type='qcow2']") is None
        or disk.find("readonly") is not None
        or disk.get("snapshot") not in {None, "internal"}
    ):
        issues.append(
            f"{label} must use a writable local qcow2 disk with internal snapshots."
        )
        return None
    backing = disk.find("backingStore")
    if (backing is not None and (backing.attrib or len(backing))) or disk.find(
        ".//dataStore"
    ) is not None:
        issues.append(f"{label} uses a backing store or external qcow2 data file.")
    source_node, target_node = disk.find("source"), disk.find("target")
    source = source_node.get("file", "") if source_node is not None else ""
    target = target_node.get("dev", "") if target_node is not None else ""
    path = PurePosixPath(source)
    if path.anchor != "/" or not path.name or ".." in path.parts or not target:
        issues.append(f"{label} has no valid local system disk path or target.")
        return None
    return target, source


def baseline_layout_issues(saved: Element, snapshot: Element) -> list[str]:
    """Check storage identity and internal snapshot metadata from libvirt XML."""
    if saved.tag != "domain" or snapshot.tag != "domainsnapshot":
        raise ValueError("Expected a domain definition and a libvirt snapshot export.")
    baseline = snapshot.find("domain")
    if baseline is None or baseline.find("devices") is None:
        return ["Baseline snapshot has no complete saved domain definition."]

    issues = []
    if not saved.findtext("name") or saved.findtext("name") != baseline.findtext(
        "name"
    ):
        issues.append("The snapshot and saved domain name differ.")
    if saved.findtext("uuid") != baseline.findtext("uuid"):
        issues.append("The snapshot and saved domain UUID differ.")
    if snapshot.findtext("state") != "shutoff":
        issues.append("This baseline layout requires a powered-off snapshot.")
    memory = snapshot.find("memory")
    if memory is not None and (memory.get("snapshot") != "no" or memory.get("file")):
        issues.append("The snapshot includes memory state.")
    if snapshot.find("snapshotDeleteInProgress") is not None:
        issues.append("Libvirt reports that a snapshot deletion is incomplete.")

    saved_disk = _system_disk(saved, "Saved domain", issues)
    baseline_disk = _system_disk(baseline, "Snapshot domain", issues)
    if (
        saved_disk is not None
        and baseline_disk is not None
        and saved_disk != baseline_disk
    ):
        issues.append(
            "The system disk path or target differs from the baseline snapshot."
        )
    layout = snapshot.find("disks")
    if layout is not None and baseline_disk is not None:
        target, path = baseline_disk
        entries = [
            node
            for node in layout.findall("disk")
            if node.get("name") in {target, path}
        ]
        if len(entries) != 1 or entries[0].get("snapshot") not in {None, "internal"}:
            issues.append("The system disk is not recorded as an internal snapshot.")
        elif entries[0].find("source") is not None:
            issues.append("The snapshot specifies a separate system disk image.")
    return issues


def check_baseline(domain: XmlFile, snapshot: XmlFile) -> None:
    """Check a saved domain and baseline snapshot from exported XML."""
    try:
        saved = parse_domain_xml(domain.read_bytes())
        exported = parse_domain_xml(snapshot.read_bytes())
        issues = baseline_layout_issues(saved, exported)
        issues.extend(f"Saved domain: {issue}" for issue in device_issues(saved))
        if (baseline := exported.find("domain")) is not None:
            issues.extend(
                f"Snapshot domain: {issue}" for issue in device_issues(baseline)
            )
    except (OSError, ParseError, ValueError) as error:
        typer.echo(f"Unable to check baseline XML: {error}", err=True)
        raise typer.Exit(1) from error
    if issues:
        for issue in issues:
            typer.echo(issue)
        raise typer.Exit(1)
    typer.echo("Offline baseline XML checks passed.")
