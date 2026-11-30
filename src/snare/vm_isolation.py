"""Check a domain XML export against the offline lab's device rules."""

from pathlib import Path
from typing import Annotated
from xml.etree.ElementTree import (
    Element,
    ParseError,
    TreeBuilder,
    XMLParser,
    fromstring,
)

import typer

GUEST_NAME_PATTERN = r"[A-Za-z0-9][A-Za-z0-9_.-]*"


class _DomainTreeBuilder(TreeBuilder):
    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise ValueError("Domain XML must not contain a document type declaration.")


def parse_domain_xml(xml: bytes | str) -> Element:
    return fromstring(xml, parser=XMLParser(target=_DomainTreeBuilder()))


def device_issues(document: Element) -> list[str]:
    if document.tag != "domain":
        raise ValueError("Expected a libvirt domain XML document.")

    issues = []
    if document.find("devices") is None:
        issues.append("Domain XML has no devices section to check.")
    if any(child.tag.startswith("{") for child in document):
        issues.append("Domain extensions are outside the offline guest policy.")

    blocked = {
        "interface": "Guest network interface",
        "filesystem": "Host file sharing",
        "hostdev": "Host device passthrough",
        "redirdev": "Host device redirection",
        "channel": "Host-to-guest channel",
        "vsock": "Host-to-guest socket",
        "shmem": "Host shared memory",
    }
    for device, label in blocked.items():
        if document.find(f"./devices/{device}") is not None:
            issues.append(f"{label} is enabled.")

    for tag in ("serial", "parallel", "console"):
        if any(
            device.get("type") not in {"pty", "null"}
            for device in document.findall(f"./devices/{tag}")
        ):
            issues.append(
                f"A {tag} device uses a transport outside the local console policy."
            )

    for disk in document.findall("./devices/disk"):
        if disk.get("type") != "file" or any(
            set(source.attrib) - {"file", "startupPolicy", "index"}
            for source in disk.iter("source")
        ):
            issues.append("A disk uses a source outside the local file policy.")

    for graphics in document.findall("./devices/graphics"):
        listeners = graphics.findall("listen")
        if (
            graphics.get("type") not in {"spice", "vnc"}
            or graphics.get("listen")
            or graphics.get("autoport") not in {None, "no"}
            or len(listeners) != 1
            or listeners[0].attrib != {"type": "none"}
            or any(
                graphics.get(port) not in {None, "-1"} for port in ("port", "tlsPort")
            )
        ):
            issues.append("The graphics console must not expose a listener.")
        if graphics.get("type") == "spice" and (
            graphics.find("./clipboard[@copypaste='no']") is None
            or graphics.find("./filetransfer[@enable='no']") is None
        ):
            issues.append("Disable SPICE clipboard sharing and file transfer.")
    return issues


def isolation_issues(path: Path) -> list[str]:
    return device_issues(parse_domain_xml(path.read_bytes()))


def check_xml(
    xml: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
) -> None:
    """Check a saved domain definition before booting the offline guest."""
    try:
        issues = isolation_issues(xml)
    except (OSError, ParseError, ValueError) as error:
        typer.echo(f"Unable to check domain XML: {error}", err=True)
        raise typer.Exit(1) from error
    if issues:
        for issue in issues:
            typer.echo(issue, err=True)
        raise typer.Exit(1)
    typer.echo("Offline device checks passed.")
