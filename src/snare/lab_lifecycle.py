"""Manage the lifecycle of the configured local offline guest."""

import json
from pathlib import Path
from time import monotonic, sleep
from typing import Annotated, Literal, NoReturn
from xml.etree.ElementTree import ParseError

import typer

from snare.config import load_config
from snare.external import run_tool
from snare.lab_preflight import GuestInspection, inspect_guest

ConfigOption = Annotated[Path, typer.Option("--config", "-c")]
WaitOption = Annotated[
    int, typer.Option(min=1, max=300, help="Seconds to wait for the requested state.")
]


def _lifecycle_command(
    guest: GuestInspection,
    action: str,
    domain_uuid: str,
    *options: str,
    timeout: int = 30,
) -> None:
    run_tool(
        [guest.executable, "--connect", guest.uri, action, domain_uuid, *options],
        label=f"virsh {action}",
        timeout=timeout,
    )


def _wait_for_state(
    guest: GuestInspection, domain_uuid: str, expected: str, timeout: int
) -> None:
    deadline = monotonic() + timeout
    while (state := guest.current_state(domain_uuid)) != expected:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise ValueError(
                f"Guest did not reach {expected!r} in {timeout} s (state: {state})."
            )
        sleep(min(remaining, 1))


def _lifecycle_error(action: str, error: Exception) -> NoReturn:
    typer.echo(f"Unable to {action} the lab guest: {error}", err=True)
    raise typer.Exit(1) from error


def start_guest(
    config: ConfigOption = Path("snare.toml"), timeout: WaitOption = 60
) -> None:
    """Start the verified offline guest and confirm it is running."""
    try:
        settings = load_config(config)
        guest = inspect_guest(settings, check_layout=True)
        domain_uuid = guest.verified_uuid()
        if guest.state != "shut off":
            raise ValueError(f"The guest must be shut off (state: {guest.state}).")
        if guest.has_managed_save(domain_uuid):
            raise ValueError(
                "The guest has a managed save image. Review it before starting."
            )
        if guest.current_state(domain_uuid) != "shut off":
            raise ValueError("The guest state changed during preflight.")

        _lifecycle_command(guest, "start", domain_uuid, "--paused")
        try:
            active = inspect_guest(settings, check_layout=True)
            if active.verified_uuid() != domain_uuid or active.state != "paused":
                raise ValueError(
                    "The active UUID or state differs from the expected paused guest."
                )
            if active.current_state(domain_uuid) != "paused":
                raise ValueError(
                    "The guest state changed after checking its active definition."
                )
        except (OSError, ParseError, ValueError) as error:
            raise ValueError(
                f"Check the paused guest in libvirt before resuming. {error}"
            ) from error
        _lifecycle_command(active, "resume", domain_uuid)
        _wait_for_state(active, domain_uuid, "running", timeout)
    except (OSError, ParseError, ValueError) as error:
        _lifecycle_error("start", error)
    typer.echo(
        json.dumps(
            {"guest": settings.vm.name, "guest_uuid": domain_uuid, "state": "running"}
        )
    )


def stop_guest(
    config: ConfigOption = Path("snare.toml"), timeout: WaitOption = 60
) -> None:
    """Request a graceful ACPI shutdown and wait for the guest to stop."""
    try:
        settings = load_config(config)
        guest = inspect_guest(settings)
        domain_uuid = guest.verified_uuid()
        state = guest.current_state(domain_uuid)
        if state == "running":
            _lifecycle_command(guest, "shutdown", domain_uuid, "--mode", "acpi")
        elif state not in {"in shutdown", "shut off"}:
            raise ValueError(
                f"The guest cannot shut down gracefully from state: {state}."
            )
        _wait_for_state(guest, domain_uuid, "shut off", timeout)
    except (OSError, ParseError, ValueError) as error:
        _lifecycle_error("stop", error)
    typer.echo(
        json.dumps(
            {"guest": settings.vm.name, "guest_uuid": domain_uuid, "state": "shut off"}
        )
    )


def _change_execution_state(
    config: Path, action: Literal["pause", "resume"], timeout: int
) -> None:
    before, after = (
        ("running", "paused") if action == "pause" else ("paused", "running")
    )
    try:
        settings = load_config(config)
        guest = inspect_guest(settings, check_layout=True)
        domain_uuid = guest.verified_uuid()
        state = guest.current_state(domain_uuid)
        if guest.state != before or state != before:
            raise ValueError(f"The guest must be {before} (state: {state}).")
        verb = "suspend" if action == "pause" else "resume"
        _lifecycle_command(guest, verb, domain_uuid)
        _wait_for_state(guest, domain_uuid, after, timeout)
    except (OSError, ParseError, ValueError) as error:
        _lifecycle_error(action, error)
    typer.echo(
        json.dumps(
            {"guest": settings.vm.name, "guest_uuid": domain_uuid, "state": after}
        )
    )


def pause_guest(
    config: ConfigOption = Path("snare.toml"), timeout: WaitOption = 60
) -> None:
    """Pause the verified offline guest."""
    _change_execution_state(config, "pause", timeout)


def resume_guest(
    config: ConfigOption = Path("snare.toml"), timeout: WaitOption = 60
) -> None:
    """Recheck the paused guest's isolation and resume it."""
    _change_execution_state(config, "resume", timeout)


def revert_guest(
    config: ConfigOption = Path("snare.toml"),
    discard_changes: Annotated[
        bool,
        typer.Option(
            help="Discard guest disk changes since the configured clean snapshot."
        ),
    ] = False,
    timeout: Annotated[
        int,
        typer.Option(min=1, max=3600, help="Maximum snapshot restore command time."),
    ] = 300,
) -> None:
    """Restore the configured internal baseline while the guest is shut off."""
    if not discard_changes:
        raise typer.BadParameter(
            "Pass --discard-changes to restore the clean snapshot."
        )
    try:
        settings = load_config(config)
        snapshot = settings.vm.clean_snapshot
        guest = inspect_guest(settings, check_layout=True)
        domain_uuid = guest.verified_uuid()
        if guest.state != "shut off":
            raise ValueError(f"The guest must be shut off (state: {guest.state}).")
        if guest.has_managed_save(domain_uuid):
            raise ValueError(
                "The guest has a managed save image. Review it before restoring."
            )
        if not guest.has_internal_snapshot(domain_uuid, snapshot):
            raise ValueError(
                "The baseline is not listed as a powered-off internal snapshot."
            )
        if guest.current_state(domain_uuid) != "shut off":
            raise ValueError("The guest state changed during preflight.")

        try:
            _lifecycle_command(
                guest, "snapshot-revert", domain_uuid, snapshot, timeout=timeout
            )
            restored = inspect_guest(settings, check_layout=True)
            if restored.verified_uuid() != domain_uuid or restored.state != "shut off":
                raise ValueError(
                    "The restored guest does not match the expected UUID or state."
                )
            if restored.current_snapshot(domain_uuid) != snapshot:
                raise ValueError(
                    "Libvirt did not report the configured baseline as current."
                )
        except (OSError, ParseError, ValueError) as error:
            raise ValueError(
                f"Check libvirt and the current snapshot before retrying. {error}"
            ) from error
    except (OSError, ParseError, ValueError) as error:
        _lifecycle_error("restore", error)
    typer.echo(
        json.dumps(
            {
                "guest": settings.vm.name,
                "guest_uuid": domain_uuid,
                "snapshot": snapshot,
                "state": "shut off",
            }
        )
    )
