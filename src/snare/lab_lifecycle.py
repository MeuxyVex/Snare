"""Manage the lifecycle of the configured local offline guest."""

import json
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic, monotonic_ns, sleep
from typing import Annotated, Literal, NoReturn
from xml.etree.ElementTree import ParseError

import typer

from snare.config import load_config
from snare.external import run_tool
from snare.lab_preflight import GuestInspection, inspect_guest
from snare.models import Event

ConfigOption = Annotated[Path, typer.Option("--config", "-c")]
WaitOption = Annotated[
    int, typer.Option(min=1, max=300, help="Seconds to wait for the requested state.")
]
EventOption = Annotated[
    bool,
    typer.Option("--event", help="Print the verified action as an Event JSONL row."),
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


def _report_action(
    action: str,
    guest: str,
    domain_uuid: str,
    state: str,
    *,
    event: bool,
    previous_state: str,
    snapshot: str | None = None,
) -> None:
    result = {"guest": guest, "guest_uuid": domain_uuid, "state": state}
    if snapshot is not None:
        result["snapshot"] = snapshot
    if event:
        typer.echo(
            Event(
                t_ns=monotonic_ns(),
                wall_time=datetime.now(UTC),
                source="orchestrator",
                kind=f"vm.{action}",
                data={**result, "previous_state": previous_state},
            ).model_dump_json()
        )
    else:
        typer.echo(json.dumps(result))


def start_guest(
    config: ConfigOption = Path("snare.toml"),
    timeout: WaitOption = 60,
    event: EventOption = False,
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
    _report_action(
        "start",
        settings.vm.name,
        domain_uuid,
        "running",
        event=event,
        previous_state=guest.state,
    )


def stop_guest(
    config: ConfigOption = Path("snare.toml"),
    timeout: WaitOption = 60,
    event: EventOption = False,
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
    _report_action(
        "stop",
        settings.vm.name,
        domain_uuid,
        "shut off",
        event=event,
        previous_state=state,
    )


def _change_execution_state(
    config: Path, action: Literal["pause", "resume"], timeout: int, *, event: bool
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
    _report_action(
        action, settings.vm.name, domain_uuid, after, event=event, previous_state=before
    )


def pause_guest(
    config: ConfigOption = Path("snare.toml"),
    timeout: WaitOption = 60,
    event: EventOption = False,
) -> None:
    """Pause the verified offline guest."""
    _change_execution_state(config, "pause", timeout, event=event)


def resume_guest(
    config: ConfigOption = Path("snare.toml"),
    timeout: WaitOption = 60,
    event: EventOption = False,
) -> None:
    """Recheck the paused guest's isolation and resume it."""
    _change_execution_state(config, "resume", timeout, event=event)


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
    event: EventOption = False,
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
    _report_action(
        "revert",
        settings.vm.name,
        domain_uuid,
        "shut off",
        event=event,
        previous_state=guest.state,
        snapshot=snapshot,
    )
