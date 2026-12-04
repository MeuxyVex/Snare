"""Collect a benign reference session from the configured disconnected guest."""

from pathlib import Path
from time import sleep
from typing import Annotated, TextIO
from xml.etree.ElementTree import ParseError

import typer

from snare.acquisition.dump import capture_series
from snare.config import SnareSettings, load_config
from snare.lab_lifecycle import (
    ConfigOption,
    start_offline_guest,
    stop_offline_guest,
)
from snare.models import Event


def _write_event(log: TextIO, event: Event) -> None:
    log.write(event.model_dump_json() + "\n")
    log.flush()


def _record_reference(
    settings: SnareSettings,
    directory: Path,
    log: TextIO,
    *,
    count: int,
    interval: int,
    warmup: int,
    capture_timeout: int,
    state_timeout: int,
) -> None:
    domain_uuid, started = start_offline_guest(settings, timeout=state_timeout)
    failures: list[str] = []
    try:
        _write_event(log, started)
        if warmup:
            sleep(warmup)
        for capture in capture_series(
            settings,
            directory,
            count=count,
            interval=interval,
            timeout=capture_timeout,
            expected_uuid=domain_uuid,
        ):
            _write_event(log, capture)
    except (OSError, ParseError, ValueError) as error:
        failures.append(str(error))
    except KeyboardInterrupt:
        failures.append("Reference collection interrupted.")
    finally:
        try:
            stopped = stop_offline_guest(
                settings, timeout=state_timeout, expected_uuid=domain_uuid
            )
            _write_event(log, stopped)
        except (OSError, ParseError, ValueError) as error:
            failures.append(f"Could not confirm and record guest shutdown. {error}")
    if failures:
        raise ValueError(" ".join(failures))


def record_reference_command(
    output: Annotated[
        Path, typer.Argument(help="New directory for the reference session.")
    ],
    config: ConfigOption = Path("snare.toml"),
    count: Annotated[int, typer.Option(min=1, help="Number of memory captures.")] = 1,
    interval: Annotated[
        int, typer.Option(min=1, help="Seconds between completed captures.")
    ] = 30,
    warmup: Annotated[
        int,
        typer.Option(min=0, help="Seconds between guest start and the first capture."),
    ] = 60,
    capture_timeout: Annotated[int, typer.Option(min=1, max=3600)] = 300,
    state_timeout: Annotated[int, typer.Option(min=1, max=300)] = 60,
) -> None:
    """Start the offline guest, record memory and lifecycle events, then stop it."""
    try:
        settings = load_config(config)
        directory = output.parent.resolve(strict=True) / output.name
        directory.mkdir(mode=0o700)
        with (directory / "events.jsonl").open(
            "x", encoding="utf-8", newline="\n"
        ) as log:
            _record_reference(
                settings,
                directory,
                log,
                count=count,
                interval=interval,
                warmup=warmup,
                capture_timeout=capture_timeout,
                state_timeout=state_timeout,
            )
    except (OSError, ParseError, ValueError) as error:
        typer.echo(f"Unable to record the reference session: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(directory)
