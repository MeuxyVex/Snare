"""Shared helpers for importing previously collected observations."""

from datetime import UTC, datetime
from typing import Annotated

import typer

CaptureOption = Annotated[
    str, typer.Option(help="Capture time in ISO 8601 with an offset.")
]


def capture_time(value: str) -> datetime:
    captured = datetime.fromisoformat(value)
    if captured.utcoffset() is None:
        raise ValueError("--observed-at requires a UTC offset.")
    return captured.astimezone(UTC)
