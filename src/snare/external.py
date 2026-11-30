"""Resolve and run the lab's configured external analysis tools."""

import os
import shutil
import subprocess
from pathlib import Path
from typing import Literal

from snare.config import load_config


def find_analysis_tool(tool: Literal["volatility", "zeek"], config: Path | None) -> str:
    command = "vol" if tool == "volatility" else "zeek"
    if config is not None:
        tools = load_config(config).tools
        command = tools.volatility if tool == "volatility" else tools.zeek
        if "/" in command or "\\" in command or Path(command).drive:
            command = str(config.resolve().parent / command)
    found = shutil.which(command)
    if found is None:
        raise ValueError(f"Configured {tool} executable is unavailable: {command}")
    return str(Path(found).resolve())


def run_tool(
    args: list[str], *, label: str, timeout: int, directory: Path | None = None
) -> str:
    """Run a structured argv with closed input and a bounded wait."""
    try:
        result = subprocess.run(
            args,
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=directory,
            env={**os.environ, "LC_ALL": "C", "PYTHONIOENCODING": "utf-8"},
        )
    except subprocess.TimeoutExpired as error:
        raise ValueError(f"{label} timed out after {timeout} seconds.") from error
    except subprocess.CalledProcessError as error:
        detail = error.stderr.strip() or f"exit code {error.returncode}"
        raise ValueError(f"{label} failed: {detail}") from error
    return result.stdout
