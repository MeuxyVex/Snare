import json
import subprocess
from pathlib import Path
from shutil import copyfile

import pytest
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

RUNNER = CliRunner()
FIXTURE = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("community_id", [False, True])
def test_packet_capture_has_fixed_offline_command_and_temp_logs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    community_id: bool,
) -> None:
    capture = tmp_path / "trace with spaces.pcapng"
    capture.write_bytes(bytes.fromhex("0a0d0d0a"))
    directories: list[Path] = []

    def run(args: list[str], *, label: str, timeout: int, directory: Path) -> str:
        expected = ["zeek", "-r", str(capture.resolve()), "LogAscii::use_json=T"]
        if community_id:
            expected.append("policy/protocols/conn/community-id-logging")
        assert args == expected
        assert label == "Zeek" and timeout == 120
        assert directory != capture.parent and directory.is_dir()
        directories.append(directory)
        copyfile(FIXTURE / "network" / "zeek" / "conn.log", directory / "conn.log")
        copyfile(FIXTURE / "network" / "zeek" / "dns.log", directory / "dns.log")
        copyfile(FIXTURE / "network" / "zeek" / "ssl.log", directory / "ssl.log")
        copyfile(FIXTURE / "network" / "zeek" / "http.log", directory / "http.log")
        copyfile(FIXTURE / "network" / "zeek" / "files.log", directory / "files.log")
        return ""

    monkeypatch.setattr("snare.network.zeek.find_analysis_tool", lambda *_: "zeek")
    monkeypatch.setattr("snare.network.zeek.run_tool", run)
    args = ["network", "import-pcap", str(capture), "--guest-ip", "192.0.2.10"]
    result = RUNNER.invoke(app, args + (["--community-id"] if community_id else []))
    assert result.exit_code == 0, result.output
    events = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    assert len(events) == 8
    assert [event.kind for event in events[-4:]] == [
        "network.tls",
        "network.http",
        "network.file",
        "network.file",
    ]
    assert directories and not directories[0].exists()


def test_pcap_tool_timeout_does_not_emit_events(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    capture = tmp_path / "trace.pcap"
    capture.write_bytes(bytes.fromhex("a1b2c3d4"))

    def timed_out(args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(args, 1, output="partial")

    monkeypatch.setattr("snare.network.zeek.find_analysis_tool", lambda *_: "zeek")
    monkeypatch.setattr("snare.external.subprocess.run", timed_out)
    result = RUNNER.invoke(
        app, ["network", "import-pcap", str(capture), "--timeout", "1"]
    )
    assert result.exit_code == 1
    assert not result.stdout
    assert "Zeek timed out" in result.stderr


@pytest.mark.parametrize(
    ("plugin", "fixture", "kind", "field", "value"),
    [
        (
            "dlllist",
            "dlllist-baseline.json",
            "memory.module_snapshot",
            "module",
            "Display.dll",
        ),
        (
            "modules",
            "modules-baseline.json",
            "kernel.module_snapshot",
            "module",
            "ntoskrnl.exe",
        ),
        (
            "vadinfo",
            "vadinfo-baseline.json",
            "memory.vad_snapshot",
            "image",
            "DemoGame.exe",
        ),
        ("threads", "threads-baseline.json", "memory.thread_snapshot", "tid", 5030),
    ],
)
def test_memory_capture_uses_a_fixed_offline_inventory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    plugin: str,
    fixture: str,
    kind: str,
    field: str,
    value: str | int,
) -> None:
    dump = tmp_path / "capture with spaces.elf"
    dump.touch()
    directories: list[Path] = []

    def run(args: list[str], *, label: str, timeout: int, directory: Path) -> str:
        assert args == [
            "vol",
            "--offline",
            "-q",
            "-r",
            "json",
            "-f",
            str(dump.resolve()),
            "-o",
            str(directory),
            f"windows.{plugin}",
        ]
        assert label == f"Volatility windows.{plugin}" and timeout == 300
        directories.append(directory)
        return (FIXTURE / "memory" / fixture).read_text(encoding="utf-8")

    monkeypatch.setattr(
        "snare.acquisition.volatility.find_analysis_tool", lambda *_: "vol"
    )
    monkeypatch.setattr("snare.acquisition.volatility.run_tool", run)
    result = RUNNER.invoke(
        app,
        [
            "memory",
            "inspect-dump",
            str(dump),
            "--observed-at",
            "2026-11-30T12:00:00Z",
            "--plugin",
            plugin,
        ],
    )
    assert result.exit_code == 0, result.output
    event = Event.model_validate_json(result.stdout.splitlines()[0])
    assert event.kind == kind
    assert event.data[field] == value
    assert directories and not directories[0].exists()


def test_unrecognized_inventory_plugin_does_not_resolve_an_executable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dump = tmp_path / "capture.elf"
    dump.touch()

    def unexpected(*_: object) -> None:
        pytest.fail("Disallowed plugin reached tool selection")

    monkeypatch.setattr("snare.acquisition.volatility.find_analysis_tool", unexpected)
    result = RUNNER.invoke(
        app,
        [
            "memory",
            "inspect-dump",
            str(dump),
            "--observed-at",
            "2026-11-30T12:00:00Z",
            "--plugin",
            "other",
        ],
    )
    assert result.exit_code == 2
    assert not result.stdout


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            [
                ("NtMajorVersion", "10"),
                ("NtMinorVersion", "0"),
                ("PE Machine", "34404"),
            ],
            None,
        ),
        ([("NtMajorVersion", "10"), ("NtMinorVersion", "0")], "numeric PE Machine"),
        ([("PE Machine", "34404"), ("PE Machine", "332")], "duplicate PE Machine"),
        ([("PE Machine", "34404"), ("NtMajorVersion", None)], "numeric NtMajorVersion"),
    ],
)
def test_check_dump_validates_windows_info(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    raw: list[tuple[str, str | None]],
    expected: str | None,
) -> None:
    dump = tmp_path / "capture with spaces.elf"
    dump.touch()
    working: list[Path] = []

    def run(args: list[str], *, label: str, timeout: int, directory: Path) -> str:
        working.append(directory)
        assert label == "Volatility windows.info" and timeout == 23
        assert args == [
            "vol",
            "--offline",
            "-q",
            "-r",
            "json",
            "-f",
            str(dump.resolve()),
            "-o",
            str(directory),
            "windows.info",
        ]
        return json.dumps(
            [
                {"Variable": field, "Value": value, "__children": []}
                for field, value in raw
            ]
        )

    monkeypatch.setattr(
        "snare.acquisition.volatility.find_analysis_tool", lambda *_: "vol"
    )
    monkeypatch.setattr("snare.acquisition.volatility.run_tool", run)
    result = RUNNER.invoke(app, ["memory", "check-dump", str(dump), "--timeout", "23"])
    assert working and not working[0].exists()
    if expected is None:
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout) == {
            "major_version": 10,
            "minor_version": 0,
            "machine": 34404,
            "architecture": "x64",
        }
    else:
        assert result.exit_code == 1 and not result.stdout
        assert expected in result.stderr
