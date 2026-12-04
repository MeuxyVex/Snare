import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from snare.cli import app

CONFIG = Path(__file__).resolve().parents[1] / "snare.example.toml"
UUID = "274f0082-179b-4c1d-bd0c-dd5303ef2e80"
DOMAIN = f"<domain><name>snare-windows</name><uuid>{UUID}</uuid><devices/></domain>"
BASELINE = (
    f"<domainsnapshot><name>clean</name><state>shutoff</state>{DOMAIN}</domainsnapshot>"
)
CORE = (
    b"\x7fELF\x02\x01\x01"
    + b"\0" * 9
    + b"\x04\x00\x3e\x00"
    + b"\0" * 12
    + (64).to_bytes(8, "little")
    + b"\0" * 12
    + b"\x40\x00\x38\x00\x01\x00"
    + b"\0" * 6
    + b"\0" * 56
    + b"synthetic"
)


@pytest.mark.parametrize(
    ("problem", "message"),
    [
        ("", ""),
        ("unsafe", "Guest network interface"),
        ("uuid", "same UUID"),
        ("pre-state", "no longer running"),
        ("post-state", "did not return to running"),
        ("invalid", "64-bit x86 ELF"),
        ("partial", "before retrying"),
        ("truncated", "incomplete program header table"),
        ("race", "destination already exists"),
    ],
)
def test_memory_capture_checks_guest_and_publishes_exclusively(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, problem: str, message: str
) -> None:
    destination = tmp_path / "reference dump.elf"
    calls: list[tuple[str, ...]] = []
    stages: list[Path] = []

    def query(executable: str, uri: str, *command: str) -> str:
        assert executable == "virsh" and uri == "qemu:///system"
        calls.append(command)
        if command == ("domstate", "snare-windows"):
            return "running"
        if command == ("dumpxml", "snare-windows", "--inactive"):
            return DOMAIN
        if command == ("dumpxml", "snare-windows"):
            if problem == "unsafe":
                return DOMAIN.replace("<devices/>", "<devices><interface/></devices>")
            return DOMAIN
        if command == ("snapshot-dumpxml", "snare-windows", "clean"):
            return BASELINE.replace(UUID, "wrong") if problem == "uuid" else BASELINE
        assert command == ("domstate", UUID)
        if problem == "pre-state" or (problem == "post-state" and stages):
            return "paused"
        return "running"

    def dump(args: list[str], *, label: str, timeout: int) -> str:
        assert calls[-1] == ("domstate", UUID)
        assert args[:5] == ["virsh", "--connect", "qemu:///system", "dump", UUID]
        assert args[6:] == ["--memory-only", "--format", "elf"]
        assert label == "virsh memory dump" and timeout == 45
        stage = Path(args[5])
        assert stage.is_file() and stage != destination
        assert stage.parent.parent == tmp_path
        stages.append(stage)
        if problem in ("invalid", "partial"):
            stage.write_bytes(b"partial")
        else:
            stage.write_bytes(CORE[:80] if problem == "truncated" else CORE)
        if problem == "partial":
            raise ValueError("Simulated timeout.")
        if problem == "race":
            destination.write_bytes(b"previous capture")
        return ""

    monkeypatch.setattr("snare.lab_preflight.shutil.which", lambda _: "virsh")
    monkeypatch.setattr("snare.lab_preflight._query", query)
    monkeypatch.setattr("snare.acquisition.dump.run_tool", dump)
    result = CliRunner().invoke(
        app,
        [
            "vm",
            "capture-memory",
            str(destination),
            "--config",
            str(CONFIG),
            "--timeout",
            "45",
        ],
    )
    assert not list(tmp_path.glob(".snare-dump-*"))
    if not problem:
        assert result.exit_code == 0, result.output
        result_data = json.loads(result.stdout)
        assert result_data["guest_uuid"] == UUID
        assert result_data["size_bytes"] == len(CORE)
        assert result_data["requested_at"].endswith("Z")
        assert destination.read_bytes() == CORE
        assert calls[-1] == ("domstate", UUID)
    else:
        assert result.exit_code == 1
        assert message in result.stderr
        assert not result.stdout
        if problem == "race":
            assert destination.read_bytes() == b"previous capture"
        else:
            assert not destination.exists()
        if problem in ("unsafe", "uuid", "pre-state"):
            assert not stages
