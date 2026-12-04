import json
import struct
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from snare.acquisition.dump import MemoryCapture
from snare.cli import app
from snare.event_io import read_events
from snare.models import Event
from snare.runs import load_run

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
    + struct.pack("<II6Q", 1, 0, 120, 0, 0, 9, 9, 1)
    + b"synthetic"
)


@pytest.mark.parametrize(
    ("problem", "actions", "kinds", "diagnostic"),
    [
        (
            "",
            ["start", "resume", "dump", "dump", "shutdown"],
            ["vm.start", "vm.capture_memory", "vm.capture_memory", "vm.stop"],
            "",
        ),
        (
            "dump-error",
            ["start", "resume", "dump", "dump", "shutdown"],
            ["vm.start", "vm.capture_memory", "vm.stop"],
            "Capture 2/2 failed",
        ),
        (
            "uuid-change",
            ["start", "resume", "dump"],
            ["vm.start", "vm.capture_memory"],
            "Could not confirm and record guest shutdown",
        ),
        (
            "shutdown-error",
            ["start", "resume", "dump", "dump", "shutdown"],
            ["vm.start", "vm.capture_memory", "vm.capture_memory"],
            "Could not confirm and record guest shutdown",
        ),
        ("active", [], [], "guest must be shut off"),
    ],
)
def test_reference_session_records_lifecycle_and_stops_only_its_guest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    problem: str,
    actions: list[str],
    kinds: list[str],
    diagnostic: str,
) -> None:
    output = tmp_path / "reference"
    state = "running" if problem == "active" else "shut off"
    called: list[str] = []
    intervals: list[float] = []
    domain = DOMAIN.replace(
        "<devices/>",
        '<devices><disk type="file" device="disk"><driver type="qcow2"/>'
        '<source file="/var/lib/libvirt/images/reference.qcow2"/><target dev="sda"/>'
        "</disk></devices>",
    )

    def query(executable: str, uri: str, *command: str) -> str:
        if command[0] == "domstate":
            return state
        if command[0] == "list":
            return ""
        current = domain
        if problem == "uuid-change" and "dump" in called:
            current = current.replace(UUID, "e170a6cc-c1fb-48f9-9d4e-fe0f474404ce")
        if command[0] == "snapshot-dumpxml":
            return (
                "<domainsnapshot><name>clean</name><state>shutoff</state>"
                f"{current}</domainsnapshot>"
            )
        return current

    def mutate(args: list[str], *, label: str, timeout: int) -> str:
        nonlocal state
        action = args[3]
        called.append(action)
        assert args[:3] == ["virsh", "--connect", "qemu:///system"] and args[4] == UUID
        if action == "start":
            assert args[5:] == ["--paused"]
            state = "paused"
        elif action == "resume":
            assert state == "paused"
            state = "running"
        elif action == "shutdown":
            assert state == "running" and args[5:] == ["--mode", "acpi"]
            if problem == "shutdown-error":
                raise ValueError("Simulated ACPI failure")
            state = "shut off"
        else:
            assert action == "dump" and timeout == 42 and state == "running"
            if problem == "dump-error" and called.count("dump") == 2:
                raise ValueError("Simulated capture failure")
            Path(args[5]).write_bytes(CORE)
        return ""

    monkeypatch.setattr("snare.lab_preflight.shutil.which", lambda _: "virsh")
    monkeypatch.setattr("snare.lab_preflight._query", query)
    monkeypatch.setattr("snare.lab_lifecycle.run_tool", mutate)
    monkeypatch.setattr("snare.acquisition.dump.run_tool", mutate)
    monkeypatch.setattr("snare.acquisition.dump.sleep", intervals.append)
    monkeypatch.setattr("snare.lab_recording.sleep", intervals.append)
    args = [
        "vm",
        "record-reference",
        str(output),
        "--config",
        str(CONFIG),
        "--count",
        "2",
        "--warmup",
        "8",
        "--interval",
        "7",
        "--capture-timeout",
        "42",
    ]
    result = CliRunner().invoke(app, args)
    assert called == actions
    if diagnostic:
        assert result.exit_code == 1 and diagnostic in result.stderr
        assert not result.stdout
    else:
        assert result.exit_code == 0, result.output
        assert Path(result.stdout.strip()) == output
        assert intervals == [8, 7]
    assert [event.kind for event in read_events(output / "events.jsonl")] == kinds
    assert len(list(output.glob("capture-*.json"))) == kinds.count("vm.capture_memory")


@pytest.mark.parametrize(
    ("problem", "pairs", "dumps", "diagnostic"),
    [
        ("", 3, 3, ""),
        ("uuid-change", 1, 1, "UUID changed"),
        ("dump-failure", 1, 1, "Simulated dump failure"),
        ("receipt-conflict", 1, 2, "could not publish its receipt"),
        ("directory-exists", 0, 0, "Unable to prepare the capture series"),
    ],
)
def test_capture_series_retains_completed_pairs_and_waits_between_dumps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    problem: str,
    pairs: int,
    dumps: int,
    diagnostic: str,
) -> None:
    output = tmp_path / "series"
    order: list[str] = []
    if problem == "directory-exists":
        output.mkdir()
        (output / "keep.txt").write_text("keep", encoding="utf-8")

    def query(executable: str, uri: str, *command: str) -> str:
        assert executable == "virsh" and uri == "qemu:///system"
        if command[0] == "domstate":
            return "running"
        xml = BASELINE if command[0] == "snapshot-dumpxml" else DOMAIN
        if problem == "uuid-change" and "wait" in order:
            return xml.replace(UUID, "e170a6cc-c1fb-48f9-9d4e-fe0f474404ce")
        return xml

    def wait(seconds: float) -> None:
        assert seconds == 12 and order[-1] == "dump"
        completed = order.count("dump")
        assert (output / f"capture-{completed:04d}.json").is_file()
        order.append("wait")

    def dump(args: list[str], *, label: str, timeout: int) -> str:
        assert args[:5] == ["virsh", "--connect", "qemu:///system", "dump", UUID]
        assert label == "virsh memory dump" and timeout == 47
        order.append("dump")
        if order.count("dump") == 2:
            if problem == "dump-failure":
                raise ValueError("Simulated dump failure")
            if problem == "receipt-conflict":
                (output / "capture-0002.json").write_bytes(b"existing")
        Path(args[5]).write_bytes(CORE)
        return ""

    monkeypatch.setattr("snare.lab_preflight.shutil.which", lambda _: "virsh")
    monkeypatch.setattr("snare.lab_preflight._query", query)
    monkeypatch.setattr("snare.acquisition.dump.sleep", wait)
    monkeypatch.setattr("snare.acquisition.dump.run_tool", dump)
    result = CliRunner().invoke(
        app,
        [
            "vm",
            "capture-series",
            str(output),
            "--config",
            str(CONFIG),
            "--count",
            "3",
            "--interval",
            "12",
            "--timeout",
            "47",
        ],
    )
    if diagnostic:
        assert result.exit_code == 1 and diagnostic in result.stderr
    else:
        assert result.exit_code == 0, result.output
        assert order == ["dump", "wait", "dump", "wait", "dump"]

    assert not list(output.glob(".snare-*"))
    assert sorted(path.name for path in output.glob("*.elf")) == [
        f"capture-{index:04d}.elf" for index in range(1, dumps + 1)
    ]
    events = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    assert len(events) == pairs
    for index, event in enumerate(events, start=1):
        path = output / f"capture-{index:04d}.elf"
        receipt = MemoryCapture.model_validate_json(
            path.with_suffix(".json").read_bytes()
        )
        assert Path(receipt.path) == path and path.read_bytes() == CORE
        assert event.kind == "vm.capture_memory" and event.data["file"] == path.name
        assert (
            event.wall_time == receipt.completed_at and event.data["guest_uuid"] == UUID
        )
    if problem == "receipt-conflict":
        assert (output / "capture-0002.json").read_bytes() == b"existing"
    if problem == "directory-exists":
        assert (output / "keep.txt").read_text(encoding="utf-8") == "keep"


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
        ("truncated-segment", "segment extends beyond the end of the file"),
        ("note-only", "no file-backed memory segment"),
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
            data = {
                "truncated": CORE[:80],
                "truncated-segment": CORE[:-1],
                "note-only": CORE[:64] + b"\x04" + CORE[65:],
            }.get(problem, CORE)
            stage.write_bytes(data)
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


@pytest.mark.parametrize(
    ("problem", "diagnostic"),
    [
        ("", ""),
        ("events", ""),
        ("invalid-events", ""),
        ("different-guest", "same guest UUID"),
        ("same-dump", "different files"),
        ("overlap", "follow the completed reference capture"),
        ("resized", "dump size does not match the receipt"),
        ("existing", "comparison files"),
        ("write-failure", "Simulated publish failure"),
    ],
)
def test_prepare_recording_from_memory_capture_receipts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, problem: str, diagnostic: str
) -> None:
    start = datetime(2026, 12, 4, 8, tzinfo=UTC)
    first_dump = tmp_path / "référence dump.elf"
    second_dump = (
        first_dump if problem == "same-dump" else tmp_path / "observed dump.elf"
    )
    first_dump.write_bytes(CORE)
    second_dump.write_bytes(CORE)
    first = MemoryCapture(
        guest="snare-windows",
        guest_uuid=UUID,
        path=str(first_dump),
        requested_at=start,
        completed_at=start + timedelta(seconds=2),
        duration_seconds=2,
        size_bytes=len(CORE),
    )
    offset = 1 if problem == "overlap" else 5
    second = first.model_copy(
        update={
            "path": str(second_dump),
            "requested_at": start + timedelta(seconds=offset),
            "completed_at": start + timedelta(seconds=offset + 2),
            "guest_uuid": "40a1b780-5d76-48a2-8437-564de9491759"
            if problem == "different-guest"
            else UUID,
        }
    )
    reference = tmp_path / "reference.json"
    observed = tmp_path / "observed.json"
    reference.write_text(first.model_dump_json(), encoding="utf-8-sig")
    observed.write_text(second.model_dump_json(), encoding="utf-8")
    output = tmp_path / "comparison files"
    if problem == "existing":
        output.mkdir()
        (output / "metadata.json").write_bytes(b"keep")
    if problem == "resized":
        second_dump.write_bytes(CORE + b"unexpected")
    if problem == "write-failure":
        original_open = Path.open

        def fail_manifest(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self == output / "captures.toml":
                raise OSError("Simulated publish failure")
            return original_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", fail_manifest)

    args = [
        "runs",
        "prepare-memory-recording",
        str(reference),
        str(observed),
        str(output),
        "--profile-name",
        "windows-reference",
        "--plugin",
        "pslist",
    ]
    if problem in {"events", "invalid-events"}:
        reference_log = tmp_path / "reference.jsonl"
        observed_log = tmp_path / "observed.jsonl"
        event = Event(
            t_ns=500,
            wall_time=start - timedelta(seconds=1),
            source="orchestrator",
            kind="vm.start",
            data={"state": "running"},
        )
        reference_log.write_text(event.model_dump_json() + "\n", encoding="utf-8-sig")
        observed_event = event.model_copy(
            update={
                "wall_time": second.requested_at - timedelta(seconds=1),
                "source": "network" if problem == "invalid-events" else "orchestrator",
            }
        )
        observed_log.write_text(
            observed_event.model_dump_json() + "\n", encoding="utf-8"
        )
        args.extend(
            [
                "--reference-events",
                str(reference_log),
                "--observed-events",
                str(observed_log),
            ]
        )
    runner = CliRunner()
    reply = runner.invoke(app, args)
    if diagnostic:
        assert reply.exit_code == 1, reply.output
        assert not reply.stdout and diagnostic in reply.stderr
        if problem == "existing":
            assert (output / "metadata.json").read_bytes() == b"keep"
        else:
            assert not output.exists()
        return

    assert reply.exit_code == 0, reply.output
    manifest = Path(reply.stdout.strip())
    assert manifest == output / "captures.toml"
    assert "../référence dump.elf" in manifest.read_text(encoding="utf-8")
    run = load_run(output / "metadata.json")
    assert run.run_id.startswith("20261204-080005-baseline-")
    assert run.started_at == second.requested_at and run.ended_at == second.completed_at
    assert run.profile == "windows-reference"
    assert run.mode == "baseline" and run.network == "cut"
    seen_dumps: list[Path] = []

    def replay(args: list[str], **kwargs: object) -> str:
        dump = Path(args[args.index("-f") + 1])
        seen_dumps.append(dump)
        fixture = "pslist.json" if dump == first_dump else "pslist-observed.json"
        return (Path(__file__).parent / "fixtures" / "memory" / fixture).read_text(
            encoding="utf-8"
        )

    monkeypatch.setattr(
        "snare.acquisition.volatility.find_analysis_tool", lambda *_: "vol"
    )
    monkeypatch.setattr("snare.acquisition.volatility.run_tool", replay)
    args = [
        "runs",
        "import-recording",
        str(manifest),
        "--runs-dir",
        str(tmp_path / "runs"),
    ]
    if problem == "events":
        result = runner.invoke(app, [*args, "--fingerprint-inputs"])
        assert result.exit_code == 0, result.output
        assert {"baseline.lifecycle", "observed.lifecycle"} <= json.loads(
            result.stdout
        )["files"].keys()
        preview = runner.invoke(app, [*args, "--check"])
        assert preview.exit_code == 0, preview.output
        assert json.loads(preview.stdout)["observed"]["events_by_kind"]["vm.start"] == 1
        seen_dumps.clear()
    result = runner.invoke(app, args)
    if problem == "invalid-events":
        assert (
            result.exit_code == 1 and "Expected an orchestrator event" in result.stderr
        )
        assert not (tmp_path / "runs").exists()
        return
    assert result.exit_code == 0, result.output
    timeline = list(read_events(Path(result.stdout.strip()) / "timeline.jsonl"))
    assert seen_dumps == [first_dump, second_dump]
    if problem == "events":
        assert [event.source for event in timeline] == ["orchestrator"] + [
            "process"
        ] * 3
        assert timeline[0].t_ns == 0
        assert all(event.t_ns == 1_000_000_000 for event in timeline[1:])
    else:
        assert {event.wall_time for event in timeline} == {second.requested_at}


@pytest.mark.parametrize(
    ("problem", "diagnostic"),
    [
        ("", ""),
        ("missing-receipt", "needs both a regular receipt and a dump"),
        ("number-gap", "have no gaps"),
        ("path-mismatch", "receipt names a different dump"),
        ("different-count", "same number of dumps"),
        ("mixed", "two receipts or two capture-series directories"),
    ],
)
def test_prepare_recording_from_moved_capture_series(
    tmp_path: Path, problem: str, diagnostic: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = datetime(2026, 12, 4, 8, tzinfo=UTC)
    reference = tmp_path / "transferred reference"
    observed = tmp_path / "transferred observed"
    output = tmp_path / "comparison"
    for directory, offset in ((reference, 0), (observed, 10)):
        directory.mkdir()
        for index in (1, 2):
            if problem == "different-count" and directory == observed and index == 2:
                continue
            number = 3 if problem == "number-gap" and index == 2 else index
            dump = directory / f"capture-{number:04d}.elf"
            dump.write_bytes(CORE)
            if problem == "missing-receipt" and directory == observed and index == 2:
                continue
            name = (
                "another.elf"
                if problem == "path-mismatch" and index == 2
                else dump.name
            )
            start = first + timedelta(seconds=offset + index * 3)
            receipt = MemoryCapture(
                guest="snare-windows",
                guest_uuid=UUID,
                path=f"C:\\original host\\{directory.name}\\{name}",
                requested_at=start,
                completed_at=start + timedelta(seconds=1),
                duration_seconds=1,
                size_bytes=len(CORE),
            )
            dump.with_suffix(".json").write_text(
                receipt.model_dump_json(), encoding="utf-8"
            )

    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "runs",
            "prepare-memory-recording",
            str(reference),
            str(observed / "capture-0001.json" if problem == "mixed" else observed),
            str(output),
        ],
    )
    if diagnostic:
        assert result.exit_code == 1 and diagnostic in result.stderr
        assert not output.exists()
        return

    assert result.exit_code == 0, result.output
    manifest = Path(result.stdout.strip())
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    assert [item["path"] for item in data["baseline"]["memory_series"]] == [
        "../transferred reference/capture-0001.elf",
        "../transferred reference/capture-0002.elf",
    ]
    run = load_run(output / "metadata.json")
    assert run.started_at == first + timedelta(seconds=13)
    assert run.ended_at == first + timedelta(seconds=17)
    read_paths: list[Path] = []

    def replay(args: list[str], **kwargs: object) -> str:
        read_paths.append(Path(args[args.index("-f") + 1]))
        return '[{"PID":10,"PPID":4,"ImageFileName":"example.exe"}]'

    monkeypatch.setattr(
        "snare.acquisition.volatility.find_analysis_tool", lambda *_: "vol"
    )
    monkeypatch.setattr("snare.acquisition.volatility.run_tool", replay)
    reply = runner.invoke(app, ["runs", "import-recording", str(manifest), "--check"])
    assert reply.exit_code == 0, reply.output
    assert json.loads(reply.stdout)["observed"]["event_count"] == 2
    assert read_paths == [
        directory / f"capture-{index:04d}.elf"
        for directory in (reference, observed)
        for index in (1, 2)
    ]
