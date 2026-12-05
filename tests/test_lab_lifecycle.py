import json
from pathlib import Path

import pytest
from click import unstyle
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

CONFIG = Path(__file__).resolve().parents[1] / "snare.example.toml"
DOMAIN_ID = "274f0082-179b-4c1d-bd0c-dd5303ef2e80"
DOMAIN = (
    f"<domain><name>snare-windows</name><uuid>{DOMAIN_ID}</uuid><devices>"
    '<disk type="file" device="disk"><driver type="qcow2"/>'
    '<source file="/var/lib/libvirt/images/lab.qcow2"/><target dev="sda"/>'
    "</disk></devices></domain>"
)
SNAPSHOT = (
    f"<domainsnapshot><name>clean</name><state>shutoff</state>{DOMAIN}</domainsnapshot>"
)


@pytest.mark.parametrize(
    ("action", "scenario", "mutations", "diagnostic"),
    [
        ("status", "normal", [], None),
        ("start", "normal", ["start", "resume"], None),
        ("start", "event", ["start", "resume"], None),
        ("start", "saved", [], "managed save image"),
        ("start", "wrong-uuid", [], "UUID differ"),
        ("start", "paused-drift", ["start"], "Guest network interface"),
        ("start", "state-race", [], "state changed"),
        ("stop", "normal", ["shutdown"], None),
        ("stop", "event", ["shutdown"], None),
        ("stop", "already-stopping", [], None),
        ("stop", "timeout", ["shutdown"], "did not reach 'shut off'"),
        ("pause", "normal", ["suspend"], None),
        ("pause", "event", ["suspend"], None),
        ("resume", "normal", ["resume"], None),
        ("resume", "event", ["resume"], None),
        ("resume", "paused-drift", [], "Guest network interface"),
    ],
)
def test_lifecycle_verifies_the_target_and_transition(
    monkeypatch: pytest.MonkeyPatch,
    action: str,
    scenario: str,
    mutations: list[str],
    diagnostic: str | None,
) -> None:
    state = {"stop": "running", "pause": "running", "resume": "paused"}.get(
        action, "shut off"
    )
    if scenario == "already-stopping":
        state = "in shutdown"
    calls: list[tuple[str, ...]] = []
    queries: list[tuple[str, ...]] = []
    ticks = iter((0, 2))

    def query(executable: str, uri: str, *command: str) -> str:
        nonlocal state
        assert executable == "virsh" and uri == "qemu:///system"
        queries.append(command)
        if command == ("domstate", DOMAIN_ID) and scenario == "state-race":
            return "running"
        if command[0] == "domstate":
            if state == "in shutdown" and queries.count(("domstate", DOMAIN_ID)) >= 2:
                state = "shut off"
            return state
        if command == ("list", "--inactive", "--with-managed-save", "--uuid"):
            return DOMAIN_ID + "\n" if scenario == "saved" else ""
        if command == ("dumpxml", "snare-windows", "--inactive"):
            return DOMAIN
        if command == ("dumpxml", "snare-windows"):
            assert state != "shut off"
            if scenario == "paused-drift":
                return DOMAIN.replace("</devices>", "<interface/></devices>")
            return DOMAIN
        assert command == ("snapshot-dumpxml", "snare-windows", "clean")
        if scenario == "wrong-uuid":
            return SNAPSHOT.replace(DOMAIN_ID, "b568e5d0-acde-4ec1-b2d9-d2adad00c105")
        return SNAPSHOT

    def mutate(args: list[str], *, label: str, timeout: int) -> str:
        nonlocal state
        verb = args[3]
        assert args[:3] == ["virsh", "--connect", "qemu:///system"]
        assert args[4] == DOMAIN_ID and label == f"virsh {verb}" and timeout == 30
        calls.append(tuple(args[3:]))
        if verb == "start":
            assert state == "shut off" and args[5:] == ["--paused"]
            assert queries[-1] == ("domstate", DOMAIN_ID)
            state = "paused"
        elif verb == "resume":
            assert state == "paused" and ("dumpxml", "snare-windows") in queries
            state = "running"
        elif verb == "suspend":
            assert state == "running" and args[5:] == []
            state = "paused"
        else:
            assert verb == "shutdown" and args[5:] == ["--mode", "acpi"]
            if scenario != "timeout":
                state = "in shutdown"
        return ""

    monkeypatch.setattr("snare.lab_preflight.shutil.which", lambda _: "virsh")
    monkeypatch.setattr("snare.lab_preflight._query", query)
    monkeypatch.setattr("snare.lab_lifecycle.run_tool", mutate)
    monkeypatch.setattr("snare.lab_lifecycle.monotonic", lambda: next(ticks))
    monkeypatch.setattr("snare.lab_lifecycle.sleep", lambda _: None)
    args = ["vm", action, "--config", str(CONFIG)]
    if action != "status":
        args.extend(["--timeout", "1"])
        if scenario == "event" or diagnostic:
            args.append("--event")
    response = CliRunner().invoke(app, args)
    assert [command[0] for command in calls] == mutations
    if diagnostic:
        assert response.exit_code == 1 and not response.stdout
        assert diagnostic in response.stderr
    else:
        assert response.exit_code == 0, response.output
        data = json.loads(response.stdout)
        if scenario == "event":
            event = Event.model_validate_json(response.stdout)
            assert event.source == "orchestrator"
            assert event.kind == f"vm.{action}" and event.t_ns > 0
            assert event.wall_time.utcoffset() is not None
            assert event.data["guest_uuid"] == DOMAIN_ID
            assert (
                event.data["previous_state"]
                == {
                    "start": "shut off",
                    "resume": "paused",
                    "pause": "running",
                    "stop": "running",
                }[action]
            )
            data = event.data
        assert (
            data["state"]
            == {
                "start": "running",
                "resume": "running",
                "pause": "paused",
                "stop": "shut off",
                "status": "shut off",
            }[action]
        )


@pytest.mark.parametrize(
    ("scenario", "mutated", "diagnostic"),
    [
        ("normal", True, None),
        ("event", True, None),
        ("no-authorization", False, "Pass --discard-changes"),
        ("running", False, "must be shut off"),
        ("managed-save", False, "managed save image"),
        ("external", False, "not listed as a powered-off internal snapshot"),
        ("disk-mismatch", False, "system disk path or target differs"),
        ("race", False, "state changed"),
        ("post-drift", True, "did not report the configured baseline as current"),
        (
            "failed-revert",
            True,
            "Check libvirt and the current snapshot before retrying",
        ),
    ],
)
def test_restore_only_targets_the_configured_internal_baseline(
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    mutated: bool,
    diagnostic: str | None,
) -> None:
    calls: list[tuple[str, ...]] = []
    mutation: list[list[str]] = []

    def query(executable: str, uri: str, *command: str) -> str:
        assert executable == "virsh" and uri == "qemu:///system"
        calls.append(command)
        if command[0] == "domstate":
            return (
                "running"
                if scenario == "running"
                or (scenario == "race" and command[1] == DOMAIN_ID)
                else "shut off"
            )
        if command[0] == "dumpxml":
            return DOMAIN
        if command[0] == "snapshot-dumpxml":
            assert command == ("snapshot-dumpxml", "snare-windows", "clean")
            if scenario == "disk-mismatch":
                return SNAPSHOT.replace("lab.qcow2", "other.qcow2")
            return SNAPSHOT
        if command == ("list", "--inactive", "--with-managed-save", "--uuid"):
            return DOMAIN_ID if scenario == "managed-save" else ""
        if command == (
            "snapshot-list",
            DOMAIN_ID,
            "--internal",
            "--inactive",
            "--name",
        ):
            return "another\n" if scenario == "external" else "clean\n"
        assert command == ("snapshot-current", DOMAIN_ID, "--name")
        assert mutation
        return "another\n" if scenario == "post-drift" else "clean\n"

    def restore(args: list[str], *, label: str, timeout: int) -> str:
        assert calls[-1] == ("domstate", DOMAIN_ID)
        assert args == [
            "virsh",
            "--connect",
            "qemu:///system",
            "snapshot-revert",
            DOMAIN_ID,
            "clean",
        ]
        assert label == "virsh snapshot-revert" and timeout == 21
        mutation.append(args)
        if scenario == "failed-revert":
            raise ValueError("Simulated libvirt failure")
        return ""

    monkeypatch.setattr("snare.lab_preflight.shutil.which", lambda _: "virsh")
    monkeypatch.setattr("snare.lab_preflight._query", query)
    monkeypatch.setattr("snare.lab_lifecycle.run_tool", restore)
    args = ["vm", "revert", "--config", str(CONFIG), "--timeout", "21"]
    if scenario != "no-authorization":
        args.append("--discard-changes")
    if scenario == "event" or diagnostic:
        args.append("--event")
    result = CliRunner().invoke(app, args, env={"NO_COLOR": "1", "COLUMNS": "120"})
    assert len(mutation) == int(mutated)
    if diagnostic:
        assert result.exit_code != 0 and not result.stdout
        assert diagnostic in unstyle(result.stderr)
        if scenario == "no-authorization":
            assert not calls
    else:
        assert result.exit_code == 0, result.output
        data = json.loads(result.stdout)
        if scenario == "event":
            event = Event.model_validate_json(result.stdout)
            assert event.source == "orchestrator" and event.kind == "vm.revert"
            data = dict(event.data)
            assert data.pop("previous_state") == "shut off"
        assert data == {
            "guest": "snare-windows",
            "guest_uuid": DOMAIN_ID,
            "snapshot": "clean",
            "state": "shut off",
        }
