import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from snare.cli import app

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
        ("start", "saved", [], "managed save image"),
        ("start", "wrong-uuid", [], "UUID differ"),
        ("start", "paused-drift", ["start"], "Guest network interface"),
        ("start", "state-race", [], "state changed"),
        ("stop", "normal", ["shutdown"], None),
        ("stop", "already-stopping", [], None),
        ("stop", "timeout", ["shutdown"], "did not reach 'shut off'"),
    ],
)
def test_lifecycle_verifies_the_target_and_transition(
    monkeypatch: pytest.MonkeyPatch,
    action: str,
    scenario: str,
    mutations: list[str],
    diagnostic: str | None,
) -> None:
    state = "running" if action == "stop" else "shut off"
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
    response = CliRunner().invoke(app, args)
    assert [command[0] for command in calls] == mutations
    if diagnostic:
        assert response.exit_code == 1 and not response.stdout
        assert diagnostic in response.stderr
    else:
        assert response.exit_code == 0, response.output
        assert json.loads(response.stdout)["state"] == (
            "running" if action == "start" else "shut off"
        )
