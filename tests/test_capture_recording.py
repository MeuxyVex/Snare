import json
from hashlib import sha256
from pathlib import Path
from shutil import copyfile
from typing import Literal

import pytest
from click import unstyle
from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.network.correlation import related_network_events
from snare.network.suricata import ALERT_KIND

FIXTURE = Path(__file__).parent / "fixtures"


def _manifest(root: Path) -> Path:
    copyfile(FIXTURE / "memory" / "recorded-run.json", root / "metadata.json")
    for side in ("baseline", "observed"):
        (root / f"{side}.dmp").touch()
        (root / f"{side}.pcapng").write_bytes(bytes.fromhex("0a0d0d0a"))
    manifest = root / "captures.toml"
    manifest.write_text(
        """
version = 1
metadata = "metadata.json"

[baseline]
memory_observed_at = 2026-11-30T12:00:00Z
guest_ips = ["192.0.2.10"]
pcap = "baseline.pcapng"

[baseline.memory_dump]
path = "baseline.dmp"
plugins = ["threads", "pslist"]

[observed]
memory_observed_at = 2026-11-30T12:00:00Z
guest_ips = ["192.0.2.10"]
pcap = "observed.pcapng"

[observed.memory_dump]
path = "observed.dmp"
plugins = ["pslist", "threads"]
""",
        encoding="utf-8",
    )
    return manifest


@pytest.mark.parametrize(
    ("suricata", "failed_tool"),
    [(False, None), (False, "zeek"), (True, None), (True, "suricata")],
)
def test_capture_manifest_replays_offline_before_publishing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    suricata: bool,
    failed_tool: Literal["zeek", "suricata"] | None,
) -> None:
    manifest = _manifest(tmp_path)
    engine_config = tmp_path / "suricata.yaml"
    rules = tmp_path / "local rules.rules"
    if suricata:
        engine_config.touch()
        rules.touch()
    config = tmp_path / "snare.toml"
    config.touch()
    run_root = tmp_path / "runs"
    calls: list[tuple[str, str]] = []
    directories: set[Path] = set()

    def find(tool: str, path: Path) -> str:
        assert path == config
        return tool

    def replay(args: list[str], *, label: str, timeout: int, directory: Path) -> str:
        assert timeout == 17
        assert directory.is_dir() and directory != tmp_path
        directories.add(directory)
        if args[0] == "volatility":
            source = Path(args[args.index("-f") + 1])
            plugin = args[-1].removeprefix("windows.")
            assert args == [
                "volatility",
                "--offline",
                "-q",
                "-r",
                "json",
                "-f",
                str(source),
                "-o",
                str(directory),
                f"windows.{plugin}",
            ]
            assert label == f"Volatility windows.{plugin}"
            calls.append((source.stem, plugin))
            if plugin == "threads":
                fixture = f"threads-{source.stem}.json"
            else:
                fixture = (
                    "pslist.json"
                    if source.stem == "baseline"
                    else "pslist-observed.json"
                )
            return (FIXTURE / "memory" / fixture).read_text(encoding="utf-8")
        source = Path(args[2])
        calls.append((source.stem, args[0]))
        if source.stem == "observed" and args[0] == failed_tool:
            raise ValueError("Simulated failed replay")
        if label == "Suricata":
            assert args == [
                "suricata",
                "-r",
                str(source),
                "-c",
                str(engine_config.resolve()),
                "-S",
                str(rules.resolve()),
                "-l",
                str(directory),
                "--init-errors-fatal",
            ]
            fixture = (
                "reference.jsonl" if source.stem == "baseline" else "observed.jsonl"
            )
            copyfile(FIXTURE / "network" / "suricata" / fixture, directory / "eve.json")
        else:
            zeek_args = ["zeek", "-r", str(source), "LogAscii::use_json=T"]
            if suricata:
                zeek_args.append("policy/protocols/conn/community-id-logging")
            assert args == zeek_args
            fixture = "conn-baseline.log" if source.stem == "baseline" else "conn.log"
            copyfile(FIXTURE / "network" / "zeek" / fixture, directory / "conn.log")
        return ""

    for module in (
        "snare.acquisition.volatility",
        "snare.network.zeek",
        "snare.network.suricata",
    ):
        monkeypatch.setattr(f"{module}.find_analysis_tool", find)
        monkeypatch.setattr(f"{module}.run_tool", replay)

    runner = CliRunner()
    args = [
        "runs",
        "import-recording",
        str(manifest),
        "--runs-dir",
        str(run_root),
        "--config",
        str(config),
        "--timeout",
        "17",
    ]
    if suricata:
        args.extend(
            ["--suricata-config", str(engine_config), "--suricata-rules", str(rules)]
        )
    preview = runner.invoke(app, [*args, "--check"])
    assert not run_root.exists()
    tools = ["pslist", "threads", "zeek"]
    if suricata:
        tools.append("suricata")
    assert calls == [
        (side, tool) for side in ("baseline", "observed") for tool in tools
    ]
    assert all(not directory.exists() for directory in directories)
    result = runner.invoke(app, args)
    if failed_tool is not None:
        for response in (preview, result):
            assert response.exit_code == 1
            assert not response.stdout
            assert "Observed session: Simulated failed replay" in response.stderr
        assert not run_root.exists()
    else:
        assert preview.exit_code == result.exit_code == 0, result.output
        check = json.loads(preview.stdout)
        assert check["observed"]["events_by_kind"]["memory.thread_snapshot"] == 3
        run = Path(result.stdout.strip())
        findings = json.loads((run / "findings.json").read_bytes())
        assert check["findings_by_type"] == {item["type"]: 1 for item in findings}
        if suricata:
            assert check["observed"]["events_by_kind"][ALERT_KIND] == 2
            assert check["findings_by_type"][ALERT_KIND] == 1
            timeline = run / "timeline.jsonl"
            alert_index = next(
                index
                for index, event in enumerate(read_events(timeline))
                if event.data.get("signature_id") == 9000002
            )
            linked = related_network_events(timeline, alert_index)
            assert linked is not None and linked.total == 1
            assert linked.related[0].row.event.kind == "network.flow"
            assert "community_id" in linked.related[0].matched_by
    assert all(not directory.exists() for directory in directories)


def test_capture_manifest_rejects_asymmetric_plugin_coverage(tmp_path: Path) -> None:
    path = _manifest(tmp_path)
    content = path.read_text(encoding="utf-8")
    path.write_text(
        content.replace('["pslist", "threads"]', '["pslist"]'), encoding="utf-8"
    )
    reply = CliRunner().invoke(app, ["runs", "import-recording", str(path), "--check"])
    assert reply.exit_code == 1
    assert "same memory inventories" in reply.stderr


def test_cut_recording_replays_memory_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = _manifest(tmp_path)
    contents = manifest.read_text(encoding="utf-8")
    manifest.write_text(
        "\n".join(
            line
            for line in contents.splitlines()
            if not line.startswith(("guest_ips", "pcap"))
        ),
        encoding="utf-8",
    )
    metadata = tmp_path / "metadata.json"
    data = json.loads(metadata.read_bytes())
    data["mode"] = "baseline"
    data["run_id"] = data["run_id"].replace("-cheat-", "-baseline-")
    data["network"] = "cut"
    metadata.write_text(json.dumps(data), encoding="utf-8")
    for capture in tmp_path.glob("*.pcapng"):
        capture.unlink()

    calls: list[str] = []

    def volatility(args: list[str], **kwargs: object) -> str:
        source = Path(args[args.index("-f") + 1])
        plugin = args[-1].removeprefix("windows.")
        calls.append(plugin)
        suffix = "" if source.stem == "baseline" else "-observed"
        name = (
            f"threads-{source.stem}.json"
            if plugin == "threads"
            else f"pslist{suffix}.json"
        )
        return (FIXTURE / "memory" / name).read_text(encoding="utf-8")

    def unexpected_tool(*args: object, **kwargs: object) -> str:
        raise AssertionError(
            "No network analyzer should run for the disconnected guest"
        )

    monkeypatch.setattr(
        "snare.acquisition.volatility.find_analysis_tool", lambda *_: "vol"
    )
    monkeypatch.setattr("snare.acquisition.volatility.run_tool", volatility)
    monkeypatch.setattr("snare.network.zeek.find_analysis_tool", unexpected_tool)
    monkeypatch.setattr("snare.network.suricata.find_analysis_tool", unexpected_tool)

    runner = CliRunner()
    root = tmp_path / "runs"
    args = ["runs", "import-recording", str(manifest), "--runs-dir", str(root)]
    preview = runner.invoke(app, [*args, "--check"])
    assert preview.exit_code == 0, preview.output
    assert not root.exists()
    preview_data = json.loads(preview.stdout)
    assert preview_data["observed"]["events_by_kind"] == {
        "memory.thread_snapshot": 3,
        "process.snapshot": 3,
    }
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    run = Path(result.stdout.strip())
    events = list(read_events(run / "timeline.jsonl"))
    assert all(event.source != "network" for event in events)
    findings = json.loads((run / "findings.json").read_bytes())
    (finding,) = findings
    assert finding["type"] == "process.new"
    assert events[int(finding["evidence"][0].split("#")[1])].kind == "process.snapshot"
    assert calls == ["pslist", "threads"] * 4


@pytest.mark.parametrize(
    ("variant", "diagnostic"),
    [
        ("one-pcap", "pcap must be provided for both sessions"),
        ("one-conn", "conn must be provided for both sessions"),
        ("sim-no-network", "Both sessions need network evidence"),
        ("orphaned-dns", "Additional network logs require conn or pcap"),
        ("pcap-no-guest-ip", "Provide guest_ips"),
    ],
)
def test_recording_rejects_incomplete_network_coverage(
    tmp_path: Path, variant: str, diagnostic: str
) -> None:
    manifest = _manifest(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    text = text.replace('pcap = "baseline.pcapng"\n', "")
    if variant != "one-pcap":
        replacement = {
            "one-conn": 'conn = "events.log"\n',
            "orphaned-dns": 'dns = "dns.log"\n',
            "pcap-no-guest-ip": 'pcap = "observed.pcapng"\n',
        }.get(variant, "")
        text = text.replace('pcap = "observed.pcapng"\n', replacement)
    if variant == "pcap-no-guest-ip":
        text = text.replace('guest_ips = ["192.0.2.10"]\n', "")
    manifest.write_text(text, encoding="utf-8")
    result = CliRunner().invoke(
        app, ["runs", "import-recording", str(manifest), "--check"]
    )
    assert result.exit_code == 1
    assert diagnostic in result.stderr


@pytest.mark.parametrize(
    ("input_kind", "diagnostic"),
    [
        ("config-only", "Pass --suricata-config and --suricata-rules together"),
        ("zeek-logs", "Suricata replay requires pcap for both sessions"),
        ("eve-logs", "Choose one Suricata source"),
    ],
)
def test_suricata_replay_rejects_invalid_inputs(
    tmp_path: Path, input_kind: str, diagnostic: str
) -> None:
    manifest = _manifest(tmp_path)
    inputs = manifest.read_text(encoding="utf-8")
    if input_kind == "zeek-logs":
        inputs = inputs.replace("pcap =", "conn =")
    if input_kind == "eve-logs":
        inputs = inputs.replace("pcap =", 'eve = "eve.json"\npcap =')
    manifest.write_text(inputs, encoding="utf-8")
    config = tmp_path / "suricata.yaml"
    rules = tmp_path / "local.rules"
    config.touch()
    rules.touch()
    args = [
        "runs",
        "import-recording",
        str(manifest),
        "--check",
        "--suricata-config",
        str(config),
    ]
    if input_kind != "config-only":
        args.extend(["--suricata-rules", str(rules)])
    result = CliRunner().invoke(app, args, env={"NO_COLOR": "1", "COLUMNS": "120"})
    assert result.exit_code != 0
    assert diagnostic in unstyle(result.stderr)


@pytest.mark.parametrize("change", ["none", "rules", "during-replay"])
def test_recording_can_verify_input_fingerprint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    original = tmp_path / "original"
    original.mkdir()
    manifest = _manifest(original)
    engine = original / "suricata.yaml"
    rules = original / "local.rules"
    engine.write_bytes(b"test settings")
    rules.write_bytes(b"test rules")
    calls: list[str] = []

    def replay(*args: object, **kwargs: object) -> str:
        raise AssertionError("Fingerprinting must not launch a tool")

    monkeypatch.setattr("snare.network.zeek.run_tool", replay)
    runner = CliRunner()
    command = ["runs", "import-recording"]
    result = runner.invoke(
        app,
        [
            *command,
            str(manifest),
            "--suricata-config",
            str(engine),
            "--suricata-rules",
            str(rules),
            "--fingerprint-inputs",
        ],
    )
    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    assert document["files"] == {
        "baseline.memory_dump": sha256(b"").hexdigest(),
        "baseline.pcap": sha256(bytes.fromhex("0a0d0d0a")).hexdigest(),
        "manifest": sha256(manifest.read_bytes()).hexdigest(),
        "metadata": sha256((original / "metadata.json").read_bytes()).hexdigest(),
        "observed.memory_dump": sha256(b"").hexdigest(),
        "observed.pcap": sha256(bytes.fromhex("0a0d0d0a")).hexdigest(),
        "suricata.config": sha256(engine.read_bytes()).hexdigest(),
        "suricata.rules": sha256(rules.read_bytes()).hexdigest(),
    }
    receipt = tmp_path / "fingerprint.json"
    receipt.write_text(result.stdout, encoding="utf-8-sig")
    moved = tmp_path / "another-host"
    original.rename(moved)
    target = moved / "runs"
    if change == "rules":
        (moved / rules.name).write_bytes(b"different rules")

    def timeline(
        session: object, directory: Path, label: str, **kwargs: object
    ) -> list[object]:
        calls.append(label)
        if label == "Observed" and change == "during-replay":
            (directory / "observed.pcapng").write_bytes(b"updated capture")
        return []

    monkeypatch.setattr("snare.recording._timeline", timeline)
    reply = runner.invoke(
        app,
        [
            *command,
            str(moved / manifest.name),
            "--suricata-config",
            str(moved / engine.name),
            "--suricata-rules",
            str(moved / rules.name),
            "--expect-inputs",
            str(receipt),
            "--runs-dir",
            str(target),
        ],
    )
    if change == "none":
        assert reply.exit_code == 0, reply.output
        assert (Path(reply.stdout.strip()) / "metadata.json").is_file()
    else:
        assert reply.exit_code == 1
        assert not target.exists()
        assert (
            "suricata.rules" if change == "rules" else "observed.pcap"
        ) in reply.stderr
    assert calls == ([] if change == "rules" else ["Baseline", "Observed"])
