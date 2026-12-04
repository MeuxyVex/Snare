import json
from pathlib import Path
from shutil import copyfile

import pytest
from typer.testing import CliRunner

from snare.cli import app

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


@pytest.mark.parametrize("fail", [False, True])
def test_capture_manifest_replays_offline_before_publishing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: bool
) -> None:
    manifest = _manifest(tmp_path)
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
        assert args == ["zeek", "-r", str(source), "LogAscii::use_json=T"]
        calls.append((source.stem, "zeek"))
        if source.stem == "observed" and fail:
            raise ValueError("Simulated failed replay")
        fixture = "conn-baseline.log" if source.stem == "baseline" else "conn.log"
        copyfile(FIXTURE / "network" / "zeek" / fixture, directory / "conn.log")
        return ""

    for module in ("snare.acquisition.volatility", "snare.network.zeek"):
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
    preview = runner.invoke(app, [*args, "--check"])
    assert not run_root.exists()
    assert calls == [
        (side, tool)
        for side in ("baseline", "observed")
        for tool in ("pslist", "threads", "zeek")
    ]
    assert all(not directory.exists() for directory in directories)
    result = runner.invoke(app, args)
    if fail:
        for response in (preview, result):
            assert response.exit_code == 1
            assert not response.stdout
            assert "Observed session: Simulated failed replay" in response.stderr
        assert not run_root.exists()
    else:
        assert preview.exit_code == result.exit_code == 0, result.output
        check = json.loads(preview.stdout)
        assert check["observed"]["events_by_kind"]["memory.thread_snapshot"] == 3
        findings = json.loads(
            (Path(result.stdout.strip()) / "findings.json").read_bytes()
        )
        assert check["findings_by_type"] == {item["type"]: 1 for item in findings}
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
