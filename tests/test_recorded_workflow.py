import json
from collections import Counter
from pathlib import Path

import pytest
from pydantic import JsonValue
from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.models import Event
from snare.network.correlation import related_network_events

FIXTURE = Path(__file__).parent / "fixtures"
TIME = "2026-11-30T12:00:00Z"
RUNNER = CliRunner()


def run(*args: str) -> str:
    result = RUNNER.invoke(app, list(args))
    assert result.exit_code == 0, result.output
    return result.stdout


def recorded_timeline(root: Path, name: str) -> Path:
    observed = name == "observed"
    memory = FIXTURE / "memory"
    network = FIXTURE / "network" / "zeek"
    input_specs = [
        [
            "memory",
            "import-pslist",
            str(memory / ("pslist-observed.json" if observed else "pslist.json")),
            "--observed-at",
            TIME,
        ],
        [
            "memory",
            "import-dlllist",
            str(memory / f"dlllist-{name}.json"),
            "--observed-at",
            TIME,
        ],
        [
            "memory",
            "import-modules",
            str(memory / f"modules-{name}.json"),
            "--observed-at",
            TIME,
        ],
        [
            "memory",
            "import-threads",
            str(memory / f"threads-{name}.json"),
            "--observed-at",
            TIME,
        ],
        [
            "memory",
            "import-vadinfo",
            str(memory / f"vadinfo-{name}.json"),
            "--observed-at",
            TIME,
        ],
        [
            "memory",
            "import-verinfo",
            str(memory / f"verinfo-{name}.json"),
            "--observed-at",
            TIME,
        ],
        [
            "network",
            "import-zeek",
            "--conn",
            str(network / ("conn.log" if observed else "conn-baseline.log")),
            "--dns",
            str(network / "dns.log"),
            "--ssl",
            str(network / "ssl.log"),
            "--http",
            str(network / "http.log"),
            "--files",
            str(network / "files.log"),
            "--guest-ip",
            "192.0.2.10",
        ],
        [
            "network",
            "import-suricata",
            str(
                network.parent
                / "suricata"
                / ("observed.jsonl" if observed else "reference.jsonl")
            ),
        ],
        [
            "static",
            "import-file-hashes",
            str(memory / f"file-hashes-{name}.json"),
            "--observed-at",
            "2026-11-30T12:00:00.050000Z",
        ],
    ]
    sources = []
    for index, spec in enumerate(input_specs):
        path = root / f"{name}-{index}.jsonl"
        path.write_text(run(*spec), encoding="utf-8-sig")
        sources.append(str(path))
    timeline = root / f"{name}.jsonl"
    timeline.write_text(run("timeline", "merge-recorded", *sources), encoding="utf-8")
    return timeline


def test_recorded_lab_exports_reach_saved_report(tmp_path: Path) -> None:
    baseline = recorded_timeline(tmp_path, "baseline")
    observed = recorded_timeline(tmp_path, "observed")
    folder = Path(
        run(
            "timeline",
            "save-run",
            str(baseline),
            str(observed),
            "--metadata",
            str(FIXTURE / "memory" / "recorded-run.json"),
            "--runs-dir",
            str(tmp_path / "runs"),
        ).strip()
    )
    findings = json.loads((folder / "findings.json").read_bytes())
    expected = {
        "process.new": "process.snapshot",
        "module.new": "memory.module_snapshot",
        "module.version_new": "memory.module_version",
        "kernel.module_new": "kernel.module_snapshot",
        "memory.private_executable": "memory.vad_snapshot",
        "file.hash_changed": "file.hash_snapshot",
        "network.suspicious_upload": "network.flow",
        "network.suricata_alert": "network.suricata_alert",
    }
    assert len(findings) == len(expected)
    events = list(read_events(folder / "timeline.jsonl"))
    html = run("report", "run", str(folder))
    for finding in findings:
        reference = finding["evidence"][0]
        prefix, _, row = reference.partition("#")
        assert prefix == "timeline"
        assert events[int(row)].kind == expected.pop(finding["type"])
        assert f'href="#timeline-{row}"' in html
    assert not expected
    alert = next(item for item in findings if item["type"] == "network.suricata_alert")
    assert alert["target"]["signature_id"] == 9000002
    assert alert["target"]["category"] == "Synthetic test"
    assert "Synthetic observed traffic" in html
    assert "<code>frame.number == 42</code>" in html
    assert "Wireshark conversation filter" in html
    assert (
        "(ip.src == 192.0.2.10 and ip.dst == 198.51.100.20"
        " and tcp.srcport == 45231 and tcp.dstport == 443)" in html
    )
    assert '<h2 id="network-observations">Network observations</h2>' in html
    for value in (
        "demo.example",
        "updates.demo.example",
        "assets.demo.example",
        "abcdef0123456789abcdef0123456789",
        "t13d1516h2_0123456789ab_cdef01234567",
    ):
        assert f"<code>{value}</code>" in html
    http_index = next(
        i for i, event in enumerate(events) if event.kind == "network.http"
    )
    assert f'href="#timeline-{http_index}"' in html
    assert f'id="timeline-{http_index}"' in html
    assert "synthetic-password" not in html
    kernel = next(item for item in findings if item["type"] == "kernel.module_new")
    assert kernel["severity"] == "info"
    assert kernel["target"]["module"] == "DemoFilter.sys"
    event = events[int(kernel["evidence"][0].split("#")[1])]
    assert event.data["base"] == hex(18446735277703823360)
    assert "DemoFilter.sys" in html
    region = next(
        item for item in findings if item["type"] == "memory.private_executable"
    )
    assert region["severity"] == "info"
    assert region["target"]["size"] == 8192
    assert region["target"]["start"] == "0x40000"
    assert "PAGE_EXECUTE_READWRITE|PAGE_GUARD" in html
    changed_file = next(
        item for item in findings if item["type"] == "file.hash_changed"
    )
    assert changed_file["target"]["path"] == "c:/demo/assets.dll"
    assert changed_file["target"]["sha256"] == "c" * 64
    assert "c:/demo/assets.dll" in html
    network = json.loads(run("network", "summarize", str(folder / "timeline.jsonl")))
    assert network["outbound_destinations"][0]["reported_bytes"] == 2_097_152
    assert "<td>2,097,152</td>" in html
    assert network["dns_questions"][0]["query"] == "demo.example"

    target = tmp_path / "imported"
    import_args = (
        "runs",
        "import-recording",
        str(FIXTURE / "recorded-session.toml"),
        "--runs-dir",
        str(target),
    )
    preview = json.loads(run(*import_args, "--check"))
    assert not target.exists()
    assert preview["run_id"] == folder.name
    assert preview["observed"]["event_count"] == len(events)
    assert preview["observed"]["events_by_kind"]["network.tls"] == 2
    assert preview["observed"]["events_by_kind"]["network.file"] == 2
    assert preview["observed"]["events_by_kind"]["memory.thread_snapshot"] == 3
    assert preview["observed"]["last_event_at"] == "2026-11-30T12:00:00.050000Z"
    assert preview["findings_by_type"] == Counter(item["type"] for item in findings)

    imported = Path(run(*import_args).strip())
    for name in ("timeline.jsonl", "findings.json", "metadata.json"):
        assert (imported / name).read_bytes() == (folder / name).read_bytes()
    file_index = next(
        index
        for index, event in enumerate(events)
        if event.data.get("fuid") == "F-fixture-1"
    )
    related = related_network_events(imported / "timeline.jsonl", file_index)
    assert related is not None
    assert [entry.row.event.kind for entry in related.related] == ["network.http"]
    indicators = json.loads(run("network", "export-indicators", str(imported)))
    tls = {
        item["kind"]: item
        for item in indicators["indicators"]
        if item["kind"] in ("tls_server_name", "ja3", "ja4")
    }
    assert tls["tls_server_name"]["value"] == "updates.demo.example"
    assert tls["ja3"]["value"] == "abcdef0123456789abcdef0123456789"
    assert tls["ja4"]["value"] == "t13d1516h2_0123456789ab_cdef01234567"
    for item in tls.values():
        position = int(item["evidence"][0].split("#")[1])
        assert events[position].kind == "network.tls"
    hosts = [item for item in indicators["indicators"] if item["kind"] == "http_host"]
    assert [host["value"] for host in hosts] == ["assets.demo.example"]


def test_report_bounds_network_evidence_even_without_findings(tmp_path: Path) -> None:
    findings = tmp_path / "findings.json"
    findings.write_text("[]", encoding="utf-8")
    timeline = tmp_path / "timeline.jsonl"
    timeline.touch()
    args = ("report", "render", str(findings), "--timeline", str(timeline))
    assert 'id="network-observations"' not in run(*args)

    flows: list[tuple[str, JsonValue]] = [
        (f"198.51.100.{i}", None) for i in range(1, 23)
    ]
    flows.extend(
        [
            ("198.51.100.1", 1024),
            ("198.51.100.1", 512),
            ("198.51.100.2", 0),
            ("198.51.100.3", True),
            ("198.51.100.3", -1),
            ("198.51.100.22", 9000),
        ]
    )
    with timeline.open("w", encoding="utf-8") as stream:
        for index, (address, size) in enumerate(flows):
            event = Event.model_validate(
                {
                    "t_ns": index,
                    "wall_time": TIME,
                    "source": "network",
                    "kind": "network.flow",
                    "data": {
                        "direction": "outbound",
                        "destination_ip": address,
                        "bytes_sent": size,
                    },
                }
            )
            stream.write(event.model_dump_json() + "\n")

    html = run(*args)
    assert "No findings in this report." in html
    assert "3 observations of other values omitted." in html
    assert "<code>198.51.100.20</code>" in html
    assert "<code>198.51.100.21</code>" not in html
    assert "<td>1,536</td>" in html
    assert "<td>2 of 3</td>" in html
    assert "<td>0</td>" in html
    assert "<td>1 of 2</td>" in html
    destinations = html.split('<table aria-label="Outbound destination IP">', 1)[1]
    unmeasured = destinations.split("<code>198.51.100.3</code>", 1)[1].split(
        "</tr>", 1
    )[0]
    assert "<td>Unavailable</td>" in unmeasured
    assert "<td>0 of 3</td>" in unmeasured
    assert 'href="#timeline-0"' in html
    assert 'id="timeline-19"' in html
    assert 'id="timeline-20"' not in html
    assert 'href="#timeline-22">First flow with byte count</a>' in html
    assert 'id="timeline-22"' in html
    assert 'id="timeline-23"' not in html


@pytest.mark.parametrize(
    ("original", "replacement", "message"),
    [
        ('verinfo = "memory/verinfo-baseline.json"', "", "both sessions"),
        ('eve = "network/suricata/reference.jsonl"', "", "both sessions"),
        (
            'ssl = "network/zeek/ssl.log"\n'
            'http = "network/zeek/http.log"\n'
            'files = "network/zeek/files.log"\n'
            'eve = "network/suricata/reference.jsonl"',
            'http = "network/zeek/http.log"\n'
            'files = "network/zeek/files.log"\n'
            'eve = "network/suricata/reference.jsonl"',
            "ssl must be provided for both sessions",
        ),
        ('files = "network/zeek/files.log"', 'files = "network/zeek/conn.log"', "fuid"),
        (
            'eve = "network/suricata/observed.jsonl"',
            'eve = "network/zeek/conn.log"',
            "event_type",
        ),
        (
            'conn = "network/zeek/conn.log"',
            'conn = "network/zeek/absent.log"',
            "Observed session",
        ),
        (
            'pslist = "memory/pslist-observed.json"',
            'pslist = "memory/recorded-run.json"',
            "Invalid snapshot inventory",
        ),
        (
            "memory_observed_at = 2026-11-30T12:00:00Z",
            "memory_observed_at = 2026-11-30T12:00:00",
            "timezone",
        ),
    ],
)
def test_import_rejects_invalid_recordings_without_publishing(
    tmp_path: Path, original: str, replacement: str, message: str
) -> None:
    manifest = tmp_path / "recording.toml"
    fixture = (FIXTURE / "recorded-session.toml").read_text(encoding="utf-8")
    assert original in fixture
    fixture_dir = FIXTURE.resolve().as_posix()
    manifest.write_text(
        fixture.replace(original, replacement)
        .replace('"memory/', f'"{fixture_dir}/memory/')
        .replace('"network/', f'"{fixture_dir}/network/'),
        encoding="utf-8",
    )
    output = tmp_path / "runs"
    args = ["runs", "import-recording", str(manifest), "--runs-dir", str(output)]
    for options in ([], ["--check"]):
        result = RUNNER.invoke(app, [*args, *options])
        assert result.exit_code == 1, result.output
        assert message in result.stderr
        assert not result.stdout
        assert not output.exists()


def test_import_preserves_existing_run(tmp_path: Path) -> None:
    args = [
        "runs",
        "import-recording",
        str(FIXTURE / "recorded-session.toml"),
        "--runs-dir",
        str(tmp_path),
    ]
    saved = Path(run(*args).strip())
    before = {path.name: path.read_bytes() for path in saved.iterdir()}
    result = RUNNER.invoke(app, args)
    assert result.exit_code == 1, result.output
    assert {path.name: path.read_bytes() for path in saved.iterdir()} == before


def test_existing_manifest_with_only_required_exports_is_still_supported(
    tmp_path: Path,
) -> None:
    fixture = FIXTURE.resolve().as_posix()
    manifest = tmp_path / "legacy.toml"
    manifest.write_text(
        f'''
version = 1
metadata = "{fixture}/memory/recorded-run.json"

[baseline]
memory_observed_at = 2026-11-30T12:00:00Z
guest_ips = ["192.0.2.10"]
pslist = "{fixture}/memory/pslist.json"
conn = "{fixture}/network/zeek/conn-baseline.log"

[observed]
memory_observed_at = 2026-11-30T12:00:00Z
guest_ips = ["192.0.2.10"]
pslist = "{fixture}/memory/pslist-observed.json"
conn = "{fixture}/network/zeek/conn.log"
''',
        encoding="utf-8",
    )
    root = tmp_path / "runs"
    result = Path(
        run("runs", "import-recording", str(manifest), "--runs-dir", str(root)).strip()
    )
    findings = json.loads((result / "findings.json").read_bytes())
    assert {item["type"] for item in findings} == {
        "process.new",
        "network.suspicious_upload",
    }
