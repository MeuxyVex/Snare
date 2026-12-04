import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from struct import pack, pack_into
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from snare.acquisition.pe_inspections import pe_inspection_event, recorded_pe_image
from snare.cli import app
from snare.event_io import read_events
from snare.file_correlation import matching_file_evidence
from snare.models import Event, Finding
from snare.pdb import PdbMatch, read_pdb_identity
from snare.pe import CodeViewIdentity, PeComparison, PeImage, inspect_pe
from snare.profiles.symbols import SymbolMap, SymbolResolution
from snare.recording import RecordingFingerprint
from snare.timeline import findings_with_events
from snare.web.dashboard import create_dashboard

FIXTURE = Path(__file__).parent / "fixtures"
PDB_GUID = UUID("c0ffee11-1122-3344-5566-778899aabbcc")


def _native_pdb(guid: UUID, age: int) -> bytearray:
    """Create inert PDB metadata with a split directory and non-empty stream 0."""
    block_size = 512
    data = bytearray(8 * block_size)
    entries = [128, block_size, 28, *([0xFFFFFFFF] * 126), 5, 7]
    directory = pack(f"<{len(entries)}I", *entries)
    pack_into(
        "<32sIIIIII",
        data,
        0,
        b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0",
        block_size,
        1,
        8,
        len(directory),
        0,
        3,
    )
    pack_into("<II", data, 3 * block_size, 6, 4)
    data[6 * block_size : 7 * block_size] = directory[:block_size]
    data[4 * block_size : 4 * block_size + len(directory) - block_size] = directory[
        block_size:
    ]
    pack_into("<III16s", data, 7 * block_size, 20000404, 0, age, guid.bytes_le)
    return data


def test_verify_pdb_against_saved_codeview_records(tmp_path: Path) -> None:
    exe = tmp_path / "owned.exe"
    exe.write_bytes(_image(64, [(b".text", 4096, 0x60000020, b"\0" * 64)]))
    image = inspect_pe(exe)
    inspection = tmp_path / "inspection.json"
    pdb = tmp_path / "renamed.pdb"
    image.codeview = [
        CodeViewIdentity(guid=PDB_GUID, age=2),
        CodeViewIdentity(guid=UUID(int=1), age=3),
    ]
    inspection.write_text(image.model_dump_json(), encoding="utf-8-sig")
    runner = CliRunner()
    args = ["static", "verify-pdb", str(inspection), str(pdb)]
    for guid, age, code in [(PDB_GUID, 2, 0), (PDB_GUID, 3, 1), (UUID(int=1), 2, 1)]:
        pdb.write_bytes(_native_pdb(guid, age))
        completed = runner.invoke(app, args)
        assert completed.exit_code == code, completed.output
        result = PdbMatch.model_validate_json(completed.stdout)
        assert result.expected == image.codeview
        assert result.sha256 == image.image.sha256
        assert result.observed == CodeViewIdentity(guid=guid, age=age)
        assert result.matched == (code == 0)

    image.codeview = []
    inspection.write_text(image.model_dump_json(), encoding="utf-8")
    completed = runner.invoke(app, args)
    assert completed.exit_code == 1 and completed.stdout == ""
    assert "does not contain a CodeView identity" in completed.stderr


@pytest.mark.parametrize(
    ("offset", "value", "error"),
    [
        (0, 0, "native MSF 7"),
        (44, 0xFFFFFFFC, "directory layout"),
        (3 * 512 + 4, 6, "directory block"),
        (6 * 512, 0xFFFFFFFF, "stream table"),
        (6 * 512 + 8, 27, "info stream is missing or truncated"),
        (4 * 512 + 8, 8, "info stream block"),
        (7 * 512, 1, "info stream version"),
    ],
)
def test_rejects_invalid_pdb_metadata(
    tmp_path: Path, offset: int, value: int, error: str
) -> None:
    data = _native_pdb(PDB_GUID, 2)
    pack_into("<I", data, offset, value)
    path = tmp_path / "invalid.pdb"
    path.write_bytes(data)
    with pytest.raises(ValueError, match=error):
        read_pdb_identity(path)


def test_rejects_truncated_pdb(tmp_path: Path) -> None:
    path = tmp_path / "invalid.pdb"
    path.write_bytes(_native_pdb(PDB_GUID, 2)[:-1])
    with pytest.raises(ValueError, match="block layout"):
        read_pdb_identity(path)


def _pdb_with_publics(*, omap: bool = False) -> bytearray:
    def record(kind: int, payload: bytes) -> bytes:
        length = 4 + len(payload)
        return (
            pack("<HH", length + (-length % 4) - 2, kind) + payload + bytes(-length % 4)
        )

    def public(name: bytes, section: int, offset: int) -> bytes:
        return record(0x110E, pack("<IIH", 0, offset, section) + name + b"\0")

    block_size = 512
    gss = (
        record(0x110C, bytes(504))
        + public(b"Entry", 1, 4)
        + public(b"Alias", 1, 4)
        + public(b"Entry", 1, 4)
        + public(b"OtherSection", 2, 8)
        + public(b"OutOfRange", 1, 64)
        + public(b"Absolute", 0xFFFF, 4)
    )
    dbi = pack(
        "<iII6H5iI2iHHI",
        -1,
        19990903,
        2,
        0xFFFF,
        0,
        0xFFFF,
        0,
        4,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        10,
        0,
        0,
        0x8664,
        0,
    ) + pack("<5H", 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 5 if omap else 0xFFFF)
    directory = pack("<10I", 5, 0xFFFFFFFF, 28, 0, len(dbi), len(gss), 7, 9, 10, 8)
    data = _native_pdb(PDB_GUID, 2)
    data.extend(bytes(3 * block_size))
    pack_into("<III", data, 40, 11, len(directory), 0)
    data[6 * block_size : 6 * block_size + len(directory)] = directory
    data[9 * block_size : 9 * block_size + len(dbi)] = dbi
    data[10 * block_size :] = gss[:block_size]
    data[8 * block_size : 8 * block_size + len(gss) - block_size] = gss[block_size:]
    return data


def test_export_pdb_publics_resolves_exact_addresses(tmp_path: Path) -> None:
    exe = tmp_path / "owned.exe"
    exe.write_bytes(
        _image(
            64,
            [
                (b".text", 4096, 0x60000020, bytes(64)),
                (b".data", 8192, 0x40000040, bytes(64)),
            ],
        )
    )
    image = inspect_pe(exe)
    image.codeview = [CodeViewIdentity(guid=PDB_GUID, age=2)]
    inspection = tmp_path / "inspection.json"
    inspection.write_text(image.model_dump_json(), encoding="utf-8")
    pdb = tmp_path / "renamed.pdb"
    pdb.write_bytes(_pdb_with_publics())
    args = ["static", "pdb-publics", str(inspection), str(pdb)]
    runner = CliRunner()
    exported = runner.invoke(app, args)
    assert exported.exit_code == 0, exported.output
    mapping = SymbolMap.model_validate_json(exported.stdout)
    assert mapping.sha256 == image.image.sha256
    assert mapping.ranges() == {
        (4100, 1, "Alias"),
        (4100, 1, "Entry"),
        (8200, 1, "OtherSection"),
    }
    saved_map = tmp_path / "publics.json"
    saved_map.write_text(exported.stdout, encoding="utf-8")
    resolved = runner.invoke(
        app,
        [
            "static",
            "resolve-symbols",
            str(inspection),
            str(saved_map),
            "4100",
            "4101",
            "8200",
        ],
    )
    assert resolved.exit_code == 0, resolved.output
    assert [
        row.status
        for row in SymbolResolution.model_validate_json(resolved.stdout).addresses
    ] == ["ambiguous", "unmapped", "matched"]

    pdb.write_bytes(_pdb_with_publics(omap=True))
    rejected = runner.invoke(app, args)
    assert rejected.exit_code == 1 and rejected.stdout == ""
    assert "OMAP" in rejected.stderr

    invalid_record = _pdb_with_publics()
    pack_into("<H", invalid_record, 10 * 512 + 508, 0xFFFF)
    pdb.write_bytes(invalid_record)
    rejected = runner.invoke(app, args)
    assert rejected.exit_code == 1 and rejected.stdout == ""
    assert "symbol record length" in rejected.stderr

    image.codeview = [CodeViewIdentity(guid=PDB_GUID, age=3)]
    inspection.write_text(image.model_dump_json(), encoding="utf-8")
    rejected = runner.invoke(app, args)
    assert rejected.exit_code == 1 and rejected.stdout == ""
    assert "GUID and age do not match" in rejected.stderr


def test_recording_replays_native_pdb_symbols_into_dashboard(tmp_path: Path) -> None:
    binary = tmp_path / "demo.dll"
    binary.write_bytes(
        _image(
            64,
            [
                (b".text", 0x1000, 0x60000020, bytes(64)),
                (b".text2", 0x2000, 0x60000020, bytes(64)),
            ],
        )
    )
    image = inspect_pe(binary)
    image.codeview = [CodeViewIdentity(guid=PDB_GUID, age=2)]
    export = tmp_path / "inspection.json"
    export.write_text(image.model_dump_json(), encoding="utf-8")
    pdb = tmp_path / "demo.pdb"
    pdb.write_bytes(_pdb_with_publics())
    threads = tmp_path / "threads.json"
    guest_path = "C:/Demo/display.dll"
    threads.write_text(
        json.dumps(
            [
                {
                    "PID": 4300,
                    "TID": 5031,
                    "Win32StartAddress": 0x200000 + 0x2008,
                    "Win32StartPath": guest_path,
                    "CreateTime": "2026-11-30T11:59:11Z",
                }
            ]
        ),
        encoding="utf-8",
    )
    fixture_dir = FIXTURE.resolve().as_posix()
    original = (FIXTURE / "recorded-session.toml").read_text(encoding="utf-8")
    manifest_text = (
        original.replace('"memory/', f'"{fixture_dir}/memory/')
        .replace('"network/', f'"{fixture_dir}/network/')
        .replace(f'"{fixture_dir}/memory/threads-observed.json"', '"threads.json"')
        + f'''
[[observed.pe_inspections]]
path = "inspection.json"
pdb = "demo.pdb"
guest_path = "{guest_path}"
observed_at = 2026-11-30T12:00:00.060000Z
'''
    )
    manifest = tmp_path / "session.toml"
    manifest.write_text(manifest_text, encoding="utf-8")
    runner = CliRunner()
    event_args = [
        "static",
        "import-pe",
        str(export),
        "--guest-path",
        guest_path,
        "--observed-at",
        "2026-11-30T12:00:00.060000Z",
        "--pdb",
        str(pdb),
    ]
    standalone = runner.invoke(app, event_args)
    assert standalone.exit_code == 0, standalone.output
    expected_event = Event.model_validate_json(standalone.stdout)
    assert "demo.pdb" not in standalone.stdout
    conflict = runner.invoke(app, [*event_args, "--symbols", str(export)])
    assert conflict.exit_code == 1 and "Choose one symbol source" in conflict.stderr

    args = ["runs", "import-recording", str(manifest)]
    inputs = runner.invoke(app, [*args, "--fingerprint-inputs"])
    assert inputs.exit_code == 0, inputs.output
    expected_inputs = RecordingFingerprint.model_validate_json(inputs.stdout)
    input_key = "observed.pe_inspections.1.pdb"
    assert expected_inputs.files[input_key] == sha256(pdb.read_bytes()).hexdigest()
    fingerprint = tmp_path / "fingerprint.json"
    fingerprint.write_text(inputs.stdout, encoding="utf-8")

    runs = tmp_path / "runs"
    saved = runner.invoke(
        app, [*args, "--runs-dir", str(runs), "--expect-inputs", str(fingerprint)]
    )
    assert saved.exit_code == 0, saved.output
    run = Path(saved.stdout.strip())
    events = list(read_events(run / "timeline.jsonl"))
    inspection_index = next(
        i for i, row in enumerate(events) if row.kind == "file.pe_inspection"
    )
    assert events[inspection_index].data == expected_event.data
    process = next(
        i
        for i, row in enumerate(events)
        if row.kind == "process.snapshot" and row.data.get("pid") == 4300
    )
    thread = next(
        i for i, row in enumerate(events) if row.kind == "memory.thread_snapshot"
    )
    pdb.unlink()
    with TestClient(create_dashboard(runs), base_url="http://127.0.0.1") as client:
        route = f"/runs/{run.name}/processes/{process}"
        result = client.get(f"/api/v1{route}", params={"kind": "threads"})
        assert result.status_code == 200
        assert result.json()["thread_context"][str(thread)]["pe_symbol_candidate"] == {
            "inspection_index": inspection_index,
            "name": "OtherSection",
            "offset": 0,
        }
        page = client.get(route, params={"kind": "threads"})
        assert "OtherSection+0x0" in page.text

    mutated = _pdb_with_publics()
    pack_into("<I", mutated, 7 * 512 + 8, 3)
    pdb.write_bytes(mutated)
    replay = runner.invoke(app, [*args, "--check", "--expect-inputs", str(fingerprint)])
    assert replay.exit_code == 1 and input_key in replay.stderr
    rejected = runner.invoke(app, [*args, "--check"])
    assert rejected.exit_code == 1 and "GUID and age do not match" in rejected.stderr
    manifest.write_text(
        manifest_text + 'symbols = "different.json"\n', encoding="utf-8"
    )
    conflict = runner.invoke(app, [*args, "--check"])
    assert conflict.exit_code == 1 and "Choose one symbol source" in conflict.stderr


def _image(
    bits: int, sections: list[tuple[bytes, int, int, bytes]], *, debug_size: int = 0
) -> bytearray:
    """Build synthetic PE headers and inert section data for parser tests."""
    base_size = 96 if bits == 32 else 112
    optional_size = base_size + (7 * 8 if debug_size else 0)
    start = 0x80
    table = start + 24 + optional_size
    data = bytearray(0x200 * (1 + len(sections)))
    data[:2] = b"MZ"
    pack_into("<I", data, 0x3C, start)
    data[start : start + 4] = b"PE\0\0"
    pack_into(
        "<HHIIIHH",
        data,
        start + 4,
        0x14C if bits == 32 else 0x8664,
        len(sections),
        0,
        0,
        0,
        optional_size,
        2,
    )
    pack_into("<H", data, start + 24, 0x10B if bits == 32 else 0x20B)
    pack_into("<I", data, start + 24 + 16, 0x1000)
    if debug_size:
        directories = start + 24 + base_size
        pack_into("<I", data, directories - 4, 7)
        pack_into("<II", data, directories + 6 * 8, 0x1000, debug_size)
    for i, (name, rva, flags, content) in enumerate(sections):
        offset = 0x200 * (i + 1) if content else 0
        pack_into(
            "<8sIIII12xI",
            data,
            table + 40 * i,
            name,
            len(content),
            rva,
            0x200 if content else 0,
            offset,
            flags,
        )
        if content:
            data[offset : offset + len(content)] = content
    return data


@pytest.mark.parametrize(("bits", "format_name"), [(32, "PE32"), (64, "PE32+")])
def test_inspect_pe_reports_raw_hash_and_uninitialized_section(
    tmp_path: Path, bits: int, format_name: str
) -> None:
    path = tmp_path / "owned.exe"
    image = _image(
        bits,
        [(b".text", 0x1000, 0x60000020, b"owned test"), (b".bss", 0x2000, 0, b"")],
    )
    path.write_bytes(image)
    result = CliRunner().invoke(app, ["static", "inspect-pe", str(path)])
    assert result.exit_code == 0, result.output
    info = PeImage.model_validate_json(result.stdout)
    assert info.image.format == format_name
    assert info.image.sha256 == sha256(image).hexdigest()
    assert info.image.entry_point_rva == 0x1000
    text, bss = info.sections
    assert text.executable
    assert text.raw_sha256 == sha256(image[0x200:0x400]).hexdigest()
    assert bss.raw_sha256 is None


def test_compare_pe_retains_layout_permissions_and_duplicate_names(
    tmp_path: Path,
) -> None:
    before, after = tmp_path / "a.exe", tmp_path / "b.exe"
    before.write_bytes(
        _image(
            64,
            [
                (b".text", 0x1000, 0x60000020, b"one"),
                (b".text", 0x2000, 0x60000020, b"two"),
                (b".data", 0x3000, 0x40000040, b"old"),
                (b".old", 0x4000, 0x60000020, b"retired"),
            ],
        )
    )
    after.write_bytes(
        _image(
            64,
            [
                (b".text", 0x1000, 0x60000020, b"one"),
                (b".text", 0x2000, 0x40000020, b"TWO"),
                (b".data", 0x3000, 0x40000040, b"new"),
                (b".new", 0x5000, 0x60000020, b"added"),
            ],
        )
    )
    result = CliRunner().invoke(app, ["static", "compare-pe", str(before), str(after)])
    assert result.exit_code == 0, result.output
    comparison = PeComparison.model_validate_json(result.stdout)
    assert comparison.reference.sha256 != comparison.observed.sha256
    added, removed, changed = comparison.executable_section_changes
    assert added.status == "added" and added.observed and added.observed.name == ".new"
    assert (
        removed.status == "removed"
        and removed.reference
        and removed.reference.name == ".old"
    )
    assert changed.name_occurrence == 2
    assert changed.changed_fields == ["characteristics", "raw_sha256"]

    updated = bytearray(after.read_bytes())
    pack_into("<I", updated, 0x80 + 24 + 112 + 12, 0x1100)
    after.write_bytes(updated)
    result = CliRunner().invoke(app, ["static", "compare-pe", str(before), str(after)])
    assert result.exit_code == 0, result.output
    assert PeComparison.model_validate_json(result.stdout).executable_section_changes[
        2
    ].changed_fields == ["rva"]


@pytest.mark.parametrize("corruption", ["truncated", "overlap", "header-offset"])
def test_inspect_pe_rejects_malformed_ranges(tmp_path: Path, corruption: str) -> None:
    path = tmp_path / "invalid.exe"
    data = _image(64, [(b".a", 4096, 0, b"a"), (b".b", 8192, 0, b"b")])
    if corruption == "truncated":
        data = data[:-1]
    elif corruption == "overlap":
        pack_into("<I", data, 0x80 + 24 + 112 + 40 + 20, 0x200)
    else:
        pack_into("<I", data, 0x3C, 0xFFFFFFFF)
    path.write_bytes(data)
    result = CliRunner().invoke(app, ["static", "inspect-pe", str(path)])
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Unable to inspect" in result.stderr


def test_replay_pe_inspection_without_binary(tmp_path: Path) -> None:
    runner = CliRunner()
    owned = tmp_path / "owned.exe"
    owned.write_bytes(
        _image(64, [(b".text", 4096, 0x60000020, b"owned data")]).ljust(4096, b"\0")
    )
    inspected = runner.invoke(app, ["static", "inspect-pe", str(owned)])
    assert inspected.exit_code == 0, inspected.output
    owned.write_bytes(
        _image(64, [(b".text", 4096, 0x60000020, b"reference!")]).ljust(4096, b"\0")
    )
    reference = inspect_pe(owned)
    (tmp_path / "reference.json").write_text(
        reference.model_dump_json(), encoding="utf-8"
    )
    owned.unlink()
    export = tmp_path / "inspection.json"
    export.write_text(inspected.stdout, encoding="utf-8-sig")
    report = PeImage.model_validate_json(inspected.stdout)
    symbol_map = tmp_path / "symbols.json"
    symbol_map.write_text(
        json.dumps(
            {
                "sha256": report.image.sha256,
                "symbols": [{"name": "RecordedFunction", "rva": 4096, "size": 8}],
            }
        ),
        encoding="utf-8",
    )
    guest_path = "C:/Demo/owned.exe"
    standalone = runner.invoke(
        app,
        [
            "static",
            "import-pe",
            str(export),
            "--guest-path",
            guest_path,
            "--observed-at",
            "2026-11-30T12:00:00.060000Z",
            "--symbols",
            str(symbol_map),
        ],
    )
    assert standalone.exit_code == 0, standalone.output
    assert Event.model_validate_json(standalone.stdout).data["size_bytes"] == 4096

    files = (FIXTURE / "network" / "zeek" / "files.log").read_text(encoding="utf-8")
    (tmp_path / "files.log").write_text(
        files.replace("AB" * 32, report.image.sha256), encoding="utf-8"
    )
    (tmp_path / "inventory.json").write_text(
        json.dumps(
            [{"path": guest_path, "sha256": report.image.sha256, "size_bytes": 4096}]
        ),
        encoding="utf-8",
    )
    fixture_dir = FIXTURE.resolve().as_posix()
    raw_manifest = (FIXTURE / "recorded-session.toml").read_text(encoding="utf-8")
    baseline_inspection = r"""
[[baseline.pe_inspections]]
path = "reference.json"
guest_path = 'C:\DEMO\OWNED.EXE'
observed_at = 2026-11-30T12:00:00.060000Z

[observed]
"""
    manifest = tmp_path / "session.toml"
    manifest.write_text(
        raw_manifest.replace('"memory/', f'"{fixture_dir}/memory/')
        .replace('"network/', f'"{fixture_dir}/network/')
        .replace(
            f'"{fixture_dir}/memory/file-hashes-observed.json"', '"inventory.json"'
        )
        .replace(
            f'files = "{fixture_dir}/network/zeek/files.log"', 'files = "files.log"'
        )
        .replace("[observed]", baseline_inspection)
        + f'''
[[observed.pe_inspections]]
path = "inspection.json"
symbols = "symbols.json"
guest_path = "{guest_path}"
observed_at = 2026-11-30T12:00:00.060000Z
''',
        encoding="utf-8",
    )
    args = ["runs", "import-recording", str(manifest)]
    inputs = runner.invoke(app, [*args, "--fingerprint-inputs"])
    assert inputs.exit_code == 0, inputs.output
    fingerprint = RecordingFingerprint.model_validate_json(inputs.stdout)
    assert (
        fingerprint.files["observed.pe_inspections.1"]
        == sha256(export.read_bytes()).hexdigest()
    )
    output = tmp_path / "runs"
    assert "baseline.pe_inspections.1" in fingerprint.files
    assert (
        fingerprint.files["observed.pe_inspections.1.symbols"]
        == sha256(symbol_map.read_bytes()).hexdigest()
    )
    saved = runner.invoke(app, [*args, "--runs-dir", str(output)])
    assert saved.exit_code == 0, saved.output
    timeline = Path(saved.stdout.strip()) / "timeline.jsonl"
    events = list(read_events(timeline))
    index = next(
        i for i, event in enumerate(events) if event.kind == "file.pe_inspection"
    )
    assert events[index].data == Event.model_validate_json(standalone.stdout).data
    assert events[index].data["symbol_map"] == json.loads(symbol_map.read_bytes())
    findings = [
        Finding.model_validate(row)
        for row in json.loads((timeline.parent / "findings.json").read_bytes())
    ]
    (finding,) = (row for row in findings if row.type == "file.pe_sections_changed")
    assert finding.evidence == [f"timeline#{index}"]
    assert finding.target["reference_sha256"] == reference.image.sha256
    html = runner.invoke(app, ["report", "run", str(timeline.parent)])
    assert html.exit_code == 0, html.output
    assert "file.pe_sections_changed" in html.stdout
    assert f'href="#timeline-{index}"' in html.stdout
    matches = matching_file_evidence(timeline, index, offset=0, limit=20)
    assert matches is not None
    assert {row.event.kind for row in matches.matches} == {
        "network.file",
        "file.hash_snapshot",
    }
    for row in matches.matches:
        reverse = matching_file_evidence(timeline, row.index, offset=0, limit=20)
        assert reverse is not None
        assert index in {match.index for match in reverse.matches}

    original_symbols = symbol_map.read_bytes()
    symbol_map.write_text(
        original_symbols.decode().replace(report.image.sha256, "f" * 64)
    )
    invalid_mapping = runner.invoke(app, [*args, "--check"])
    assert (
        invalid_mapping.exit_code == 1
        and "differs from the PE inspection" in invalid_mapping.stderr
    )
    symbol_map.write_bytes(original_symbols)
    export.write_text(inspected.stdout.replace(report.image.sha256, "invalid"))
    output = tmp_path / "invalid-runs"
    invalid = runner.invoke(app, [*args, "--runs-dir", str(output)])
    assert invalid.exit_code == 1 and "image.sha256" in invalid.stderr
    assert not output.exists()


def test_timeline_pe_findings_require_one_comparable_reference(tmp_path: Path) -> None:
    def inspection(bits: int, text: bytes, data: bytes, path: str) -> Event:
        file = tmp_path / "owned.exe"
        file.write_bytes(
            _image(
                bits,
                [
                    (b".text", 4096, 0x60000020, text),
                    (b".data", 8192, 0x40000040, data),
                ],
            )
        )
        export = tmp_path / "inspection.json"
        export.write_text(inspect_pe(file).model_dump_json(), encoding="utf-8")
        return pe_inspection_event(export, path, datetime(2026, 12, 4, tzinfo=UTC))

    path = "C:/Demo/owned.exe"
    reference = inspection(64, b"one", b"unchanged", path)
    other_reference = inspection(64, b"two", b"unchanged", path)
    observed = inspection(64, b"changed", b"unchanged", path)
    data_change = inspection(64, b"one", b"changed", path)
    different_machine = inspection(32, b"changed", b"unchanged", path)
    unrelated = inspection(64, b"changed", b"unchanged", "C:/Demo/other.exe")
    assert not list(findings_with_events([reference, other_reference], [observed]))
    assert not list(
        findings_with_events([reference], [data_change, different_machine, unrelated])
    )
    results = list(findings_with_events([reference, reference], [observed, observed]))
    assert len(results) == 1 and results[0][1].evidence == ["timeline#0"]


def test_resolve_recorded_symbol_ranges_for_the_matching_pe(tmp_path: Path) -> None:
    file = tmp_path / "owned.exe"
    file.write_bytes(_image(64, [(b".text", 4096, 0x60000020, b"\0" * 64)]))
    image = inspect_pe(file)
    inspection = tmp_path / "inspection.json"
    inspection.write_text(image.model_dump_json(), encoding="utf-8-sig")
    symbols = tmp_path / "symbols.json"
    digest = image.image.sha256
    entry = {"name": "DemoFunction", "rva": 4096, "size": 16}
    alias = {"name": "RecordedAlias", "rva": 4104, "size": 8}
    symbols.write_text(
        json.dumps({"sha256": digest, "symbols": [entry, entry, alias]}),
        encoding="utf-8",
    )
    runner = CliRunner()
    args = ["static", "resolve-symbols", str(inspection), str(symbols)]
    completed = runner.invoke(app, [*args, "0x1004", "4104", "0x1010", "4104"])
    assert completed.exit_code == 0, completed.output
    resolved = SymbolResolution.model_validate_json(completed.stdout)
    assert resolved.sha256 == digest
    matched, ambiguous, unmapped, repeated = resolved.addresses
    assert matched.status == "matched" and matched.symbols[0].offset == 4
    assert ambiguous.status == "ambiguous"
    assert [item.name for item in ambiguous.symbols] == [
        "DemoFunction",
        "RecordedAlias",
    ]
    assert unmapped.status == "unmapped" and unmapped.symbols == []
    assert repeated == ambiguous

    invalid_maps = [
        ({"sha256": "f" * 64, "symbols": [entry]}, "differs from the PE inspection"),
        (
            {"sha256": digest, "symbols": [{**entry, "size": 65}]},
            "outside its PE section",
        ),
        (
            {"sha256": digest, "symbols": [{**entry, "rva": 0xFFFFFFFF, "size": 2}]},
            "exceeds the 32-bit RVA space",
        ),
    ]
    for invalid, diagnostic in invalid_maps:
        symbols.write_text(json.dumps(invalid), encoding="utf-8")
        rejected = runner.invoke(app, [*args, "0x1004"])
        assert rejected.exit_code == 1 and not rejected.stdout
        assert diagnostic in rejected.stderr


@pytest.mark.parametrize("bits", [32, 64])
def test_inspection_preserves_codeview_identity_without_the_build_path(
    tmp_path: Path, bits: int
) -> None:
    guid = UUID("30f981e2-fdb3-4321-81f0-0badf0012300")
    build_path = rb"C:\Private\Build\Demo.pdb" + b"\0"
    record = pack("<4s16sI", b"RSDS", guid.bytes_le, 7) + build_path
    valid = pack("<12xIIII", 2, len(record), 0x1040, 0x240)
    invalid = pack("<12xIIII", 2, len(record), 0x1060, 0xFFFFFFF0)
    payload = (valid + invalid).ljust(64, b"\0") + record
    file = tmp_path / "owned.exe"
    file.write_bytes(
        _image(bits, [(b".rdata", 0x1000, 0x40000040, payload)], debug_size=56)
    )
    image = inspect_pe(file)
    (identifier,) = image.codeview
    assert identifier.guid == guid and identifier.age == 7
    serialized = image.model_dump_json()
    assert "Build" not in serialized and "Demo.pdb" not in serialized

    export = tmp_path / "inspection.json"
    export.write_text(serialized, encoding="utf-8")
    event = pe_inspection_event(
        export, "C:/Demo/owned.exe", datetime(2026, 12, 4, tzinfo=UTC)
    )
    assert recorded_pe_image(event).codeview == image.codeview
