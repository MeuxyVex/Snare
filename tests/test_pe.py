import json
from hashlib import sha256
from pathlib import Path
from struct import pack_into

import pytest
from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.file_correlation import matching_file_evidence
from snare.models import Event
from snare.pe import PeComparison, PeImage
from snare.recording import RecordingFingerprint

FIXTURE = Path(__file__).parent / "fixtures"


def _image(bits: int, sections: list[tuple[bytes, int, int, bytes]]) -> bytearray:
    """Build synthetic PE headers and inert section data for parser tests."""
    optional_size = 96 if bits == 32 else 112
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
    owned.unlink()
    export = tmp_path / "inspection.json"
    export.write_text(inspected.stdout, encoding="utf-8-sig")
    report = PeImage.model_validate_json(inspected.stdout)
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
        + f'''
[[observed.pe_inspections]]
path = "inspection.json"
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
    saved = runner.invoke(app, [*args, "--runs-dir", str(output)])
    assert saved.exit_code == 0, saved.output
    timeline = Path(saved.stdout.strip()) / "timeline.jsonl"
    events = list(read_events(timeline))
    index = next(
        i for i, event in enumerate(events) if event.kind == "file.pe_inspection"
    )
    assert events[index].data == Event.model_validate_json(standalone.stdout).data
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

    export.write_text(inspected.stdout.replace(report.image.sha256, "invalid"))
    output = tmp_path / "invalid-runs"
    invalid = runner.invoke(app, [*args, "--runs-dir", str(output)])
    assert invalid.exit_code == 1 and "image.sha256" in invalid.stderr
    assert not output.exists()
