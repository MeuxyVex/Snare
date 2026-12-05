import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from snare.cli import app
from snare.detectors.offline import classify
from snare.indicator_match import IndicatorMatches
from snare.models import Event
from snare.report.indicators import RunIndicators
from snare.runs import load_run, save_run
from snare.signature_catalog import SignatureEntry, save_catalog_export
from snare.web.dashboard import create_dashboard

FIXTURE = Path(__file__).parent / "fixtures" / "memory" / "recorded-run.json"
PAYLOAD = b"Owned synthetic test file for exact hash matching.\n"
TIME = datetime(2026, 11, 30, 12, tzinfo=UTC)


def _file(index: int, path: str, contents: bytes) -> Event:
    return Event(
        source="analyst",
        kind="file.hash_snapshot",
        t_ns=index,
        wall_time=TIME,
        data={
            "path": path,
            "sha256": sha256(contents).hexdigest(),
            "size_bytes": len(contents),
        },
    )


def test_export_validates_evidence_and_deduplicates_file_hashes(tmp_path: Path) -> None:
    file = _file(0, "C:/Demo/Observed.exe", PAYLOAD)
    copy = _file(1, "C:/Demo/Copy.exe", PAYLOAD)
    empty = _file(2, "C:/Demo/Empty.bin", b"")
    unrelated = _file(3, "C:/Demo/Unrelated.exe", b"not selected")
    network = Event(
        source="network",
        kind="network.dns",
        t_ns=4,
        wall_time=TIME,
        data={"direction": "outbound", "query": "demo.example"},
    )
    findings = [
        classify(index, event) for index, event in enumerate((file, copy, empty))
    ]
    assert all(findings)
    selected = [finding for finding in findings if finding is not None]
    selected[0].evidence.append("timeline#000")
    run = save_run(
        tmp_path, load_run(FIXTURE), [file, copy, empty, unrelated, network], selected
    )
    runner = CliRunner()
    args = ["export", str(run)]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    indicators = RunIndicators.model_validate_json(result.stdout)
    assert indicators.run_id == run.name
    assert indicators.network[0].value == "demo.example"
    assert indicators.network[0].evidence == ["timeline#4"]
    assert len(indicators.files) == 2
    digest = sha256(PAYLOAD).hexdigest()
    entry = next(item for item in indicators.files if item.sha256 == digest)
    assert entry.evidence == ["timeline#0", "timeline#1"]
    assert entry.finding_ids == ["offline-000000", "offline-000001"]
    assert entry.paths == [r"c:\demo\copy.exe", r"c:\demo\observed.exe"]

    rules = runner.invoke(app, [*args, "--format", "yara"])
    assert rules.exit_code == 0, rules.output
    assert rules.stdout.count(f"rule snare_sha256_{digest}") == 1
    assert f'hash.sha256(0, filesize) == "{digest}"' in rules.stdout
    assert "filesize == 0" in rules.stdout
    assert "Unrelated.exe" not in rules.stdout
    assert sha256(b"not selected").hexdigest() not in rules.stdout
    (tmp_path / "rules.yara").write_text(rules.stdout, encoding="utf-8")
    (tmp_path / "observed.exe").write_bytes(PAYLOAD)
    (tmp_path / "different.exe").write_bytes(b"different")
    (tmp_path / "empty.bin").touch()


def test_export_rejects_file_finding_without_matching_evidence(tmp_path: Path) -> None:
    file = _file(0, "C:/Demo/Observed.exe", PAYLOAD)
    finding = classify(0, file)
    assert finding is not None
    finding.target["sha256"] = "a" * 64
    run = save_run(tmp_path, load_run(FIXTURE), [file], [finding])
    for format_name in ("json", "yara"):
        result = CliRunner().invoke(app, ["export", str(run), "--format", format_name])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert "has no matching timeline evidence" in result.stderr


def test_match_indicator_export_in_another_run(tmp_path: Path) -> None:
    file = _file(0, "C:/Demo/Observed.exe", PAYLOAD)
    finding = classify(0, file)
    assert finding is not None
    dns = Event(
        source="network",
        kind="network.dns",
        t_ns=1,
        wall_time=TIME,
        data={"direction": "outbound", "query": "Demo.Example."},
    )
    metadata = load_run(FIXTURE)
    reference = save_run(tmp_path, metadata, [file, dns], [finding])
    runner = CliRunner()
    exported = runner.invoke(app, ["export", str(reference)])
    assert exported.exit_code == 0, exported.output
    bundle = RunIndicators.model_validate_json(exported.stdout)
    bundle.files.append(bundle.files[0].model_copy())
    document = tmp_path / "reference.json"
    document.write_text(bundle.model_dump_json(), encoding="utf-8-sig")

    digest = sha256(PAYLOAD).hexdigest()
    network_file = Event(
        source="network",
        kind="network.file",
        t_ns=3,
        wall_time=TIME,
        data={"sha256": digest.upper(), "missing_bytes": 0},
    )
    observed_id = "20261130-120001-cheat-c0ffee00"
    observed = save_run(
        tmp_path,
        metadata.model_copy(update={"run_id": observed_id}),
        [
            _file(0, "C:/Demo/Unmatched.exe", b"other bytes"),
            _file(1, "C:/Demo/Renamed.exe", PAYLOAD),
            dns.model_copy(update={"t_ns": 2}),
            network_file,
            network_file.model_copy(
                update={"t_ns": 4, "data": {**network_file.data, "missing_bytes": 1}}
            ),
        ],
        [],
    )
    arguments = ["match", str(observed), "--indicators", str(document)]
    result = runner.invoke(app, arguments)
    assert result.exit_code == 0, result.output
    report = IndicatorMatches.model_validate_json(result.stdout)
    assert report.observed_run_id == observed_id
    assert report.reference_run_id == reference.name
    assert report.reference_export_sha256 == sha256(document.read_bytes()).hexdigest()
    dns_match, file_match = report.matches
    assert (dns_match.kind, dns_match.value) == ("dns_query", "demo.example")
    assert dns_match.reference_evidence == ["timeline#1"]
    assert dns_match.observed_evidence == ["timeline#2"]
    assert (file_match.kind, file_match.value) == ("file_sha256", digest)
    assert file_match.reference_evidence == ["timeline#0"]
    assert file_match.observed_evidence == ["timeline#1", "timeline#3"]

    catalog = tmp_path / "saved-signatures.sqlite"
    added = runner.invoke(
        app, ["signatures", "add", str(document), "--catalog", str(catalog)]
    )
    assert added.exit_code == 0, added.output
    registered = SignatureEntry.model_validate_json(added.stdout)
    stored = runner.invoke(
        app,
        [
            "match",
            str(observed),
            "--signature",
            registered.sha256,
            "--catalog",
            str(catalog),
        ],
    )
    assert stored.exit_code == 0, stored.output
    assert IndicatorMatches.model_validate_json(stored.stdout) == report

    with (observed / "timeline.jsonl").open("ab") as timeline:
        timeline.write(b"{invalid}\n")
    result = runner.invoke(app, arguments)
    assert result.exit_code == 1 and not result.stdout

    document.write_text(
        '{"run_id":"not-a-run","files":[],"network":[]}', encoding="utf-8"
    )
    result = runner.invoke(app, arguments)
    assert result.exit_code == 1 and not result.stdout and "run_id" in result.stderr


def test_catalog_preserves_exact_bytes_and_survives_run_reindex(tmp_path: Path) -> None:
    runner = CliRunner()
    catalog = tmp_path / "saved signatures.sqlite"
    options = ["--catalog", str(catalog)]
    listed = runner.invoke(app, ["signatures", "list", *options])
    assert listed.exit_code == 0 and json.loads(listed.stdout) == []
    assert not catalog.exists()

    run = save_run(tmp_path, load_run(FIXTURE), [], [])
    exported = runner.invoke(app, ["export", str(run)])
    assert exported.exit_code == 0, exported.output
    source = tmp_path / "reference.json"
    source.write_text(exported.stdout, encoding="utf-8-sig")
    raw = source.read_bytes()
    add = ["signatures", "add", str(source), *options]
    added = runner.invoke(app, [*add, "--notes", "Reference observation"])
    assert added.exit_code == 0, added.output
    first = SignatureEntry.model_validate_json(added.stdout)
    assert first.sha256 == sha256(raw).hexdigest()
    again = runner.invoke(app, add)
    assert SignatureEntry.model_validate_json(again.stdout) == first
    updated = runner.invoke(app, [*add, "--notes", "Updated observation"])
    assert (
        SignatureEntry.model_validate_json(updated.stdout).imported_at
        == first.imported_at
    )

    rebuilt = runner.invoke(app, ["runs", "reindex", "--runs-dir", str(tmp_path)])
    assert rebuilt.exit_code == 0, rebuilt.output
    # The catalogue can outlive the original export file.
    source.unlink()
    restored = runner.invoke(app, ["signatures", "export", first.sha256, *options])
    assert restored.exit_code == 0, restored.output
    assert restored.stdout_bytes == raw
    query = runner.invoke(app, ["signatures", "list", "--query", "updated", *options])
    assert [entry["sha256"] for entry in json.loads(query.stdout)] == [first.sha256]

    with closing(sqlite3.connect(catalog)) as db, db:
        db.execute(
            "UPDATE signatures SET export = ? WHERE sha256 = ?",
            (b"invalid", first.sha256),
        )
    invalid = runner.invoke(app, ["signatures", "export", first.sha256, *options])
    assert invalid.exit_code == 1 and "failed its SHA-256 check" in invalid.stderr
    assert invalid.stdout_bytes == b""

    wrong = runner.invoke(
        app, ["signatures", "list", "--catalog", str(tmp_path / "index.sqlite")]
    )
    assert wrong.exit_code == 1 and "not a Snare signature catalogue" in wrong.stderr


def test_catalog_dashboard_paginates_matches_and_links_observed_evidence(
    tmp_path: Path,
) -> None:
    metadata = load_run(FIXTURE)
    dns_events = [
        Event(
            source="network",
            kind="network.dns",
            t_ns=index,
            wall_time=TIME,
            data={"direction": "outbound", "query": f"demo-{index:02d}.example"},
        )
        for index in range(31)
    ]
    reference = save_run(tmp_path / "ref", metadata, dns_events, [])
    output = CliRunner().invoke(app, ["export", str(reference)])
    assert output.exit_code == 0, output.output
    run_id = "20261130-120001-cheat-c0ffee00"
    runs = tmp_path / "observed"
    save_run(runs, metadata.model_copy(update={"run_id": run_id}), dns_events, [])
    catalog = tmp_path / "signatures.sqlite"
    with TestClient(
        create_dashboard(runs, catalog=catalog), base_url="http://127.0.0.1"
    ) as client:
        assert 'href="/signatures"' in client.get("/").text
        assert "No matching indicator exports." in client.get("/signatures").text
        assert not catalog.exists()
        stored = save_catalog_export(catalog, output.stdout_bytes, "Review <synthetic>")
        route = f"/signatures/{stored.sha256}"
        assert client.get(route).status_code == 200
        search = client.get("/signatures", params={"q": "synthetic"})
        assert search.status_code == 200
        assert f'href="{route}"' in search.text and "&lt;synthetic&gt;" in search.text
        first = client.get(route, params={"run_id": run_id})
        assert first.status_code == 200
        assert "31 matching indicators" in first.text
        assert f"offset=30&amp;run_id={run_id}" in first.text
        assert f"/runs/{run_id}/timeline?offset=0#event-0" in first.text
        assert f"/runs/{reference.name}/timeline" not in first.text
        assert "<code>timeline#0</code>" in first.text
        second = client.get(route, params={"run_id": run_id, "offset": 30})
        assert second.status_code == 200
        assert f"/runs/{run_id}/timeline?offset=30#event-30" in second.text
        assert "/timeline?offset=0#event-0" not in second.text
        assert client.get(route, params={"run_id": "missing"}).status_code == 404
        assert client.get(f"/signatures/{'a' * 64}").status_code == 404
