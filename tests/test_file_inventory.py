from pathlib import Path

from fastapi.testclient import TestClient

from snare.acquisition.file_hashes import file_hash_events
from snare.event_io import read_events
from snare.file_inventory import FilePage
from snare.models import Event
from snare.runs import load_run, save_run
from snare.web.dashboard import create_dashboard

FIXTURES = Path(__file__).parent / "fixtures" / "memory"


def test_file_inventory_links_module_paths_to_static_evidence(tmp_path: Path) -> None:
    run_metadata = load_run(FIXTURES / "recorded-run.json")
    captured = run_metadata.started_at
    recordings = [
        Event(
            source="process",
            kind="process.snapshot",
            t_ns=0,
            wall_time=captured,
            data={"pid": 20, "image": "Demo.exe"},
        ),
        Event(
            source="memory",
            kind="memory.module_snapshot",
            t_ns=0,
            wall_time=captured,
            data={
                "pid": 20,
                "image": "Demo.exe",
                "module": "Assets.dll",
                "path": "C:/DEMO/Assets.dll",
            },
        ),
        *file_hash_events(FIXTURES / "file-hashes-observed.json", captured),
    ]
    directory = save_run(tmp_path, run_metadata, recordings, [])
    api = f"/api/v1/runs/{directory.name}/files"
    browser = f"/runs/{directory.name}/files"
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        first = client.get(api, params={"path": r"C:\Demo\Assets.dll", "limit": 1})
        page = FilePage.model_validate(first.json())
        assert page.total == 2 and page.next_offset == 1
        assert page.items[0].index == 2 and page.items[0].size_bytes == 4096
        found = client.get(api, params={"q": "D" * 16}).json()
        assert [item["index"] for item in found["items"]] == [5]
        assert client.get(api, params={"q": "C:/DEMO/DISPLAY"}).json()["total"] == 1
        assert client.get(api, params={"path": "../outside"}).json()["items"] == []

        detail = client.get(f"/runs/{directory.name}/processes/0")
        assert f'href="{browser}?path=C%3A/DEMO/Assets.dll"' in detail.text
        files = client.get(browser, params={"path": "C:/DEMO/Assets.dll"})
        assert files.status_code == 200
        assert f"/runs/{directory.name}/timeline?offset=2#event-2" in files.text
        assert "Extra.dll" not in files.text
    assert list(read_events(directory / "timeline.jsonl")) == recordings


def test_compare_files_uses_independent_evidence_indices(tmp_path: Path) -> None:
    metadata = load_run(FIXTURES / "recorded-run.json")
    captured = metadata.started_at
    baseline = metadata.model_copy(
        update={"run_id": "20261130-120000-baseline-b1a5e001", "mode": "baseline"}
    )
    reference = save_run(
        tmp_path,
        baseline,
        file_hash_events(FIXTURES / "file-hashes-baseline.json", captured),
        [],
    )
    observed = save_run(
        tmp_path,
        metadata,
        [
            Event(source="analyst", kind="note", t_ns=0, wall_time=captured, data={}),
            *file_hash_events(FIXTURES / "file-hashes-observed.json", captured),
        ],
        [],
    )
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        result = client.get(
            "/compare", params={"left": reference.name, "right": observed.name}
        )
        assert result.status_code == 200
        section = result.text.split('id="file-comparison"', maxsplit=1)[1]
        assert "1 changed path" in section
        assert "assets.dll" in section
        assert "display.dll" not in section and "extra.dll" not in section
        assert f"/runs/{reference.name}/timeline?offset=0#event-0" in section
        assert f"/runs/{observed.name}/timeline?offset=1#event-1" in section
        assert "a" * 64 in section and "c" * 64 in section
