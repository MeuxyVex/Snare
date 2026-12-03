from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import JsonValue

from snare.models import Event
from snare.process_inventory import ProcessPage, process_page
from snare.runs import load_run, save_run
from snare.web.dashboard import create_dashboard

METADATA = Path(__file__).parent / "fixtures" / "memory" / "recorded-run.json"


def _rows() -> list[Event]:
    rows: list[tuple[int, str, dict[str, JsonValue]]] = [
        (0, "process.snapshot", {"pid": 4, "ppid": 0, "image": "System"}),
        (0, "process.snapshot", {"pid": 42, "ppid": 4, "image": "DemoGame.exe"}),
        (
            0,
            "memory.module_snapshot",
            {"pid": 42, "image": "demogame.exe", "base": "0x500", "size": 256},
        ),
        (
            0,
            "memory.vad_snapshot",
            {"pid": 42, "image": "DEMOGAME.EXE", "start": "0x500", "end": "0x5ff"},
        ),
        (0, "memory.vad_snapshot", {"pid": 42, "image": "DEMOGAME.EXE"}),
        (
            0,
            "memory.module_snapshot",
            {"pid": 42, "image": "other.exe", "base": "0x500", "size": 256},
        ),
        (1, "process.snapshot", {"pid": 42, "ppid": 4, "image": "DemoNew.exe"}),
        (
            1,
            "memory.module_snapshot",
            {"pid": 42, "image": "demogame.exe", "base": "0x500", "size": 256},
        ),
        (1, "process.snapshot", {"pid": 50, "image": "DemoA.exe"}),
        (1, "process.snapshot", {"pid": 50, "image": "DemoB.exe"}),
        (1, "memory.vad_snapshot", {"pid": 50, "image": "DemoA.exe"}),
        (
            0,
            "memory.thread_snapshot",
            {
                "pid": 42,
                "tid": 901,
                "win32_start_address": "0x5ff",
                "start_address": "0x100",
            },
        ),
        (1, "memory.thread_snapshot", {"pid": 42, "tid": 902}),
        (1, "memory.thread_snapshot", {"pid": 50, "tid": 903}),
    ]
    origin = datetime(2026, 11, 30, 12, tzinfo=UTC)
    return [
        Event(
            source="process" if kind.startswith("process.") else "memory",
            kind=kind,
            t_ns=index,
            wall_time=origin + timedelta(seconds=second),
            data=data,
        )
        for index, (second, kind, data) in enumerate(rows)
    ]


def test_process_inventory_scopes_observations_to_one_snapshot() -> None:
    page = process_page(_rows(), query="DEMO", offset=0, limit=10)
    assert page.total == 4
    first, reused, duplicate_a, duplicate_b = page.items
    assert first.parent_index == 0
    assert (
        first.modules is not None
        and first.modules.first_index == 2
        and first.modules.count == 1
    )
    assert (
        first.regions is not None
        and first.regions.first_index == 3
        and first.regions.count == 2
    )
    assert reused.index == 6 and reused.modules is None and reused.parent_index is None
    assert duplicate_a.ambiguous_pid and duplicate_b.ambiguous_pid
    assert duplicate_a.regions is None


def test_process_inventory_is_searchable_and_links_to_evidence(tmp_path: Path) -> None:
    run = save_run(tmp_path, load_run(METADATA), _rows(), [])
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        api = f"/api/v1/runs/{run.name}/processes"
        result = client.get(api, params={"q": "42", "limit": 1})
        assert result.status_code == 200
        parsed = ProcessPage.model_validate(result.json())
        assert parsed.total == 2 and parsed.next_offset == 1
        assert parsed.items[0].image == "DemoGame.exe"
        browser = client.get(f"/runs/{run.name}/processes", params={"q": "Demogame"})
        assert browser.status_code == 200
        assert "DemoGame.exe" in browser.text and "DemoNew.exe" not in browser.text
        assert f"/runs/{run.name}/timeline?offset=3#event-3" in browser.text
        assert "2 memory region observations" in browser.text

        details_path = f"/runs/{run.name}/processes/1"
        assert f'href="{details_path}"' in browser.text
        detail = client.get(details_path, params={"kind": "regions"})
        assert detail.status_code == 200
        assert f"/runs/{run.name}/timeline?offset=3#event-3" in detail.text
        assert f"/runs/{run.name}/timeline?offset=4#event-4" in detail.text
        assert f"/runs/{run.name}/processes/0" in detail.text

        page = client.get(f"{api}/1", params={"kind": "regions", "limit": 1})
        assert page.status_code == 200
        assert page.json()["total"] == 2
        assert page.json()["next_offset"] == 1
        assert [item["index"] for item in page.json()["items"]] == [3]
        later = client.get(f"{api}/1", params={"kind": "regions", "offset": 1})
        assert [item["index"] for item in later.json()["items"]] == [4]
        assert [item["index"] for item in client.get(f"{api}/1").json()["items"]] == [2]
        assert client.get(f"{api}/6").json()["items"] == []
        assert client.get(f"{api}/2").status_code == 404

        ambiguous = client.get(f"{api}/8", params={"kind": "regions"}).json()
        assert ambiguous["process"]["ambiguous_pid"]
        assert ambiguous["items"] == []
        threads = client.get(f"{api}/1", params={"kind": "threads"}).json()
        assert [row["event"]["data"]["tid"] for row in threads["items"]] == [901]
        context = threads["thread_context"]["11"]
        assert context["address"] == "0x5ff"
        assert context["address_field"] == "win32_start_address"
        assert context["module_index"] == 2 and context["region_index"] == 3
        assert not context["ambiguous_module"]
        context_page = client.get(details_path, params={"kind": "threads"})
        assert f"/runs/{run.name}/timeline?offset=2#event-2" in context_page.text
        assert f"/runs/{run.name}/timeline?offset=3#event-3" in context_page.text
        assert client.get(f"{api}/8", params={"kind": "threads"}).json()["items"] == []
