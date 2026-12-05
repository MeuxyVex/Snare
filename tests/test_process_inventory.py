from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import JsonValue

from snare.detectors.offline import classify
from snare.memory_ranges import ThreadStartContext, locate_pe_sections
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
            {
                "pid": 42,
                "image": "demogame.exe",
                "base": "0x500",
                "size": 256,
                "path": "C:/Demo/Game.exe",
            },
        ),
        (
            0,
            "memory.vad_snapshot",
            {
                "pid": 42,
                "image": "DEMOGAME.EXE",
                "start": "0x500",
                "end": "0x5ff",
                "size": 256,
                "private": True,
                "protection": "PAGE_EXECUTE_READ",
            },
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
        (
            1,
            "memory.vad_snapshot",
            {"pid": 50, "image": "DemoA.exe", "start": "0x500", "end": "0x5ff"},
        ),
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
        (
            1,
            "memory.thread_snapshot",
            {"pid": 50, "tid": 903, "start_address": "0x500"},
        ),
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


def _pe_inspection() -> Event:
    return Event(
        source="analyst",
        kind="file.pe_inspection",
        t_ns=14,
        wall_time=datetime(2026, 11, 30, 12, tzinfo=UTC),
        data={
            "path": r"C:\DEMO\GAME.EXE",
            "format": "PE32+",
            "machine": 0x8664,
            "entry_point_rva": 0xF0,
            "sha256": "a" * 64,
            "size_bytes": 1024,
            "sections": [
                {
                    "name": ".text",
                    "name_hex": "2e74657874",
                    "rva": 0xF0,
                    "virtual_size": 16,
                    "raw_offset": 512,
                    "raw_size": 512,
                    "characteristics": 0x60000020,
                    "executable": True,
                    "raw_sha256": "b" * 64,
                }
            ],
        },
    )


def test_process_inventory_is_searchable_and_links_to_evidence(tmp_path: Path) -> None:
    pe = _pe_inspection()
    recorded = pe.model_copy(
        update={
            "t_ns": 15,
            "data": {
                **pe.data,
                "symbol_map": {
                    "sha256": "a" * 64,
                    "symbols": [{"name": "DemoFunction", "rva": 0xFC, "size": 4}],
                },
            },
        }
    )
    run = save_run(tmp_path, load_run(METADATA), [*_rows(), pe, recorded], [])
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
        assert context["module_rva"] == "0xff"
        assert context["pe_section_candidate"] == {
            "inspection_index": 14,
            "section_number": 1,
            "name": ".text",
            "executable": True,
        }
        assert context["pe_symbol_candidate"] == {
            "inspection_index": 15,
            "name": "DemoFunction",
            "offset": 3,
        }
        context_page = client.get(details_path, params={"kind": "threads"})
        assert f"/runs/{run.name}/timeline?offset=2#event-2" in context_page.text
        assert f"/runs/{run.name}/timeline?offset=3#event-3" in context_page.text
        assert f"/runs/{run.name}/timeline/14/pe#section-1" in context_page.text
        assert "DemoFunction+0x3" in context_page.text
        assert f"/runs/{run.name}/timeline?offset=15#event-15" in context_page.text
        assert 'id="section-1"' in client.get(f"/runs/{run.name}/timeline/14/pe").text
        assert client.get(f"{api}/8", params={"kind": "threads"}).json()["items"] == []


def test_pe_section_lookup_marks_conflicts_and_excludes_raw_padding() -> None:
    image = _pe_inspection()
    initial = ThreadStartContext(
        address="0x5ff",
        address_field="win32_start_address",
        module_index=2,
        region_index=None,
        ambiguous_module=False,
        ambiguous_region=False,
        module_rva="0xff",
        module_path="C:/Demo/Game.exe",
    )
    padding = initial.model_copy(update={"module_rva": "0x100"})
    unrelated = initial.model_copy(update={"module_path": "C:/Other/Game.exe"})
    locate_pe_sections([padding, unrelated], [image])
    assert padding.pe_section_candidate is None
    assert unrelated.pe_section_candidate is None

    conflicting = image.model_copy(update={"data": {**image.data, "sha256": "c" * 64}})
    duplicate_sections = image.data["sections"]
    assert isinstance(duplicate_sections, list)
    overlapping = image.model_copy(
        update={"data": {**image.data, "sections": duplicate_sections * 2}}
    )
    for events in ([image, conflicting], [overlapping]):
        context = initial.model_copy()
        locate_pe_sections([context], events)
        assert context.pe_section_candidate is None
        assert context.ambiguous_pe_section

    def with_names(*names: str) -> Event:
        return image.model_copy(
            update={
                "data": {
                    **image.data,
                    "symbol_map": {
                        "sha256": "a" * 64,
                        "symbols": [
                            {"name": name, "rva": 0xF0, "size": 16} for name in names
                        ],
                    },
                }
            }
        )

    for events in ([with_names("One", "Two")], [with_names("One"), with_names("Two")]):
        context = initial.model_copy()
        locate_pe_sections([context], events)
        assert context.pe_section_candidate is not None
        assert context.pe_symbol_candidate is None
        assert context.ambiguous_pe_symbol


def test_range_view_requires_matching_owner_and_preserves_thread_indices(
    tmp_path: Path,
) -> None:
    rows = _rows()
    finding = classify(3, rows[3])
    assert finding is not None
    run = save_run(tmp_path, load_run(METADATA), rows, [finding])
    api = f"/api/v1/runs/{run.name}/timeline"
    browser = f"/runs/{run.name}/timeline"
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        found = client.get(f"{api}/3/thread-starts")
        assert found.status_code == 200
        result = found.json()
        assert result["owner_status"] == "matched" and result["process_index"] == 1
        assert [item["row"]["index"] for item in result["items"]] == [11]
        assert result["items"][0]["address"] == "0x5ff"
        outside = client.get(f"{api}/3/thread-starts", params={"offset": 1})
        assert outside.json()["total"] == 1 and outside.json()["items"] == []
        missing = client.get(f"{api}/5/thread-starts").json()
        assert missing["owner_status"] == "missing" and missing["items"] == []
        ambiguous = client.get(f"{api}/10/thread-starts").json()
        assert ambiguous["owner_status"] == "ambiguous" and ambiguous["items"] == []
        assert client.get(f"{api}/0/thread-starts").status_code == 404

        timeline = client.get(browser)
        assert f'href="{browser}/3/thread-starts"' in timeline.text
        report = client.get(f"/runs/{run.name}")
        assert f'href="{browser}/3/thread-starts"' in report.text
        page = client.get(f"{browser}/3/thread-starts")
        assert page.status_code == 200
        assert f'href="{browser}?offset=11#event-11"' in page.text
