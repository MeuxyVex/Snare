from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import JsonValue

from snare.models import Event, EventSource
from snare.runs import load_run, save_run
from snare.web.dashboard import create_dashboard

METADATA = Path(__file__).parent / "fixtures" / "memory" / "recorded-run.json"
DIGEST = "ab" * 32


def _event(index: int, source: EventSource, **data: JsonValue) -> Event:
    return Event(
        t_ns=index,
        wall_time=datetime(2026, 12, 4, 9, tzinfo=UTC),
        source=source,
        kind="network.file" if source == "network" else "file.hash_snapshot",
        data=data,
    )


def test_file_match_navigation_preserves_indices_and_excludes_incomplete_transfers(
    tmp_path: Path,
) -> None:
    events = [
        _event(
            0,
            "network",
            fuid="F-first",
            sha256=DIGEST.upper(),
            seen_bytes=3,
            total_bytes=3,
            missing_bytes=0,
        ),
        _event(1, "analyst", path="C:/guest/one.bin", sha256=DIGEST, size_bytes=3),
        _event(2, "network", fuid="F-missing-bytes", sha256=DIGEST, missing_bytes=1),
        _event(
            3, "analyst", path="C:/guest/other-size.bin", sha256=DIGEST, size_bytes=4
        ),
        _event(
            4,
            "network",
            fuid="F-unfinished",
            sha256=DIGEST,
            seen_bytes=2,
            total_bytes=3,
        ),
        _event(5, "analyst", path="C:/guest/two.bin", sha256=DIGEST),
        _event(6, "network", fuid="F-timed-out", sha256=DIGEST, timed_out=True),
        _event(7, "network", fuid="F-no-digest"),
        _event(8, "network", fuid="F-other-empty", sha256="cd" * 32, seen_bytes=0),
    ]
    directory = save_run(tmp_path, load_run(METADATA), events, [])
    base = f"/runs/{directory.name}"
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        file_matches = f"{base}/timeline/0/file-matches"
        first = client.get(f"/api/v1{file_matches}", params={"limit": 1})
        assert first.status_code == 200
        answer = first.json()
        assert answer["selected"]["index"] == 0 and answer["sha256"] == DIGEST
        assert answer["total"] == 2 and answer["next_offset"] == 1
        assert [row["index"] for row in answer["matches"]] == [1]
        second = client.get(f"/api/v1{file_matches}", params={"offset": 1, "limit": 1})
        assert [row["index"] for row in second.json()["matches"]] == [5]
        reverse = client.get(f"/api/v1{base}/timeline/1/file-matches")
        assert [row["index"] for row in reverse.json()["matches"]] == [0]
        for invalid in (2, 4, 6, 7, 999):
            assert (
                client.get(f"/api/v1{base}/timeline/{invalid}/file-matches").status_code
                == 404
            )
        assert client.get(f"/api/v1{base}/timeline/8/file-matches").json()["total"] == 0
        timeline = client.get(f"{base}/timeline")
        assert f'href="{file_matches}"' in timeline.text
        assert f"{base}/timeline/4/file-matches" not in timeline.text
        inventory = client.get(f"{base}/files")
        assert f'href="{base}/timeline/1/file-matches"' in inventory.text
        page = client.get(file_matches)
        assert page.status_code == 200
        assert "C:/guest/one.bin" in page.text and "C:/guest/two.bin" in page.text
        assert "other-size.bin" not in page.text
        assert f"{base}/timeline?offset=5#event-5" in page.text
