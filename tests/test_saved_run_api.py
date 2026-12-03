from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from snare.event_io import read_events
from snare.runs import load_findings, load_run, save_run
from snare.web.dashboard import create_dashboard

FIXTURE = Path(__file__).parent / "fixtures" / "detectors" / "v1"
API = "/api/v1/runs"


def _save(root: Path) -> Path:
    return save_run(
        root,
        load_run(FIXTURE / "metadata.json"),
        read_events(FIXTURE / "observed.jsonl"),
        load_findings(FIXTURE / "expected-findings.json"),
    )


def test_api_resolves_saved_finding_evidence(tmp_path: Path) -> None:
    directory = _save(tmp_path)
    url = f"{API}/{directory.name}"
    expected_events = list(read_events(directory / "timeline.jsonl"))
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        listing = client.get(API)
        metadata = client.get(url)
        assert listing.status_code == metadata.status_code == 200
        assert listing.headers["cache-control"] == "no-store"
        assert listing.json() == [metadata.json()]
        assert metadata.json()["run_id"] == directory.name

        findings = client.get(f"{url}/findings")
        assert findings.status_code == 200
        assert findings.json()
        for finding in findings.json():
            index = int(finding["evidence"][0].split("#")[1])
            result = client.get(f"{url}/timeline", params={"offset": index, "limit": 1})
            assert result.status_code == 200
            assert result.json()["items"] == [
                {
                    "index": index,
                    "event": expected_events[index].model_dump(mode="json"),
                }
            ]

        start = client.get(f"{url}/timeline", params={"limit": 2}).json()
        assert [row["index"] for row in start["items"]] == [0, 1]
        assert start["next_offset"] == 2
        end = client.get(f"{url}/timeline", params={"offset": 2}).json()
        assert [row["index"] for row in end["items"]] == list(
            range(2, len(expected_events))
        )
        assert end["next_offset"] is None
        beyond = client.get(f"{url}/timeline", params={"offset": len(expected_events)})
        assert beyond.json() == {"items": [], "next_offset": None}


def test_api_rejects_invalid_and_unpublished_runs(tmp_path: Path) -> None:
    directory = _save(tmp_path)
    url = f"{API}/{directory.name}"
    (directory / "findings.json").write_text("[{}]", encoding="utf-8")
    (directory / "timeline.jsonl").unlink()
    with TestClient(create_dashboard(tmp_path), base_url="http://127.0.0.1") as client:
        assert client.get(f"{API}/invalid-run").status_code == 404
        assert client.get(API, headers={"Host": "outside.example"}).status_code == 400
        assert client.delete(url).status_code == 405
        assert client.get(f"{url}/timeline", params={"limit": 501}).status_code == 422
        assert client.get(f"{url}/timeline", params={"offset": -1}).status_code == 422
        for name in ("findings", "timeline"):
            result = client.get(f"{url}/{name}")
            assert result.status_code == 422
            assert result.json() == {"detail": "Could not read saved analysis files."}
            assert result.headers["cache-control"] == "no-store"
        (directory / "metadata.json").unlink()
        assert client.get(url).status_code == 404
        assert client.get(f"{url}/findings").status_code == 404
        assert client.get(API).json() == []


def test_api_rejects_linked_artifacts(tmp_path: Path) -> None:
    directory = _save(tmp_path / "runs")
    path = directory / "findings.json"
    outside = tmp_path / "outside.json"
    path.replace(outside)
    try:
        path.symlink_to(outside)
    except OSError:
        pytest.skip("Creating symlinks requires additional privileges on this host")
    with TestClient(
        create_dashboard(directory.parent), base_url="http://127.0.0.1"
    ) as client:
        result = client.get(f"{API}/{directory.name}/findings")
        assert result.status_code == 422
        assert result.json() == {"detail": "Could not read saved analysis files."}


def test_api_rejects_linked_run_directories(tmp_path: Path) -> None:
    outside = _save(tmp_path / "outside")
    root = tmp_path / "runs"
    root.mkdir()
    try:
        (root / outside.name).symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Creating symlinks requires additional privileges on this host")
    with TestClient(create_dashboard(root), base_url="http://127.0.0.1") as client:
        assert client.get(API).json() == []
        assert client.get(f"{API}/{outside.name}").status_code == 404
