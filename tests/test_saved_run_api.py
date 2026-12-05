import json
from hashlib import sha256
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import read_events
from snare.markers import read_markers
from snare.models import Marker
from snare.runs import load_findings, load_run, save_run
from snare.web.api_service import create_api
from snare.web.api_tokens import ApiTokenFile, load_api_tokens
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


def test_standalone_api_protects_every_saved_run_route(tmp_path: Path) -> None:
    directory = _save(tmp_path)
    metadata_token, evidence_token = "A" * 43, "B" * 43
    tokens = ApiTokenFile.model_validate(
        {
            "tokens": [
                {
                    "sha256": sha256(metadata_token.encode()).hexdigest(),
                    "scopes": ["runs:read"],
                },
                {
                    "sha256": sha256(evidence_token.encode()).hexdigest(),
                    "scopes": ["runs:read", "evidence:read"],
                },
            ]
        }
    )
    metadata = {"Authorization": f"Bearer {metadata_token}"}
    evidence = {"Authorization": f"Bearer {evidence_token}"}
    with TestClient(
        create_api(tmp_path, tokens), base_url="http://127.0.0.1"
    ) as client:
        assert client.get("/").status_code == 404
        assert (
            client.get(API, headers={**evidence, "Host": "outside.example"}).status_code
            == 400
        )
        schema = client.get("/openapi.json")
        assert schema.status_code == 200
        paths = schema.json()["paths"]
        assert API in paths
        assert f"{API}/{{run_id}}/timeline" in paths
        for path, methods in paths.items():
            assert path.startswith(API)
            if path == f"{API}/{{run_id}}/marker":
                assert methods["post"]["security"] == [{"SnareToken": []}]
                continue
            assert methods["get"]["security"] == [{"SnareToken": []}]
            url = path.format(run_id=directory.name, index=0)
            denied = client.get(url)
            assert denied.status_code == 401
            assert denied.headers["cache-control"] == "no-store"
            assert denied.headers["www-authenticate"] == 'Bearer realm="Snare"'
            result = client.get(url, headers=metadata)
            is_metadata = path in {API, f"{API}/{{run_id}}"}
            assert result.status_code == (200 if is_metadata else 403)
            assert result.headers["cache-control"] == "no-store"
            if not is_metadata:
                assert (
                    'scope="runs:read evidence:read"'
                    in result.headers["www-authenticate"]
                )

        url = f"{API}/{directory.name}"
        assert client.get(f"{url}/findings", headers=evidence).json()
        assert client.get(f"{url}/timeline", headers=evidence).json()["items"]
        assert (
            client.get(API, params={"access_token": evidence_token}).status_code == 401
        )
        duplicate = client.get(API, headers=list(evidence.items()) * 2)
        assert duplicate.status_code == 401
        invalid = client.get(API, headers={"Authorization": f"Bearer {'C' * 43}"})
        assert invalid.status_code == 401
        assert 'error="invalid_token"' in invalid.headers["www-authenticate"]


def test_api_marker_updates_only_notes_and_handles_retries(tmp_path: Path) -> None:
    directory = _save(tmp_path)
    protected = ["metadata.json", "timeline.jsonl", "findings.json"]
    original = {name: (directory / name).read_bytes() for name in protected}
    selected = list(read_events(directory / "timeline.jsonl"))[1]
    read_token, write_token = "R" * 43, "W" * 43
    tokens = ApiTokenFile.model_validate(
        {
            "tokens": [
                {
                    "sha256": sha256(read_token.encode()).hexdigest(),
                    "scopes": ["runs:read", "evidence:read"],
                },
                {
                    "sha256": sha256(write_token.encode()).hexdigest(),
                    "scopes": ["runs:read", "evidence:read", "markers:write"],
                },
            ]
        }
    )
    url = f"{API}/{directory.name}/marker"
    note = {"event_index": 1, "text": "Reviewed <script> evidence."}
    headers = {"Authorization": f"Bearer {write_token}"}
    path = directory / "markers.jsonl"
    with TestClient(
        create_api(tmp_path, tokens), base_url="http://127.0.0.1"
    ) as client:
        assert client.post(url, json=note).status_code == 401
        denied = client.post(
            url, json=note, headers={"Authorization": f"Bearer {read_token}"}
        )
        assert denied.status_code == 403
        assert "markers:write" in denied.headers["www-authenticate"]
        assert (
            client.post(
                url, json={**note, "event_index": 1000}, headers=headers
            ).status_code
            == 404
        )
        for payload in (
            {**note, "text": "  "},
            {**note, "text": "A" * 4097},
            {**note, "event_index": True},
            {**note, "t_ns": 0},
        ):
            assert client.post(url, json=payload, headers=headers).status_code == 422
        assert not path.exists()

        lock = directory / ".markers.lock"
        lock.touch()
        locked = client.post(url, json=note, headers=headers)
        assert locked.status_code == 409
        assert lock.exists()
        assert not path.exists()
        lock.unlink()

        saved = client.post(url, json=note, headers=headers)
        retry = client.post(url, json=note, headers=headers)
        assert saved.status_code == retry.status_code == 200
        assert saved.headers["cache-control"] == "no-store"
        (marker,) = read_markers(path)
        assert marker.t_ns == selected.t_ns
        assert marker.wall_time == selected.wall_time
        assert saved.json() == retry.json() == marker.model_dump(mode="json")
        assert marker == Marker(
            t_ns=selected.t_ns,
            wall_time=selected.wall_time,
            text="Reviewed <script> evidence.",
        )

    assert {name: (directory / name).read_bytes() for name in protected} == original
    with TestClient(
        create_dashboard(tmp_path), base_url="http://127.0.0.1"
    ) as dashboard:
        assert dashboard.post(url, json=note, headers=headers).status_code == 404
        rendered = dashboard.get(f"/runs/{directory.name}/report.html")
        assert rendered.status_code == 200
        assert "Reviewed &lt;script&gt; evidence." in rendered.text


def test_api_token_cli_loads_digests_and_hides_invalid_configuration(
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    issued = runner.invoke(app, ["api", "generate-token"])
    assert issued.exit_code == 0
    credential = json.loads(issued.stdout)
    assert len(credential["token"]) == 43
    assert credential["sha256"] == sha256(credential["token"].encode()).hexdigest()
    path = tmp_path / "tokens.toml"
    entry = f'[[tokens]]\nsha256 = "{credential["sha256"]}"\nscopes = ["runs:read"]\n'
    path.write_text(entry, encoding="utf-8")
    assert load_api_tokens(path).tokens[0].scopes == frozenset({"runs:read"})
    for invalid in (entry * 2, entry.replace("runs:read", credential["token"])):
        path.write_text(invalid, encoding="utf-8")
        result = runner.invoke(app, ["api", "serve", "--tokens", str(path)])
        assert result.exit_code == 1
        assert "Unable to load the token configuration" in result.output
        assert credential["token"] not in result.output
        assert credential["sha256"] not in result.output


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
