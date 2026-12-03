from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

FIXTURE = Path(__file__).parent / "fixtures" / "network" / "zeek"
RUNNER = CliRunner()
COMMAND = [
    "network",
    "import-zeek",
    "--conn",
    str(FIXTURE / "conn.log"),
    "--dns",
    str(FIXTURE / "dns.log"),
]


def test_zeek_import_sorts_logs_and_preserves_direction() -> None:
    result = RUNNER.invoke(app, COMMAND + ["--guest-ip", "192.0.2.10"])
    assert result.exit_code == 0, result.output
    events = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    assert [event.t_ns for event in events] == [0, 1, 2]
    assert [event.kind for event in events] == [
        "network.dns",
        "network.flow",
        "network.flow",
    ]
    assert [event.data["direction"] for event in events] == [
        "outbound",
        "inbound",
        "outbound",
    ]
    assert events[0].data["query"] == "demo.example"
    assert events[-1].data["bytes_sent"] == 2_097_152
    assert "bytes_sent" not in events[1].data


def test_direction_stays_unknown_without_guest_addresses() -> None:
    result = RUNNER.invoke(app, COMMAND)
    assert result.exit_code == 0, result.output
    assert all(
        Event.model_validate_json(line).data["direction"] == "unknown"
        for line in result.stdout.splitlines()
    )


def test_bad_zeek_row_produces_no_partial_output(tmp_path: Path) -> None:
    bad = tmp_path / "dns.log"
    bad.write_text(
        (FIXTURE / "dns.log").read_text(encoding="utf-8") + '{"ts":"NaN"}\n',
        encoding="utf-8",
    )
    result = RUNNER.invoke(
        app,
        [
            "network",
            "import-zeek",
            "--conn",
            str(FIXTURE / "conn.log"),
            "--dns",
            str(bad),
        ],
    )
    assert result.exit_code == 1
    assert not result.stdout
    assert "dns.log:2: ts:" in result.stderr


def test_import_tls_preserves_state_and_optional_fields() -> None:
    result = RUNNER.invoke(
        app,
        [
            "network",
            "import-zeek",
            "--ssl",
            str(FIXTURE / "ssl.log"),
            "--guest-ip",
            "192.0.2.10",
        ],
    )
    assert result.exit_code == 0, result.output
    handshake, established = [
        Event.model_validate_json(line) for line in result.stdout.splitlines()
    ]
    assert handshake.kind == established.kind == "network.tls"
    assert [handshake.t_ns, established.t_ns] == [0, 10_000_000]
    assert handshake.data["direction"] == "inbound"
    assert handshake.data["established"] is False
    assert "server_name" not in handshake.data
    assert established.data["server_name"] == "Updates.Demo.Example."
    assert established.data["alpn"] == "h2"
    assert established.data["resumed"] is False
    assert established.data["ja3s"] == "abcdef0123456789abcdef0123456789"
    assert established.data["ja4s"] == "synthetic-server-fingerprint"


def test_invalid_tls_state_prevents_output(tmp_path: Path) -> None:
    path = tmp_path / "ssl.log"
    path.write_text(
        (FIXTURE / "ssl.log")
        .read_text(encoding="utf-8")
        .replace('"established":false', '"established":"false"'),
        encoding="utf-8",
    )
    result = RUNNER.invoke(app, ["network", "import-zeek", "--ssl", str(path)])
    assert result.exit_code == 1
    assert not result.stdout
    assert "ssl.log:2: established:" in result.stderr


def test_http_import_keeps_metadata_and_excludes_credentials() -> None:
    result = RUNNER.invoke(
        app,
        [
            "network",
            "import-zeek",
            "--http",
            str(FIXTURE / "http.log"),
            "--guest-ip",
            "192.0.2.10",
        ],
    )
    assert result.exit_code == 0, result.output
    event = Event.model_validate_json(result.stdout)
    assert event.kind == "network.http"
    assert event.data["host"] == "Assets.Demo.Example.:8080"
    assert event.data["method"] == "GET"
    assert event.data["status_code"] == 200
    assert event.data["transaction_depth"] == 1
    assert event.data["request_body_bytes"] == 0
    assert event.data["response_body_bytes"] == 4096
    for sensitive in (
        "synthetic-user",
        "synthetic-password",
        "synthetic-body",
        "token=",
    ):
        assert sensitive not in result.stdout
