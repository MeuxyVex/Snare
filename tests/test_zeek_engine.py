"""Replay a generated capture through a configured Zeek executable."""

import os
import struct
from pathlib import Path

import pytest
from typer.testing import CliRunner

from snare.cli import app
from snare.models import Event

GUEST = bytes((192, 0, 2, 10))
SERVER = bytes((198, 51, 100, 20))
HOST = "probe.example"
BODY = b"Snare offline Zeek integration fixture.\r\n"
ETHERNET = bytes.fromhex("0200000000020200000000010800")


def _checksum(data: bytes) -> int:
    padded = data + bytes(len(data) % 2)
    total = sum(int(word) for (word,) in struct.iter_unpack("!H", padded))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _ipv4(source: bytes, destination: bytes, protocol: int, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        0,
        0x4000,
        64,
        protocol,
        0,
        source,
        destination,
    )
    return (
        ETHERNET
        + header[:10]
        + struct.pack("!H", _checksum(header))
        + header[12:]
        + payload
    )


def _dns_frames() -> list[bytes]:
    question = b"\x05probe\x07example\0" + struct.pack("!HH", 1, 1)
    query = struct.pack("!6H", 3721, 0x0100, 1, 0, 0, 0) + question
    record = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, len(SERVER)) + SERVER
    reply = struct.pack("!6H", 3721, 0x8180, 1, 1, 0, 0) + question + record
    return [
        _ipv4(
            GUEST, SERVER, 17, struct.pack("!4H", 42001, 53, 8 + len(query), 0) + query
        ),
        _ipv4(
            SERVER, GUEST, 17, struct.pack("!4H", 53, 42001, 8 + len(reply), 0) + reply
        ),
    ]


def _http_frames() -> list[bytes]:
    frames: list[bytes] = []
    sequences = [1000, 2000]

    def add(sender: int, flags: int, payload: bytes = b"") -> None:
        peers = ((GUEST, 42002), (SERVER, 80))
        source, sport = peers[sender]
        destination, dport = peers[1 - sender]
        ack = sequences[1 - sender] if flags & 0x10 else 0
        header = struct.pack(
            "!HHIIBBHHH", sport, dport, sequences[sender], ack, 0x50, flags, 65535, 0, 0
        )
        pseudo = (
            source + destination + struct.pack("!BBH", 0, 6, len(header) + len(payload))
        )
        checksum = struct.pack("!H", _checksum(pseudo + header + payload))
        frames.append(
            _ipv4(
                source, destination, 6, header[:16] + checksum + header[18:] + payload
            )
        )
        sequences[sender] += len(payload) + int(bool(flags & 0x03))

    add(0, 0x02)  # SYN
    add(1, 0x12)  # SYN/ACK
    add(0, 0x10)  # ACK
    add(
        0,
        0x18,
        f"GET /fixture HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode(),
    )
    add(
        1,
        0x18,
        (
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            f"Content-Length: {len(BODY)}\r\nConnection: close\r\n\r\n"
        ).encode()
        + BODY,
    )
    add(0, 0x10)
    add(1, 0x11)  # FIN/ACK
    add(0, 0x11)
    add(1, 0x10)
    return frames


def _write_capture(path: Path) -> None:
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, frame in enumerate(_dns_frames() + _http_frames()):
            output.write(
                struct.pack("<IIII", 1796040000, index * 1000, len(frame), len(frame))
            )
            output.write(frame)


def test_real_zeek_replays_dns_http_and_file_metadata(tmp_path: Path) -> None:
    executable = os.environ.get("SNARE_TEST_ZEEK")
    if not executable:
        pytest.skip("Set SNARE_TEST_ZEEK to run against a real Zeek executable")
    capture = tmp_path / "synthetic traffic.pcap"
    _write_capture(capture)
    template = Path(__file__).resolve().parents[1] / "snare.example.toml"
    config = tmp_path / "snare.toml"
    config.write_text(
        template.read_text(encoding="utf-8").replace(
            'zeek = "zeek"', f"zeek = '{Path(executable).resolve()}'"
        ),
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        app,
        [
            "network",
            "import-pcap",
            str(capture),
            "--config",
            str(config),
            "--guest-ip",
            "192.0.2.10",
            "--community-id",
        ],
    )
    assert result.exit_code == 0, result.output
    events = [Event.model_validate_json(line) for line in result.stdout.splitlines()]
    (dns,) = (event for event in events if event.kind == "network.dns")
    (http,) = (event for event in events if event.kind == "network.http")
    (file,) = (event for event in events if event.kind == "network.file")
    flows = {
        event.data.get("uid"): event for event in events if event.kind == "network.flow"
    }
    assert len(flows) == 2
    expected = [
        (dns, "1:rkciWCv2ui23oimeJNMUCy2TEOE="),
        (http, "1:bK99VsOft9MS6XLrguO/nWHbCoM="),
    ]
    for observation, community_id in expected:
        uid = observation.data["uid"]
        assert isinstance(uid, str) and uid
        flow = flows[uid]
        assert flow.data["direction"] == observation.data["direction"] == "outbound"
        assert (
            flow.data["destination_ip"]
            == observation.data["destination_ip"]
            == "198.51.100.20"
        )
        assert flow.data["community_id"] == community_id
    assert dns.data["query"] == HOST and dns.data["answers"] == ["198.51.100.20"]
    assert http.data["host"] == HOST and http.data["status_code"] == 200
    assert http.data["response_body_bytes"] == len(BODY)
    assert file.data["seen_bytes"] == len(BODY) and file.data["missing_bytes"] == 0
    assert file.data["connection_uids"] == [http.data["uid"]]
    assert [event.t_ns for event in events] == sorted(event.t_ns for event in events)
