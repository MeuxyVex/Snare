from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import TimelineRow
from snare.models import Event, Finding
from snare.network.process_timing import starts_near_flow
from snare.report.explain import FindingContext
from snare.runs import load_run, save_run

METADATA = Path(__file__).parent / "fixtures" / "memory" / "recorded-run.json"


def test_finding_review_preserves_evidence_and_labels_profile_matches(
    tmp_path: Path,
) -> None:
    timestamp = datetime(2026, 11, 30, 12, tzinfo=UTC)
    huge_reference = "timeline#" + "9" * 5000
    finding = Finding(
        id="review-me",
        type="network.suspicious_upload",
        severity="medium",
        target={"destination_ip": "198.51.100.20"},
        destination=None,
        behaviour="radar",
        first_seen=timestamp,
        evidence=[
            "timeline#01",
            "timeline#1",
            "timeline#3",
            "timeline#01",
            "timeline#8",
            huge_reference,
            "notes/reference.txt",
        ],
        source="network",
        confidence=0.75,
    )
    events = [
        Event(
            t_ns=i,
            wall_time=timestamp,
            source="network",
            kind="network.flow",
            data={"note": "Démo"},
        )
        for i in range(8)
    ]
    run = save_run(tmp_path / "runs", load_run(METADATA), events, [finding])
    profile = tmp_path / "profile.yaml"
    profile.write_text(
        "game: Demo\nversion: '1'\nrules:\n"
        "  - when: {type: network.suspicious_upload,"
        " target: {destination_ip: 198.51.100.21}}\n"
        "    means: radar\n"
        "  - when: {type: network.suspicious_upload,"
        " target: {destination_ip: 198.51.100.20}}\n"
        "    means: stealer\n",
        encoding="utf-8",
    )
    before = {item: item.read_bytes() for item in run.iterdir() if item.is_file()}
    runner = CliRunner()
    args = [
        "report",
        "explain",
        str(run),
        finding.id,
        "--radius",
        "1",
        "--profile",
        str(profile),
    ]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    context = FindingContext.model_validate_json(result.stdout)
    assert context.finding == finding and context.context_radius == 1
    assert [row.index for row in context.timeline] == [0, 1, 2, 3, 4]
    assert [row.evidence_references for row in context.timeline] == [
        [],
        ["timeline#01", "timeline#1"],
        [],
        ["timeline#3"],
        [],
    ]
    assert all(row.event == events[row.index] for row in context.timeline)
    assert context.unresolved_timeline_references == ["timeline#8", huge_reference]
    assert context.other_evidence_references == ["notes/reference.txt"]
    assert context.supplied_profile is not None
    (match,) = context.supplied_profile.matches
    assert match.number == 2 and match.rule.when.target == {
        "destination_ip": "198.51.100.20"
    }
    assert match.rule.means == "stealer"

    markdown = runner.invoke(app, [*args, "--format", "markdown"])
    assert markdown.exit_code == 0, markdown.output
    assert "# Finding review for network.suspicious_upload" in markdown.stdout
    assert "timeline#1" in markdown.stdout and "linked evidence" in markdown.stdout
    assert "nearby event" in markdown.stdout
    assert markdown.stdout.isascii()
    payload = markdown.stdout.split("```json\n")[1].split("\n```")[0]
    assert FindingContext.model_validate_json(payload) == context
    assert before == {
        item: item.read_bytes() for item in run.iterdir() if item.is_file()
    }

    unknown = runner.invoke(app, ["report", "explain", str(run), "missing"])
    assert unknown.exit_code == 1 and not unknown.stdout
    assert "Finding not found" in unknown.stderr
    contents = finding.model_dump_json()
    (run / "findings.json").write_text(f"[{contents},{contents}]", encoding="utf-8")
    duplicate = runner.invoke(app, args)
    assert duplicate.exit_code == 1 and "ambiguous" in duplicate.stderr


def test_upload_timing_keeps_only_plausible_process_starts() -> None:
    flow_time = datetime(2026, 11, 30, 12, tzinfo=UTC)
    flow = Event(
        t_ns=0, wall_time=flow_time, source="network", kind="network.flow", data={}
    )

    def snapshot(
        index: int, pid: int, seconds_earlier: int, *, exited: bool = False
    ) -> TimelineRow:
        created = flow_time - timedelta(seconds=seconds_earlier)
        return TimelineRow(
            index=index,
            event=Event(
                t_ns=index,
                wall_time=flow_time + timedelta(seconds=10),
                source="process",
                kind="process.snapshot",
                data={
                    "pid": pid,
                    "image": f"Process{pid}.exe",
                    "created_at": created.isoformat(),
                    "exited_at": (created + timedelta(seconds=2)).isoformat()
                    if exited
                    else None,
                },
            ),
        )

    rows = [
        snapshot(0, 101, 60),
        snapshot(1, 102, 61),
        snapshot(2, 103, -1),
        snapshot(3, 101, 60),
        snapshot(4, 104, 3),
        snapshot(5, 104, 3, exited=True),
        snapshot(6, 110, 30),
        snapshot(7, 110, 20),
    ]
    result = starts_near_flow(9, flow, rows)
    assert result.flow_index == 9 and result.total == 3
    assert [
        (row.snapshot_index, row.seconds_before_flow) for row in result.candidates
    ] == [
        (7, 20),
        (6, 30),
        (0, 60),
    ]
    bounded = starts_near_flow(
        9, flow, rows + [snapshot(index, 200 + index, 1) for index in range(10, 40)]
    )
    assert bounded.total == 33 and len(bounded.candidates) == 20
