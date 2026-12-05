import asyncio
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters
from typer.testing import CliRunner

from snare.cli import app
from snare.event_io import TimelinePage, read_events
from snare.mcp.server import ResultPage
from snare.models import Finding, Run
from snare.report.explain import FindingContext

FIXTURE = Path(__file__).parent / "fixtures" / "recorded-session.toml"


def test_mcp_stdio_follows_saved_finding_evidence_without_writing(
    tmp_path: Path,
) -> None:
    runs = tmp_path / "runs with spaces"
    imported = CliRunner().invoke(
        app, ["runs", "import-recording", str(FIXTURE), "--runs-dir", str(runs)]
    )
    assert imported.exit_code == 0, imported.output
    saved = Path(imported.stdout.strip())
    before = {item: item.read_bytes() for item in runs.rglob("*") if item.is_file()}
    expected_events = list(read_events(saved / "timeline.jsonl"))
    launch = StdioServerParameters(
        command=sys.executable,
        args=[
            "-c",
            "from snare.cli import main; main()",
            "mcp",
            "serve",
            "--runs-dir",
            str(runs),
        ],
        cwd=str(tmp_path),
    )

    async def browse() -> None:
        async with Client(launch) as client:
            tools = (await client.list_tools()).tools
            assert {tool.name for tool in tools} == {
                "list_runs",
                "get_run",
                "list_findings",
                "read_timeline",
                "explain_finding",
            }
            for tool in tools:
                assert tool.annotations is not None
                assert (
                    tool.annotations.read_only_hint
                    and not tool.annotations.open_world_hint
                )
            listing = await client.call_tool("list_runs", {"limit": 1})
            assert not listing.is_error
            run_page = ResultPage[Run].model_validate(listing.structured_content)
            (run,) = run_page.items
            assert run.run_id == saved.name and run_page.next_offset is None

            loaded = await client.call_tool("get_run", {"run_id": run.run_id})
            assert (
                not loaded.is_error
                and Run.model_validate(loaded.structured_content) == run
            )
            page = await client.call_tool(
                "list_findings", {"run_id": run.run_id, "limit": 1}
            )
            assert not page.is_error
            findings = ResultPage[Finding].model_validate(page.structured_content)
            (finding,) = findings.items
            assert findings.next_offset == 1
            reference = finding.evidence[0]
            assert reference.startswith("timeline#")
            index = int(reference.split("#", 1)[1])
            timeline = await client.call_tool(
                "read_timeline", {"run_id": run.run_id, "offset": index, "limit": 1}
            )
            assert not timeline.is_error
            (row,) = TimelinePage.model_validate(timeline.structured_content).items
            assert row.index == index and row.event == expected_events[index]

            summary = await client.call_tool(
                "explain_finding",
                {"run_id": run.run_id, "finding_id": finding.id, "radius": 0},
            )
            assert not summary.is_error
            context = FindingContext.model_validate(summary.structured_content)
            assert context.finding == finding and context.supplied_profile is None
            assert any(
                item.index == index
                and item.event == row.event
                and reference in item.evidence_references
                for item in context.timeline
            )

            filtered = await client.call_tool(
                "read_timeline",
                {
                    "run_id": run.run_id,
                    "source": "network",
                    "kind": "network.flow",
                    "limit": 1,
                },
            )
            assert not filtered.is_error
            flow_page = TimelinePage.model_validate(filtered.structured_content)
            matching = [
                i
                for i, event in enumerate(expected_events)
                if event.kind == "network.flow"
            ]
            assert flow_page.items[0].index == matching[0]
            assert flow_page.next_offset == matching[1]

            traversal = await client.call_tool(
                "get_run", {"run_id": "../" + run.run_id}
            )
            assert traversal.is_error
            missing = await client.call_tool(
                "get_run", {"run_id": "20261130-120000-cheat-00000000"}
            )
            assert missing.is_error and missing.structured_content is None
            oversize = await client.call_tool(
                "read_timeline", {"run_id": run.run_id, "limit": 101}
            )
            assert oversize.is_error

    asyncio.run(browse())
    assert before == {
        item: item.read_bytes() for item in runs.rglob("*") if item.is_file()
    }
