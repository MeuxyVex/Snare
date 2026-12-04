"""Local MCP command for saved analysis."""

from pathlib import Path

import typer

from snare.runs import RunsDirOption

app = typer.Typer(help="Expose saved analysis through local MCP.")


@app.command("serve")
def serve(runs_dir: RunsDirOption = Path("runs")) -> None:
    """Serve saved run metadata, findings and evidence over MCP stdio."""
    try:
        from snare.mcp.server import saved_run_server
    except ModuleNotFoundError as error:
        if error.name != "mcp":
            raise
        typer.echo(
            "Install the MCP extra, for example with uv run --extra mcp.", err=True
        )
        raise typer.Exit(1) from error

    if runs_dir.exists() and not runs_dir.is_dir():
        raise typer.BadParameter(
            "Expected a directory of saved runs.", param_hint="--runs-dir"
        )
    saved_run_server(runs_dir).run(transport="stdio")
