"""Command-line entry point for Snare."""

from typing import Annotated

import typer

from snare import __version__
from snare.acquisition.file_hashes import app as static_app
from snare.acquisition.pe_inspections import import_pe_inspection
from snare.acquisition.volatility import app as memory_app
from snare.acquisition.watches import import_watch_digests
from snare.compare import compare_runs
from snare.config import app as config_app
from snare.doctor import doctor
from snare.indicator_match import match_run_indicators
from snare.markers import app as marker_app
from snare.mcp import app as mcp_app
from snare.network import app as network_app
from snare.pdb import public_symbols_command
from snare.pdb import verify_command as verify_pdb_command
from snare.pe import compare_command as compare_pe_command
from snare.pe import inspect_command as inspect_pe_command
from snare.prepare_recording import prepare_memory_recording
from snare.profiles import app as profile_app
from snare.profiles.symbols import resolve_command as resolve_symbols_command
from snare.recording import import_recording
from snare.report.explain import explain_command
from snare.report.html import app as report_app
from snare.report.indicators import export_run_indicators
from snare.run_fingerprint import fingerprint_command
from snare.run_signature import sign_fingerprint_command, verify_signature_command
from snare.run_verification import verify_command
from snare.runs import app as runs_app
from snare.schema import app as schema_app
from snare.signature_catalog import app as signature_app
from snare.timeline import app as timeline_app
from snare.vm import app as vm_app
from snare.web.api_service import app as api_app
from snare.web.dashboard import serve_dashboard


def _show_version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit()


def root(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_show_version, is_eager=True, help="Show the version."
        ),
    ] = False,
) -> None:
    """Snare analysis sandbox."""
    if ctx.invoked_subcommand is None:
        typer.echo("Use snare --help to see available options.")


app = typer.Typer(add_completion=False)
app.callback(invoke_without_command=True)(root)
app.add_typer(api_app, name="api")
app.add_typer(config_app, name="config")
app.add_typer(marker_app, name="marker")
app.add_typer(mcp_app, name="mcp")
memory_app.command("import-watch-digests")(import_watch_digests)
app.add_typer(memory_app, name="memory")
app.add_typer(network_app, name="network")
app.add_typer(profile_app, name="profile")
report_app.command("explain")(explain_command)
app.add_typer(report_app, name="report")
runs_app.command("import-recording")(import_recording)
runs_app.command("prepare-memory-recording")(prepare_memory_recording)
runs_app.command("fingerprint")(fingerprint_command)
runs_app.command("sign-fingerprint")(sign_fingerprint_command)
runs_app.command("verify-signature")(verify_signature_command)
runs_app.command("verify")(verify_command)
app.add_typer(runs_app, name="runs")
app.add_typer(schema_app, name="schema")
app.add_typer(signature_app, name="signatures")
static_app.command("inspect-pe")(inspect_pe_command)
static_app.command("import-pe")(import_pe_inspection)
static_app.command("compare-pe")(compare_pe_command)
static_app.command("resolve-symbols")(resolve_symbols_command)
static_app.command("verify-pdb")(verify_pdb_command)
static_app.command("pdb-publics")(public_symbols_command)
app.add_typer(static_app, name="static")
app.add_typer(timeline_app, name="timeline")
app.add_typer(vm_app, name="vm")
app.command("dashboard")(serve_dashboard)
app.command("doctor")(doctor)
app.command("compare")(compare_runs)
app.command("export")(export_run_indicators)
app.command("match")(match_run_indicators)


def main() -> None:
    app()
