"""Normalize previously recorded network evidence."""

import typer

from snare.network.summary import summarize
from snare.network.zeek import import_pcap, import_zeek

app = typer.Typer(help="Import and summarize recorded network telemetry.")
app.command("import-zeek")(import_zeek)
app.command("import-pcap")(import_pcap)
app.command("summarize")(summarize)
