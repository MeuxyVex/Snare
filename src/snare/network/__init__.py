"""Normalize previously recorded network evidence."""

import typer

from snare.network.indicators import export_indicators
from snare.network.summary import summarize
from snare.network.suricata import import_suricata, inspect_suricata_pcap
from snare.network.zeek import import_pcap, import_zeek

app = typer.Typer(help="Import and summarize recorded network telemetry.")
app.command("import-zeek")(import_zeek)
app.command("import-pcap")(import_pcap)
app.command("import-suricata")(import_suricata)
app.command("inspect-suricata-pcap")(inspect_suricata_pcap)
app.command("summarize")(summarize)
app.command("export-indicators")(export_indicators)
