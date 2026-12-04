"""JSON Schema export for analysis artifacts."""

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from pydantic import BaseModel

from snare.event_io import TimelinePage
from snare.file_correlation import FileMatches
from snare.file_inventory import FilePage
from snare.indicator_match import IndicatorMatches
from snare.models import Event, Finding, Marker, Run
from snare.network.correlation import NetworkRelations
from snare.network.indicators import IndicatorExport
from snare.process_inventory import ProcessDetails, ProcessPage, RangeThreadStarts
from snare.profiles import Profile
from snare.recording import RecordingPreview
from snare.report.indicators import RunIndicators
from snare.run_fingerprint import FingerprintChanges, RunFingerprint
from snare.run_verification import RunVerification

app = typer.Typer(help="Manage analysis artifact schemas.")


class SchemaName(StrEnum):
    EVENT = "event"
    FINDING = "finding"
    PROFILE = "profile"
    RUN = "run"
    MARKER = "marker"
    TIMELINE_PAGE = "timeline-page"
    NETWORK_RELATIONS = "network-relations"
    INDICATOR_EXPORT = "indicator-export"
    RUN_INDICATORS = "run-indicators"
    INDICATOR_MATCHES = "indicator-matches"
    PROCESS_PAGE = "process-page"
    PROCESS_DETAILS = "process-details"
    RANGE_THREAD_STARTS = "range-thread-starts"
    FILE_PAGE = "file-page"
    FILE_MATCHES = "file-matches"
    RECORDING_PREVIEW = "recording-preview"
    RUN_VERIFICATION = "run-verification"
    RUN_FINGERPRINT = "run-fingerprint"
    FINGERPRINT_CHANGES = "fingerprint-changes"


DEFAULT_SCHEMAS = (SchemaName.EVENT, SchemaName.FINDING, SchemaName.PROFILE)
MODELS: dict[SchemaName, type[BaseModel]] = {
    SchemaName.EVENT: Event,
    SchemaName.FINDING: Finding,
    SchemaName.PROFILE: Profile,
    SchemaName.RUN: Run,
    SchemaName.MARKER: Marker,
    SchemaName.TIMELINE_PAGE: TimelinePage,
    SchemaName.NETWORK_RELATIONS: NetworkRelations,
    SchemaName.INDICATOR_EXPORT: IndicatorExport,
    SchemaName.RUN_INDICATORS: RunIndicators,
    SchemaName.INDICATOR_MATCHES: IndicatorMatches,
    SchemaName.PROCESS_PAGE: ProcessPage,
    SchemaName.PROCESS_DETAILS: ProcessDetails,
    SchemaName.RANGE_THREAD_STARTS: RangeThreadStarts,
    SchemaName.FILE_PAGE: FilePage,
    SchemaName.FILE_MATCHES: FileMatches,
    SchemaName.RECORDING_PREVIEW: RecordingPreview,
    SchemaName.RUN_VERIFICATION: RunVerification,
    SchemaName.RUN_FINGERPRINT: RunFingerprint,
    SchemaName.FINGERPRINT_CHANGES: FingerprintChanges,
}


@app.command()
def export(
    output_dir: Annotated[
        Path, typer.Option(help="Directory for JSON Schema files.")
    ] = Path("schemas"),
    kind: Annotated[
        list[SchemaName] | None,
        typer.Option(help="Schema to export. Repeat to select several."),
    ] = None,
) -> None:
    """Export analysis JSON schemas. Defaults to event, finding, and profile."""
    output_dir.mkdir(parents=True, exist_ok=True)
    names = kind or DEFAULT_SCHEMAS
    for name in dict.fromkeys(names):
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            **MODELS[name].model_json_schema(
                mode="validation" if name in DEFAULT_SCHEMAS else "serialization"
            ),
        }
        path = output_dir / f"{name}.schema.json"
        path.write_text(
            json.dumps(schema, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        typer.echo(path)
