"""Import inspection metadata from an isolated analysis environment."""

from codecs import BOM_UTF8
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from pydantic import JsonValue, ValidationError

from snare.acquisition import CaptureOption, capture_time
from snare.acquisition.file_hashes import FileFingerprint, file_fingerprint_key
from snare.models import Event
from snare.pdb import public_symbols
from snare.pe import PeImage
from snare.profiles.symbols import SymbolMap, resolve_symbols

PE_INSPECTION_KIND = "file.pe_inspection"


def pe_inspection_key(event: Event) -> tuple[tuple[str], str] | None:
    if (event.source, event.kind) != ("analyst", PE_INSPECTION_KIND):
        return None
    return file_fingerprint_key(event.data.get("path"), event.data.get("sha256"))


def recorded_pe_image(event: Event) -> PeImage:
    return PeImage.model_validate(
        {
            "image": {
                field: event.data.get(field)
                for field in ("sha256", "format", "machine", "entry_point_rva")
            },
            "sections": event.data.get("sections"),
            "size_bytes": event.data.get("size_bytes"),
            "codeview": event.data.get("codeview", []),
        }
    )


def recorded_pe_symbols(event: Event) -> SymbolMap | None:
    raw = event.data.get("symbol_map")
    return SymbolMap.model_validate(raw) if raw is not None else None


def pe_inspection_event(
    source: Path,
    guest_path: str,
    observed_at: datetime,
    *,
    symbols: Path | None = None,
    pdb: Path | None = None,
) -> Event:
    if symbols is not None and pdb is not None:
        raise ValueError("Choose one symbol source: symbols or pdb.")
    current = source
    try:
        inspection = PeImage.model_validate_json(
            source.read_bytes().removeprefix(BOM_UTF8)
        )
        fingerprint = FileFingerprint(
            path=guest_path,
            sha256=inspection.image.sha256,
            size_bytes=inspection.size_bytes,
        )
        details: dict[str, JsonValue] = {}
        if inspection.codeview:
            details["codeview"] = [
                item.model_dump(mode="json") for item in inspection.codeview
            ]
        if symbols is not None:
            current = symbols
            mapping = SymbolMap.model_validate_json(
                symbols.read_bytes().removeprefix(BOM_UTF8)
            )
            resolve_symbols(inspection, mapping, [])
            details["symbol_map"] = mapping.model_dump(mode="json")
        elif pdb is not None:
            try:
                details["symbol_map"] = public_symbols(pdb, inspection).model_dump(
                    mode="json"
                )
            except (OSError, ValueError) as error:
                raise ValueError(f"{pdb}: {error}") from error
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        raise ValueError(f"{current}: {field}: {issue['msg']}") from error
    return Event(
        t_ns=0,
        wall_time=observed_at.astimezone(UTC),
        source="analyst",
        kind=PE_INSPECTION_KIND,
        data={
            **inspection.image.model_dump(mode="json"),
            **fingerprint.model_dump(mode="json", exclude_none=True),
            **details,
            "sections": [
                section.model_dump(mode="json") for section in inspection.sections
            ],
        },
    )


def import_pe_inspection(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    guest_path: Annotated[
        str, typer.Option(help="Original absolute Windows file path.")
    ],
    observed_at: CaptureOption,
    symbols: Annotated[
        Path | None,
        typer.Option(exists=True, dir_okay=False, help="Matching symbol map."),
    ] = None,
    pdb: Annotated[
        Path | None,
        typer.Option(exists=True, dir_okay=False, help="Matching local native PDB."),
    ] = None,
) -> None:
    """Import the JSON from static inspect-pe as a timeline event."""
    try:
        event = pe_inspection_event(
            source, guest_path, capture_time(observed_at), symbols=symbols, pdb=pdb
        )
    except (OSError, ValueError, OverflowError) as error:
        typer.echo(f"Unable to import PE inspection: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(event.model_dump_json())
