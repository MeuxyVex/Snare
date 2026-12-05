"""Store exact indicator exports independently of the rebuildable run index."""

import re
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Annotated

import typer
from pydantic import AwareDatetime, TypeAdapter

from snare.acquisition.file_hashes import SHA256_PATTERN
from snare.models import Artifact
from snare.report.indicators import RunIndicators

DEFAULT_CATALOG = Path("snare-signatures.sqlite")
CATALOG_ID = 0x534E5347
CatalogOption = Annotated[
    Path, typer.Option(dir_okay=False, help="Path to the local signature catalogue.")
]
app = typer.Typer(help="Manage a local catalogue of exported indicators.")


class SignatureEntry(Artifact):
    sha256: str
    reference_run_id: str
    imported_at: AwareDatetime
    notes: str | None


def _catalog_path(path: Path) -> Path:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("Signature catalogue must be a regular local file.")
    for suffix in ("-journal", "-wal", "-shm"):
        sidecar = path.with_name(path.name + suffix)
        if sidecar.is_symlink() or (sidecar.exists() and not sidecar.is_file()):
            raise ValueError(
                "Signature catalogue sidecars must be regular local files."
            )
    return path.resolve()


@contextmanager
def _catalog_db(path: Path, *, writable: bool = False) -> Iterator[sqlite3.Connection]:
    location = _catalog_path(path)
    uri = location.as_uri() + ("?mode=rwc" if writable else "?mode=ro")
    with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db, db:
        db.execute("PRAGMA trusted_schema = OFF")
        if writable:
            db.execute("BEGIN IMMEDIATE")
        owner = db.execute("PRAGMA application_id").fetchone()[0]
        if (
            writable
            and owner == 0
            and db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone() is None
        ):
            db.execute(
                "CREATE TABLE signatures (sha256 TEXT PRIMARY KEY, "
                "reference_run_id TEXT NOT NULL, imported_at TEXT NOT NULL, "
                "notes TEXT, export BLOB NOT NULL)"
            )
            db.execute(f"PRAGMA application_id = {CATALOG_ID}")
        elif owner != CATALOG_ID:
            raise ValueError("The database is not a Snare signature catalogue.")
        yield db


def _entry(row: tuple[str, str, str, str | None]) -> SignatureEntry:
    digest, run_id, imported_at, notes = row
    return SignatureEntry(
        sha256=digest,
        reference_run_id=run_id,
        imported_at=datetime.fromisoformat(imported_at),
        notes=notes,
    )


def save_catalog_export(path: Path, raw: bytes, notes: str | None) -> SignatureEntry:
    export = RunIndicators.from_bytes(raw)
    digest = sha256(raw).hexdigest()
    with _catalog_db(path, writable=True) as db:
        db.execute(
            "INSERT INTO signatures VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(sha256) DO UPDATE "
            "SET notes = COALESCE(excluded.notes, signatures.notes)",
            (digest, export.run_id, datetime.now(UTC).isoformat(), notes, raw),
        )
        row = db.execute(
            "SELECT sha256, reference_run_id, imported_at, notes "
            "FROM signatures WHERE sha256 = ?",
            (digest,),
        ).fetchone()
        return _entry(row)


def catalog_exports(path: Path, query: str) -> list[SignatureEntry]:
    if not _catalog_path(path).exists():
        return []
    with _catalog_db(path) as db:
        rows = db.execute(
            "SELECT sha256, reference_run_id, imported_at, notes FROM signatures "
            "WHERE instr(sha256, lower(?)) > 0 "
            "OR instr(reference_run_id, lower(?)) > 0 "
            "OR instr(lower(COALESCE(notes, '')), lower(?)) > 0 "
            "ORDER BY imported_at DESC, sha256",
            (query, query, query),
        )
        return [_entry(row) for row in rows]


def load_catalog_export(path: Path, digest: str) -> bytes:
    if re.fullmatch(SHA256_PATTERN, digest) is None:
        raise ValueError("Expected a complete export SHA-256.")
    digest = digest.lower()
    if not _catalog_path(path).exists():
        raise FileNotFoundError("Signature catalogue not found.")
    with _catalog_db(path) as db:
        result = db.execute(
            "SELECT export FROM signatures WHERE sha256 = ?", (digest,)
        ).fetchone()
    if result is None:
        raise FileNotFoundError(f"Indicator export {digest} is not in the catalogue.")
    raw = result[0]
    if not isinstance(raw, bytes) or sha256(raw).hexdigest() != digest:
        raise ValueError(f"Stored indicator export {digest} failed its SHA-256 check.")
    return raw


@app.command("add")
def add_export(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    catalog: CatalogOption = DEFAULT_CATALOG,
    notes: Annotated[
        str | None, typer.Option(help="Optional notes for this export.")
    ] = None,
) -> None:
    """Register an indicator export and print its catalogue entry."""
    try:
        entry = save_catalog_export(catalog, source.read_bytes(), notes)
    except (OSError, sqlite3.Error, ValueError) as error:
        typer.echo(f"Unable to register indicator export: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(entry.model_dump_json(indent=2))


@app.command("list")
def list_exports(
    catalog: CatalogOption = DEFAULT_CATALOG,
    query: Annotated[str, typer.Option(help="Search by digest, run ID or notes.")] = "",
) -> None:
    """List or search catalogue entries as JSON."""
    try:
        entries = catalog_exports(catalog, query)
    except (OSError, sqlite3.Error, ValueError) as error:
        typer.echo(f"Unable to list indicator exports: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(TypeAdapter(list[SignatureEntry]).dump_json(entries, indent=2))


@app.command("export")
def restore_export(digest: str, catalog: CatalogOption = DEFAULT_CATALOG) -> None:
    """Print the exact stored indicator export."""
    try:
        raw = load_catalog_export(catalog, digest)
    except (OSError, sqlite3.Error, ValueError) as error:
        typer.echo(f"Unable to restore indicator export: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(raw, nl=False)
