"""Maintain a rebuildable SQLite cache of published run metadata."""

import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path

APPLICATION_ID = 0x534E4152
INDEX_NAME = "index.sqlite"
IndexEntry = tuple[str, str, str]


def _index_path(root: Path) -> Path:
    path = root / INDEX_NAME
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("Run index must be a regular local file.")
    for suffix in ("-journal", "-wal", "-shm"):
        if path.with_name(path.name + suffix).is_symlink():
            raise ValueError("Run index sidecar must not be a symbolic link.")
    return path


@contextmanager
def _write_index(root: Path) -> Iterator[sqlite3.Connection]:
    path = _index_path(root)
    with closing(sqlite3.connect(path, timeout=2)) as db, db:
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("BEGIN IMMEDIATE")
        owner = db.execute("PRAGMA application_id").fetchone()[0]
        if (
            owner == 0
            and db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone() is None
        ):
            db.execute(
                "CREATE TABLE runs (run_id TEXT PRIMARY KEY, "
                "metadata_sha256 TEXT NOT NULL, metadata TEXT NOT NULL)"
            )
            db.execute(f"PRAGMA application_id = {APPLICATION_ID}")
        elif owner != APPLICATION_ID:
            raise ValueError("The existing index.sqlite does not belong to Snare.")
        yield db


def store_index_entry(root: Path, entry: IndexEntry) -> None:
    with _write_index(root) as db:
        db.execute(
            "INSERT INTO runs VALUES (?, ?, ?) "
            "ON CONFLICT(run_id) DO UPDATE SET "
            "metadata_sha256 = excluded.metadata_sha256, metadata = excluded.metadata",
            entry,
        )


def rebuild_index(root: Path, entries: Iterable[IndexEntry]) -> int:
    with _write_index(root) as db:
        db.execute("DELETE FROM runs")
        return db.executemany("INSERT INTO runs VALUES (?, ?, ?)", entries).rowcount
