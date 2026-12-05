"""Fingerprint normalized run files before and after a transfer."""

from codecs import BOM_UTF8
from hashlib import file_digest
from pathlib import Path
from typing import Annotated, Literal, Self

import typer
from pydantic import Field, model_validator

from snare.models import RUN_ID_PATTERN, Artifact
from snare.runs import load_run, local_run_directory

RunFile = Literal["metadata.json", "timeline.jsonl", "findings.json", "markers.jsonl"]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
ARTIFACTS: tuple[RunFile, ...] = (
    "metadata.json",
    "timeline.jsonl",
    "findings.json",
    "markers.jsonl",
)
REQUIRED_FILES = frozenset(ARTIFACTS[:3])


class RunFingerprint(Artifact):
    version: Literal[1]
    run_id: Annotated[str, Field(pattern=RUN_ID_PATTERN)]
    files: dict[RunFile, Digest]

    @model_validator(mode="after")
    def check_required_files(self) -> Self:
        if not REQUIRED_FILES.issubset(self.files):
            raise ValueError(
                "The fingerprint must include metadata, timeline and findings."
            )
        return self


class FingerprintChanges(Artifact):
    run_id: str
    matches: bool
    changed: list[RunFile]
    missing: list[RunFile]
    added: list[RunFile]


def _digests(directory: Path) -> dict[RunFile, str]:
    files: dict[RunFile, str] = {}
    for name in ARTIFACTS:
        artifact = directory / name
        if not artifact.exists():
            continue
        if not artifact.is_file():
            raise ValueError(f"{name} must be a regular file.")
        with artifact.open("rb") as stream:
            files[name] = file_digest(stream, "sha256").hexdigest()
    return files


def _changes(
    expected: RunFingerprint, observed: dict[RunFile, str]
) -> FingerprintChanges:
    shared = expected.files.keys() & observed.keys()
    changed = sorted(name for name in shared if expected.files[name] != observed[name])
    missing = sorted(expected.files.keys() - observed.keys())
    added = sorted(observed.keys() - expected.files.keys())
    return FingerprintChanges(
        run_id=expected.run_id,
        matches=not (changed or missing or added),
        changed=changed,
        missing=missing,
        added=added,
    )


def compare_fingerprint(run: Path, expected: RunFingerprint) -> FingerprintChanges:
    requested = run.absolute()
    if expected.run_id != requested.name:
        raise ValueError("The fingerprint belongs to a different run ID.")
    directory = local_run_directory(
        requested.parent.resolve(), requested.name, ARTIFACTS
    )
    return _changes(expected, _digests(directory))


def fingerprint_command(
    run: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    against: Annotated[
        Path | None,
        typer.Option(
            exists=True, dir_okay=False, help="Compare against a saved fingerprint."
        ),
    ] = None,
) -> None:
    """Print SHA-256 fingerprints or compare a transferred run with its manifest."""
    try:
        if against is None:
            requested = run.absolute()
            directory = local_run_directory(
                requested.parent.resolve(), requested.name, ARTIFACTS
            )
            metadata_path = directory / "metadata.json"
            if not metadata_path.is_file():
                raise ValueError("metadata.json must be a regular file.")
            metadata = load_run(metadata_path, expected_id=requested.name)
            fingerprint = RunFingerprint(
                version=1, run_id=metadata.run_id, files=_digests(directory)
            )
            typer.echo(fingerprint.model_dump_json(indent=2))
            return
        expected = RunFingerprint.model_validate_json(
            against.read_bytes().removeprefix(BOM_UTF8)
        )
        result = compare_fingerprint(run, expected)
    except (OSError, RuntimeError, ValueError) as error:
        typer.echo(f"Unable to fingerprint run: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(result.model_dump_json(indent=2))
    if not result.matches:
        raise typer.Exit(1)
