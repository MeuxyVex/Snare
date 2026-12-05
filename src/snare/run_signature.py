"""Sign and verify saved fingerprints with a local Cosign key pair."""

import json
from codecs import BOM_UTF8
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
from typing import Annotated

import typer

from snare.external import run_tool
from snare.run_fingerprint import RunFingerprint, compare_fingerprint

BUNDLE_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
SIGNING_CONFIG = {
    "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
    "rekorTlogConfig": {},
    "tsaConfig": {},
}
DOCUMENT_LIMIT = 1024 * 1024
InputFingerprint = Annotated[Path, typer.Argument(exists=True, dir_okay=False)]
CosignOption = Annotated[
    Path | None,
    typer.Option(exists=True, dir_okay=False, help="Local Cosign executable."),
]


def _read_document(path: Path) -> bytes:
    if not path.is_file():
        raise ValueError("Expected a regular fingerprint or bundle file.")
    with path.open("rb") as source:
        data = source.read(DOCUMENT_LIMIT + 1)
    if len(data) > DOCUMENT_LIMIT:
        raise ValueError("Fingerprint or bundle exceeds 1 MiB.")
    return data


def _check_bundle(data: bytes) -> None:
    bundle = json.loads(data)
    if (
        isinstance(bundle, dict)
        and bundle.keys() == {"mediaType", "verificationMaterial", "messageSignature"}
        and bundle["mediaType"] == BUNDLE_TYPE
    ):
        material = bundle.get("verificationMaterial")
        if (
            isinstance(material, dict)
            and isinstance(material.get("publicKey"), dict)
            and not (
                material.keys()
                - {"publicKey", "tlogEntries", "timestampVerificationData"}
            )
            and not material.get("tlogEntries")
            and not material.get("timestampVerificationData")
            and isinstance(bundle.get("messageSignature"), dict)
        ):
            return
    raise ValueError("Expected a Cosign v0.3 bundle signed with a local public key.")


def _cosign(executable: Path | None) -> str:
    found = which(
        "cosign" if executable is None else str(executable.resolve(strict=True))
    )
    if found is None:
        raise ValueError(
            "Cosign executable not found. Set --cosign or add Cosign to PATH."
        )
    return str(Path(found).resolve())


def sign_fingerprint_command(
    fingerprint: InputFingerprint,
    key: Annotated[
        Path,
        typer.Option(
            exists=True, dir_okay=False, help="Local Cosign private key file."
        ),
    ],
    bundle: Annotated[
        Path, typer.Option(dir_okay=False, help="Output signature bundle.")
    ],
    cosign: CosignOption = None,
) -> None:
    """Sign the exact bytes of a saved run fingerprint with a local private key."""
    try:
        if bundle.exists() or bundle.is_symlink():
            raise ValueError("A signature bundle already exists at the output path.")
        raw = _read_document(fingerprint)
        RunFingerprint.model_validate_json(raw.removeprefix(BOM_UTF8))
        with TemporaryDirectory(prefix="snare-cosign-") as temp:
            work = Path(temp)
            staged = work / "fingerprint.json"
            config = work / "signing.json"
            output = work / "signature.json"
            staged.write_bytes(raw)
            config.write_text(json.dumps(SIGNING_CONFIG), encoding="utf-8")
            run_tool(
                [
                    _cosign(cosign),
                    "sign-blob",
                    "--yes",
                    "--signing-config",
                    str(config),
                    "--key",
                    str(key.resolve(strict=True)),
                    "--bundle",
                    str(output),
                    str(staged),
                ],
                label="Cosign signing",
                timeout=60,
            )
            signed = _read_document(output)
            _check_bundle(signed)
        destination = bundle.open("xb")
        try:
            with destination:
                destination.write(signed)
        except OSError:
            bundle.unlink(missing_ok=True)
            raise
    except (OSError, ValueError, RuntimeError) as error:
        typer.echo(f"Unable to sign run fingerprint: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(str(bundle))


def verify_signature_command(
    run: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    fingerprint: InputFingerprint,
    key: Annotated[
        Path,
        typer.Option(
            exists=True, dir_okay=False, help="Independently trusted public key."
        ),
    ],
    bundle: Annotated[
        Path, typer.Option(exists=True, dir_okay=False, help="Signature bundle.")
    ],
    cosign: CosignOption = None,
) -> None:
    """Verify a signed fingerprint, then compare the transferred run against it."""
    try:
        raw = _read_document(fingerprint)
        signed = _read_document(bundle)
        _check_bundle(signed)
        expected = RunFingerprint.model_validate_json(raw.removeprefix(BOM_UTF8))
        with TemporaryDirectory(prefix="snare-cosign-") as temp:
            work = Path(temp)
            staged = work / "fingerprint.json"
            signature = work / "signature.json"
            staged.write_bytes(raw)
            signature.write_bytes(signed)
            run_tool(
                [
                    _cosign(cosign),
                    "verify-blob",
                    "--insecure-ignore-tlog=true",
                    "--key",
                    str(key.resolve(strict=True)),
                    "--bundle",
                    str(signature),
                    str(staged),
                ],
                label="Cosign signature verification",
                timeout=60,
            )
        result = compare_fingerprint(run, expected)
    except (OSError, ValueError, RuntimeError) as error:
        typer.echo(f"Unable to verify signed run fingerprint: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(result.model_dump_json(indent=2))
    if not result.matches:
        raise typer.Exit(1)
