"""Check Snare's distribution metadata and write SHA-256 checksums."""

import argparse
import tarfile
from email.parser import BytesParser
from hashlib import file_digest
from pathlib import Path, PurePosixPath
from zipfile import BadZipFile, ZipFile

SDIST_FILES = {"PKG-INFO", "pyproject.toml", "README.md", "LICENSE"}
SDIST_ALLOWED = SDIST_FILES | {".gitignore"}


def wheel_metadata(path: Path) -> bytes:
    with ZipFile(path) as archive:
        paths = [
            name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
        ]
        if len(paths) != 1:
            raise ValueError("Expected one wheel metadata file.")
        return archive.read(paths[0])


def sdist_metadata(path: Path) -> bytes:
    with tarfile.open(path, "r:gz") as archive:
        roots: set[str] = set()
        files: set[str] = set()
        metadata = None
        for member in archive.getmembers():
            parts = PurePosixPath(member.name).parts
            if not parts or member.name.startswith("/") or ".." in parts:
                raise ValueError(f"Unexpected source archive path {member.name}.")
            root, *relative = parts
            roots.add(root)
            if member.isdir():
                continue
            name = "/".join(relative)
            if not member.isfile() or (
                name not in SDIST_ALLOWED and relative[:2] != ["src", "snare"]
            ):
                raise ValueError(f"Unexpected source archive entry {member.name}.")
            if name in files:
                raise ValueError(f"Duplicate source archive entry {member.name}.")
            files.add(name)
            if name == "PKG-INFO":
                stream = archive.extractfile(member)
                if stream is not None:
                    with stream:
                        metadata = stream.read()
        if len(roots) != 1 or not SDIST_FILES <= files or metadata is None:
            raise ValueError("Source archive is missing required files.")
        return metadata


def validate(directory: Path, tag: str | None) -> None:
    wheels, sources = (
        sorted(directory.glob("*.whl")),
        sorted(directory.glob("*.tar.gz")),
    )
    if len(wheels) != 1 or len(sources) != 1:
        raise ValueError("Expected exactly one wheel and one source archive.")
    wheel, source = wheels[0], sources[0]
    parser = BytesParser()
    wheel_info = parser.parsebytes(wheel_metadata(wheel))
    source_info = parser.parsebytes(sdist_metadata(source))
    version = wheel_info["Version"]
    if (
        not version
        or wheel_info["Name"] != "snare"
        or source_info["Name"] != "snare"
        or source_info["Version"] != version
    ):
        raise ValueError(
            "Wheel and source archive metadata do not identify the same Snare version."
        )
    if tag is not None and tag != f"v{version}":
        raise ValueError(f"Tag {tag!r} does not match package version {version}.")
    checksums = []
    for artifact in sorted((wheel, source)):
        with artifact.open("rb") as stream:
            digest = file_digest(stream, "sha256").hexdigest()
        checksums.append(f"{digest}  {artifact.name}\n")
    (directory / "SHA256SUMS").write_text(
        "".join(checksums), encoding="ascii", newline="\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--tag")
    args = parser.parse_args()
    try:
        validate(args.directory, args.tag)
    except (OSError, ValueError, tarfile.TarError, BadZipFile) as error:
        parser.exit(1, f"Distribution validation failed: {error}\n")


if __name__ == "__main__":
    main()
