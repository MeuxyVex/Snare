"""Inspect on-disk sections of Windows PE images without loading them."""

from collections import Counter
from hashlib import file_digest, sha256
from os import fstat
from pathlib import Path
from stat import S_ISREG
from struct import Struct
from typing import Annotated, BinaryIO, Literal, Self
from uuid import UUID

import typer
from pydantic import Field, model_validator

from snare.models import Artifact

COFF = Struct("<HHIIIHH")
SECTION = Struct("<8sIIII12xI")
U32 = Struct("<I")
DIRECTORY = Struct("<II")
DEBUG_DIRECTORY = Struct("<12xIIII")
CODEVIEW_RSDS = Struct("<4s16sI")
DEBUG_DIRECTORY_INDEX = 6
IMAGE_DEBUG_TYPE_CODEVIEW = 2
IMAGE_SCN_MEM_EXECUTE = 0x20000000
CHUNK_SIZE = 1024 * 1024
PE_SECTION_LIMIT = 96
UInt32 = Annotated[int, Field(strict=True, ge=0, le=0xFFFFFFFF)]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class PeSection(Artifact):
    name: Annotated[str, Field(max_length=32)]
    name_hex: Annotated[str, Field(pattern=r"^([0-9a-f]{2}){0,8}$")]
    rva: UInt32
    virtual_size: UInt32
    raw_offset: UInt32
    raw_size: UInt32
    characteristics: UInt32
    executable: Annotated[bool, Field(strict=True)]
    raw_sha256: Sha256 | None = None

    @model_validator(mode="after")
    def consistent_header(self) -> Self:
        if self.name != bytes.fromhex(self.name_hex).decode(
            "utf-8", errors="backslashreplace"
        ):
            raise ValueError("Section name and encoded name differ.")
        if self.executable != bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE):
            raise ValueError("Executable flag and section characteristics differ.")
        return self


class PeIdentity(Artifact):
    sha256: Sha256
    format: Literal["PE32", "PE32+"]
    machine: Annotated[int, Field(strict=True, ge=0, le=0xFFFF)]
    entry_point_rva: UInt32


class CodeViewIdentity(Artifact):
    guid: UUID
    age: UInt32


class PeImage(Artifact):
    image: PeIdentity
    sections: Annotated[
        list[PeSection], Field(min_length=1, max_length=PE_SECTION_LIMIT)
    ]
    size_bytes: Annotated[int, Field(strict=True, ge=0)] | None = None
    codeview: list[CodeViewIdentity] = Field(default_factory=list)

    @model_validator(mode="after")
    def consistent_sections(self) -> Self:
        for section in self.sections:
            if bool(section.raw_size) != (section.raw_sha256 is not None):
                raise ValueError("Section data size and digest are inconsistent.")
            if (
                section.raw_size
                and self.size_bytes is not None
                and section.raw_offset + section.raw_size > self.size_bytes
            ):
                raise ValueError("Section data extends past the reported file size.")
        return self


class PeSectionChange(Artifact):
    name_occurrence: int
    status: Literal["added", "removed", "changed"]
    changed_fields: list[str]
    reference: PeSection | None
    observed: PeSection | None


class PeComparison(Artifact):
    reference: PeIdentity
    observed: PeIdentity
    executable_section_changes: list[PeSectionChange]


def _read(stream: BinaryIO, size: int, label: str) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise ValueError(f"Truncated {label}.")
    return data


def _section_headers(stream: BinaryIO, count: int, file_size: int) -> list[PeSection]:
    header_end = stream.tell() + count * SECTION.size
    if header_end > file_size:
        raise ValueError("Truncated section table.")
    sections: list[PeSection] = []
    ranges: list[tuple[int, int]] = []
    for _ in range(count):
        name, size, rva, raw_size, offset, flags = SECTION.unpack(
            _read(stream, SECTION.size, "section header")
        )
        name = name.rstrip(b"\0")
        if raw_size:
            if offset < header_end or offset + raw_size > file_size:
                raise ValueError("Section data extends outside the file's data area.")
            ranges.append((offset, offset + raw_size))
        sections.append(
            PeSection(
                name=name.decode("utf-8", errors="backslashreplace"),
                name_hex=name.hex(),
                rva=rva,
                virtual_size=size,
                raw_offset=offset,
                raw_size=raw_size,
                characteristics=flags,
                executable=bool(flags & IMAGE_SCN_MEM_EXECUTE),
            )
        )
    ranges.sort()
    if any(
        end > start for (_, end), (start, _) in zip(ranges, ranges[1:], strict=False)
    ):
        raise ValueError("Overlapping section data ranges.")
    return sections


def _codeview_identities(
    stream: BinaryIO,
    optional: bytes,
    directories_start: int,
    sections: list[PeSection],
    file_size: int,
) -> list[CodeViewIdentity]:
    directory_offset = directories_start + DEBUG_DIRECTORY_INDEX * DIRECTORY.size
    (directory_count,) = U32.unpack_from(optional, directories_start - U32.size)
    if (
        directory_count <= DEBUG_DIRECTORY_INDEX
        or len(optional) < directory_offset + DIRECTORY.size
    ):
        return []
    rva, size = DIRECTORY.unpack_from(optional, directory_offset)
    if not rva or not size or size % DEBUG_DIRECTORY.size:
        return []
    (header_size,) = U32.unpack_from(optional, 60)
    candidates = [
        section.raw_offset + rva - section.rva
        for section in sections
        if section.raw_size
        and section.rva <= rva
        and rva + size <= section.rva + section.raw_size
    ]
    if rva + size <= header_size:
        candidates.append(rva)
    if len(candidates) != 1:
        return []
    (offset,) = candidates
    if offset + size > file_size:
        return []
    identities: dict[tuple[UUID, int], CodeViewIdentity] = {}
    for entry_offset in range(offset, offset + size, DEBUG_DIRECTORY.size):
        stream.seek(entry_offset)
        kind, length, _, pointer = DEBUG_DIRECTORY.unpack(
            _read(stream, DEBUG_DIRECTORY.size, "PE debug directory")
        )
        if (
            kind != IMAGE_DEBUG_TYPE_CODEVIEW
            or not pointer
            or length < CODEVIEW_RSDS.size
            or pointer + length > file_size
        ):
            continue
        stream.seek(pointer)
        magic, identity, age = CODEVIEW_RSDS.unpack(
            _read(stream, CODEVIEW_RSDS.size, "CodeView header")
        )
        if magic == b"RSDS":
            guid = UUID(bytes_le=identity)
            identities[guid, age] = CodeViewIdentity(guid=guid, age=age)
    return list(identities.values())


def inspect_pe(path: Path) -> PeImage:
    if not path.is_file():
        raise ValueError("Expected a regular PE file.")
    with path.open("rb") as stream:
        stats = fstat(stream.fileno())
        if not S_ISREG(stats.st_mode):
            raise ValueError("Expected a regular PE file.")
        dos = _read(stream, 64, "DOS header")
        if dos[:2] != b"MZ":
            raise ValueError("Missing DOS signature.")
        (pe_offset,) = U32.unpack_from(dos, 0x3C)
        if not 64 <= pe_offset <= stats.st_size - 4 - COFF.size:
            raise ValueError("PE header offset is outside the file.")
        stream.seek(pe_offset)
        if _read(stream, 4, "PE signature") != b"PE\0\0":
            raise ValueError("Missing PE signature.")
        machine, count, _, _, _, optional_size, _ = COFF.unpack(
            _read(stream, COFF.size, "COFF header")
        )
        if not 1 <= count <= PE_SECTION_LIMIT:
            raise ValueError("Invalid PE section count.")
        optional = _read(stream, optional_size, "optional header")
        format_name: Literal["PE32", "PE32+"]
        if optional[:2] == b"\x0b\x01" and optional_size >= 96:
            format_name = "PE32"
        elif optional[:2] == b"\x0b\x02" and optional_size >= 112:
            format_name = "PE32+"
        else:
            raise ValueError("Expected a complete PE32 or PE32+ optional header.")
        (entry_point,) = U32.unpack_from(optional, 16)
        sections = _section_headers(stream, count, stats.st_size)
        codeview = _codeview_identities(
            stream,
            optional,
            96 if format_name == "PE32" else 112,
            sections,
            stats.st_size,
        )
        for section in sections:
            if section.raw_size:
                stream.seek(section.raw_offset)
                digest = sha256()
                left = section.raw_size
                while left:
                    block = _read(stream, min(left, CHUNK_SIZE), "section data")
                    digest.update(block)
                    left -= len(block)
                section.raw_sha256 = digest.hexdigest()
        stream.seek(0)
        file_hash = file_digest(stream, "sha256").hexdigest()
        after = fstat(stream.fileno())
        if (after.st_size, after.st_mtime_ns) != (stats.st_size, stats.st_mtime_ns):
            raise ValueError("PE file changed during inspection.")
    return PeImage(
        image=PeIdentity(
            sha256=file_hash,
            format=format_name,
            machine=machine,
            entry_point_rva=entry_point,
        ),
        sections=sections,
        size_bytes=stats.st_size,
        codeview=codeview,
    )


def _sections_by_name(sections: list[PeSection]) -> dict[tuple[str, int], PeSection]:
    counts: Counter[str] = Counter()
    indexed: dict[tuple[str, int], PeSection] = {}
    for section in sections:
        counts[section.name_hex] += 1
        indexed[section.name_hex, counts[section.name_hex]] = section
    return indexed


def compare_pe(reference: PeImage, observed: PeImage) -> PeComparison:
    before = _sections_by_name(reference.sections)
    after = _sections_by_name(observed.sections)
    changes: list[PeSectionChange] = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        if not ((old and old.executable) or (new and new.executable)):
            continue
        status: Literal["added", "removed", "changed"]
        fields: list[str] = []
        if old is None:
            status = "added"
        elif new is None:
            status = "removed"
        else:
            fields = [
                field
                for field in (
                    "rva",
                    "virtual_size",
                    "raw_offset",
                    "raw_size",
                    "characteristics",
                    "raw_sha256",
                )
                if getattr(old, field) != getattr(new, field)
            ]
            if not fields:
                continue
            status = "changed"
        changes.append(
            PeSectionChange(
                name_occurrence=key[1],
                status=status,
                changed_fields=fields,
                reference=old,
                observed=new,
            )
        )
    return PeComparison(
        reference=reference.image,
        observed=observed.image,
        executable_section_changes=changes,
    )


PeFile = Annotated[Path, typer.Argument(exists=True, dir_okay=False)]


def _inspect_input(file: Path) -> PeImage:
    try:
        return inspect_pe(file)
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to inspect {file}: {error}", err=True)
        raise typer.Exit(1) from error


def inspect_command(file: PeFile) -> None:
    """Print PE headers and section hashes as JSON."""
    typer.echo(_inspect_input(file).model_dump_json(indent=2))


def compare_command(reference: PeFile, observed: PeFile) -> None:
    """Print differences in the executable sections of two PE files."""
    before = _inspect_input(reference)
    after = _inspect_input(observed)
    typer.echo(compare_pe(before, after).model_dump_json(indent=2))
