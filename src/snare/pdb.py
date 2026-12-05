"""Read identity metadata and public symbol addresses from a local native PDB."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from os import fstat
from pathlib import Path
from stat import S_ISREG
from struct import Struct
from typing import Annotated, BinaryIO
from uuid import UUID

import typer

from snare.models import Artifact
from snare.pe import CodeViewIdentity, PeImage, Sha256
from snare.profiles.symbols import SymbolMap, SymbolRange, resolve_symbols

MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
SUPERBLOCK = Struct("<32sIIII4xI")
U32 = Struct("<I")
INFO_HEADER = Struct("<I4xI16s")
INFO_VERSIONS = {20000404, 20030901, 20091201, 20140508}
ABSENT_STREAM = 0xFFFFFFFF
ABSENT_STREAM_INDEX = 0xFFFF
DBI_HEADER = Struct("<iI12xH2x5i4x2i2xH4x")
PUBLIC_RECORD = Struct("<4xIH")
RECORD_PREFIX = Struct("<HH")
STREAM_INDEX = Struct("<H")
S_PUB32 = 0x110E
METADATA_LIMIT = 64 * 1024 * 1024
InspectionFile = Annotated[Path, typer.Argument(help="Saved PE inspection JSON.")]
PdbFile = Annotated[Path, typer.Argument(help="Local native PDB file.")]


class PdbMatch(Artifact):
    sha256: Sha256
    expected: list[CodeViewIdentity]
    observed: CodeViewIdentity
    matched: bool


def _read_at(stream: BinaryIO, offset: int, length: int) -> bytes:
    stream.seek(offset)
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("Truncated PDB metadata.")
    return data


def _blocks(length: int, block_size: int) -> int:
    return (length + block_size - 1) // block_size


@dataclass(frozen=True)
class _MsfStream:
    file: BinaryIO
    block_size: int
    size: int
    blocks: list[int]

    def read(self, offset: int, length: int) -> bytes:
        if offset + length > self.size:
            raise ValueError("Truncated PDB stream.")
        if length > METADATA_LIMIT:
            raise ValueError("PDB stream read exceeds 64 MiB.")
        chunks = []
        while length:
            index, within = divmod(offset, self.block_size)
            count = min(length, self.block_size - within)
            chunks.append(
                _read_at(
                    self.file, self.blocks[index] * self.block_size + within, count
                )
            )
            offset += count
            length -= count
        return b"".join(chunks)


@dataclass(frozen=True)
class _MsfDirectory:
    file: BinaryIO
    block_size: int
    num_blocks: int
    reserved: set[int]
    sizes: memoryview
    blocks: memoryview

    def stream(self, number: int, label: str, minimum_size: int) -> _MsfStream:
        start = 0
        for index, (size,) in enumerate(U32.iter_unpack(self.sizes)):
            block_count = 0 if size == ABSENT_STREAM else _blocks(size, self.block_size)
            end = start + block_count * U32.size
            if index == number:
                if size == ABSENT_STREAM or size < minimum_size:
                    break
                blocks = [block for (block,) in U32.iter_unpack(self.blocks[start:end])]
                if len(set(blocks)) != len(blocks) or any(
                    block >= self.num_blocks or block in self.reserved
                    for block in blocks
                ):
                    raise ValueError(f"Invalid PDB {label} stream block.")
                return _MsfStream(self.file, self.block_size, size, blocks)
            start = end
        raise ValueError(f"PDB {label} stream is missing or truncated.")


def _read_directory(stream: BinaryIO, size: int) -> _MsfDirectory:
    header = _read_at(stream, 0, SUPERBLOCK.size)
    magic, block_size, free_map, num_blocks, directory_size, map_block = (
        SUPERBLOCK.unpack(header)
    )
    if magic != MSF_MAGIC:
        raise ValueError("Expected a native MSF 7 PDB.")
    if block_size not in {512, 1024, 2048, 4096, 8192, 16384, 32768}:
        raise ValueError("Unsupported PDB block size.")
    if size != num_blocks * block_size or free_map not in {1, 2}:
        raise ValueError("Invalid PDB block layout.")
    map_size = _blocks(directory_size, block_size) * U32.size
    if (
        not 3 <= map_block < num_blocks
        or directory_size < 3 * U32.size
        or directory_size > METADATA_LIMIT
        or directory_size % U32.size
        or map_size > block_size
    ):
        raise ValueError("Invalid PDB directory layout.")

    block_map = _read_at(stream, map_block * block_size, map_size)
    directory_blocks = [index for (index,) in U32.iter_unpack(block_map)]
    reserved = {0, 1, 2, map_block}
    directory_set = set(directory_blocks)
    if (
        len(directory_set) != len(directory_blocks)
        or directory_set & reserved
        or max(directory_set) >= num_blocks
    ):
        raise ValueError("Invalid PDB directory block.")
    directory = b"".join(
        _read_at(stream, index * block_size, min(block_size, remaining))
        for index, remaining in zip(
            directory_blocks, range(directory_size, 0, -block_size), strict=True
        )
    )

    (stream_count,) = U32.unpack_from(directory)
    first_block_offset = (stream_count + 1) * U32.size
    if stream_count < 2 or first_block_offset > len(directory):
        raise ValueError("Invalid PDB stream table.")

    sizes = memoryview(directory)[U32.size : first_block_offset]
    blocks = memoryview(directory)[first_block_offset:]
    total_blocks = sum(
        _blocks(stream_size, block_size)
        for (stream_size,) in U32.iter_unpack(sizes)
        if stream_size != ABSENT_STREAM
    )
    if total_blocks * U32.size != len(blocks):
        raise ValueError("Invalid PDB stream block list.")
    return _MsfDirectory(
        stream, block_size, num_blocks, reserved | directory_set, sizes, blocks
    )


def _read_identity(directory: _MsfDirectory) -> CodeViewIdentity:
    info = directory.stream(1, "info", INFO_HEADER.size)
    version, age, guid = INFO_HEADER.unpack(info.read(0, INFO_HEADER.size))
    if version not in INFO_VERSIONS:
        raise ValueError("Unsupported PDB info stream version.")
    return CodeViewIdentity(guid=UUID(bytes_le=guid), age=age)


@contextmanager
def _open_msf(path: Path) -> Iterator[_MsfDirectory]:
    if not path.is_file():
        raise ValueError("PDB input must be a regular file.")
    with path.open("rb") as stream:
        status = fstat(stream.fileno())
        if not S_ISREG(status.st_mode):
            raise ValueError("PDB input must be a regular file.")
        yield _read_directory(stream, status.st_size)


def read_pdb_identity(path: Path) -> CodeViewIdentity:
    with _open_msf(path) as directory:
        return _read_identity(directory)


def _public_records(directory: _MsfDirectory, image: PeImage) -> bytes:
    dbi = directory.stream(3, "debug information", DBI_HEADER.size)
    (
        signature,
        version,
        symbols,
        modules,
        contributions,
        sections,
        sources,
        types,
        optional,
        edit,
        machine,
    ) = DBI_HEADER.unpack(dbi.read(0, DBI_HEADER.size))
    substreams = (modules, contributions, sections, sources, types, edit)
    if signature != -1 or version not in {19990903, 20091201}:
        raise ValueError("Unsupported PDB debug information header.")
    if machine != image.image.machine:
        raise ValueError("PDB machine differs from the PE inspection.")
    optional_offset = DBI_HEADER.size + sum(substreams)
    if (
        min(*substreams, optional) < 0
        or optional % STREAM_INDEX.size
        or optional_offset + optional != dbi.size
    ):
        raise ValueError("Invalid PDB debug information layout.")
    # Optional debug stream slots 3 and 4 describe OMAP address translation.
    debug_indices = [
        index
        for (index,) in STREAM_INDEX.iter_unpack(
            dbi.read(optional_offset, min(optional, 5 * STREAM_INDEX.size))
        )
    ]
    if any(index != ABSENT_STREAM_INDEX for index in debug_indices[3:5]):
        raise ValueError("PDB address remapping (OMAP) is unsupported.")
    if symbols == ABSENT_STREAM_INDEX:
        raise ValueError("PDB symbol records stream is missing.")
    records = directory.stream(symbols, "symbol records", 0)
    return records.read(0, records.size)


def _public_addresses(records: bytes, image: PeImage) -> Iterator[tuple[int, str]]:
    start = 0
    while start < len(records):
        if len(records) - start < RECORD_PREFIX.size:
            raise ValueError("Truncated PDB symbol record.")
        length, kind = RECORD_PREFIX.unpack_from(records, start)
        stop = start + STREAM_INDEX.size + length
        body = start + RECORD_PREFIX.size
        if stop < body or stop > len(records):
            raise ValueError("Invalid PDB symbol record length.")
        start = stop
        if kind != S_PUB32:
            continue
        name_start = body + PUBLIC_RECORD.size
        name_end = records.find(b"\0", name_start, stop)
        if name_end <= name_start:
            raise ValueError("Invalid PDB public symbol record.")
        offset, section_number = PUBLIC_RECORD.unpack_from(records, body)
        if 1 <= section_number <= len(image.sections):
            section = image.sections[section_number - 1]
            if offset < section.virtual_size:
                yield (
                    section.rva + offset,
                    records[name_start:name_end].decode(
                        "utf-8", errors="backslashreplace"
                    ),
                )


def public_symbols(path: Path, image: PeImage) -> SymbolMap:
    if not image.codeview:
        raise ValueError("PE inspection does not contain a CodeView identity.")
    with _open_msf(path) as directory:
        if _read_identity(directory) not in image.codeview:
            raise ValueError("PDB GUID and age do not match the PE inspection.")
        addresses = set(_public_addresses(_public_records(directory, image), image))
    # S_PUB32 gives an address and does not encode the size of a symbol.
    mapping = SymbolMap(
        sha256=image.image.sha256,
        symbols=[
            SymbolRange(name=name, rva=rva, size=1) for rva, name in sorted(addresses)
        ],
    )
    resolve_symbols(image, mapping, [])
    return mapping


def public_symbols_command(inspection: InspectionFile, pdb: PdbFile) -> None:
    """Export exact public symbol addresses from a matching local PDB."""
    try:
        image = PeImage.model_validate_json(inspection.read_text(encoding="utf-8-sig"))
        mapping = public_symbols(pdb, image)
    except (OSError, ValueError) as exc:
        typer.echo(f"Unable to export PDB public symbols: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(mapping.model_dump_json(indent=2))


def verify_command(
    inspection: InspectionFile,
    pdb: PdbFile,
) -> None:
    """Check whether a PDB GUID and age match a saved PE inspection."""
    try:
        image = PeImage.model_validate_json(inspection.read_text(encoding="utf-8-sig"))
        if not image.codeview:
            raise ValueError("PE inspection does not contain a CodeView identity.")
        observed = read_pdb_identity(pdb)
    except (OSError, ValueError) as exc:
        typer.echo(f"PDB verification failed: {exc}", err=True)
        raise typer.Exit(1) from exc

    result = PdbMatch(
        sha256=image.image.sha256,
        expected=image.codeview,
        observed=observed,
        matched=observed in image.codeview,
    )
    typer.echo(result.model_dump_json(indent=2))
    if not result.matched:
        raise typer.Exit(1)
