"""Read identity metadata from a local native PDB without loading its symbols."""

from os import fstat
from pathlib import Path
from stat import S_ISREG
from struct import Struct
from typing import Annotated, BinaryIO
from uuid import UUID

import typer

from snare.models import Artifact
from snare.pe import CodeViewIdentity, PeImage, Sha256

MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
SUPERBLOCK = Struct("<32sIIII4xI")
U32 = Struct("<I")
INFO_HEADER = Struct("<I4xI16s")
INFO_VERSIONS = {20000404, 20030901, 20091201, 20140508}
ABSENT_STREAM = 0xFFFFFFFF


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


def _read_identity(stream: BinaryIO, size: int) -> CodeViewIdentity:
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

    previous_size, info_size = Struct("<II").unpack_from(directory, U32.size)
    total_blocks = sum(
        _blocks(stream_size, block_size)
        for (stream_size,) in U32.iter_unpack(
            memoryview(directory)[U32.size : first_block_offset]
        )
        if stream_size != ABSENT_STREAM
    )
    if first_block_offset + total_blocks * U32.size != len(directory):
        raise ValueError("Invalid PDB stream block list.")
    if info_size == ABSENT_STREAM or info_size < INFO_HEADER.size:
        raise ValueError("PDB info stream has no complete identity header.")

    preceding_blocks = (
        0 if previous_size == ABSENT_STREAM else _blocks(previous_size, block_size)
    )
    info_start = first_block_offset + preceding_blocks * U32.size
    info_end = info_start + _blocks(info_size, block_size) * U32.size
    info_blocks = [
        index
        for (index,) in U32.iter_unpack(memoryview(directory)[info_start:info_end])
    ]
    if any(
        index >= num_blocks or index in reserved or index in directory_set
        for index in info_blocks
    ) or len(set(info_blocks)) != len(info_blocks):
        raise ValueError("Invalid PDB info stream block.")
    header = _read_at(stream, info_blocks[0] * block_size, INFO_HEADER.size)
    version, age, guid = INFO_HEADER.unpack(header)
    if version not in INFO_VERSIONS:
        raise ValueError("Unsupported PDB info stream version.")
    return CodeViewIdentity(guid=UUID(bytes_le=guid), age=age)


def read_pdb_identity(path: Path) -> CodeViewIdentity:
    if not path.is_file():
        raise ValueError("PDB input must be a regular file.")
    with path.open("rb") as stream:
        status = fstat(stream.fileno())
        if not S_ISREG(status.st_mode):
            raise ValueError("PDB input must be a regular file.")
        return _read_identity(stream, status.st_size)


def verify_command(
    inspection: Annotated[Path, typer.Argument(help="Saved PE inspection JSON.")],
    pdb: Annotated[Path, typer.Argument(help="Local native PDB file.")],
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
