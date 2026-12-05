"""Resolve module-relative addresses using recorded symbol ranges."""

from bisect import bisect_left
from codecs import BOM_UTF8
from collections import defaultdict
from pathlib import Path
from typing import Annotated, Literal, Self

import typer
from pydantic import Field, ValidationError, model_validator

from snare.models import Artifact, NonEmptyStr
from snare.pe import PeImage, Sha256, UInt32

RVA_LIMIT = 1 << 32
InputFile = Annotated[Path, typer.Argument(exists=True, dir_okay=False)]


class SymbolRange(Artifact):
    name: NonEmptyStr
    rva: UInt32
    size: Annotated[int, Field(strict=True, ge=1, lt=RVA_LIMIT)]

    @model_validator(mode="after")
    def address_space(self) -> Self:
        if self.rva + self.size > RVA_LIMIT:
            raise ValueError("Symbol range exceeds the 32-bit RVA space.")
        return self


class SymbolMap(Artifact):
    sha256: Sha256
    symbols: list[SymbolRange]

    def ranges(self) -> set[tuple[int, int, str]]:
        return {(row.rva, row.size, row.name) for row in self.symbols}


class SymbolLocation(Artifact):
    name: str
    start_rva: int
    offset: int


class ResolvedAddress(Artifact):
    rva: int
    status: Literal["matched", "unmapped", "ambiguous"]
    symbols: list[SymbolLocation]


class SymbolResolution(Artifact):
    sha256: Sha256
    addresses: list[ResolvedAddress]


def resolve_symbols(
    image: PeImage, mapping: SymbolMap, rvas: list[int]
) -> SymbolResolution:
    if image.image.sha256 != mapping.sha256:
        raise ValueError("The symbol map SHA-256 differs from the PE inspection.")
    if any(type(rva) is not int or not 0 <= rva < RVA_LIMIT for rva in rvas):
        raise ValueError("RVAs must be unsigned 32-bit values.")
    requested = sorted(set(rvas))
    matches: dict[int, list[SymbolLocation]] = defaultdict(list)
    for start, size, name in sorted(mapping.ranges()):
        stop = start + size
        containing_sections = [
            section
            for section in image.sections
            if start < section.rva + section.virtual_size
            and section.rva < stop
            and section.virtual_size > 0
        ]
        if len(containing_sections) != 1:
            raise ValueError(f"Symbol range at {start:#x} has no unique PE section.")
        (section,) = containing_sections
        if start < section.rva or stop > section.rva + section.virtual_size:
            raise ValueError(
                f"Symbol range at {start:#x} extends outside its PE section."
            )
        first = bisect_left(requested, start)
        last = bisect_left(requested, stop, lo=first)
        for rva in requested[first:last]:
            matches[rva].append(
                SymbolLocation(name=name, start_rva=start, offset=rva - start)
            )

    addresses = []
    for rva in rvas:
        symbols = matches[rva]
        status: Literal["matched", "unmapped", "ambiguous"] = "unmapped"
        if symbols:
            status = "matched" if len(symbols) == 1 else "ambiguous"
        addresses.append(ResolvedAddress(rva=rva, status=status, symbols=symbols))
    return SymbolResolution(sha256=mapping.sha256, addresses=addresses)


def _parse_rva(value: str) -> int:
    return int(value, 16 if value.lower().startswith("0x") else 10)


def resolve_command(
    inspection: InputFile,
    symbols: InputFile,
    rva: Annotated[
        list[str], typer.Argument(help="Module RVA in decimal or hexadecimal.")
    ],
) -> None:
    """Resolve module RVAs from a PE inspection and matching symbol map."""
    try:
        image = PeImage.model_validate_json(
            inspection.read_bytes().removeprefix(BOM_UTF8)
        )
        mapping = SymbolMap.model_validate_json(
            symbols.read_bytes().removeprefix(BOM_UTF8)
        )
        result = resolve_symbols(image, mapping, [_parse_rva(value) for value in rva])
    except ValidationError as error:
        issue = error.errors(include_input=False, include_url=False)[0]
        field = ".".join(map(str, issue["loc"])) or "document"
        typer.echo(f"Unable to resolve symbols: {field}: {issue['msg']}", err=True)
        raise typer.Exit(1) from error
    except (OSError, ValueError) as error:
        typer.echo(f"Unable to resolve symbols: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(result.model_dump_json(indent=2))
