"""Identify comparable rows in recorded Windows snapshot inventories."""

import re
from ntpath import normcase

from pydantic import JsonValue

from snare.models import Event

ModuleIdentity = tuple[str, str, str]
DriverAlias = tuple[str, str]


def driver_aliases(event: Event) -> set[DriverAlias]:
    if (event.source, event.kind) != ("kernel", "kernel.driver_snapshot"):
        return set()
    aliases = set()
    for field in ("service_key", "driver_name", "name"):
        value = event.data.get(field)
        if isinstance(value, str) and value.strip():
            role = "service" if field == "service_key" else "name"
            aliases.add((role, normcase(value.strip())))
    return aliases


def inventory_key(event: Event) -> tuple[str, ...] | None:
    if (event.source, event.kind) == ("kernel", "kernel.module_snapshot"):
        return _module_identity(event.data)
    image = event.data.get("image")
    if not isinstance(image, str) or not image.strip():
        return None
    if (event.source, event.kind) == ("process", "process.snapshot"):
        return (image.casefold(),)
    if (event.source, event.kind) == ("memory", "memory.module_snapshot"):
        identity = _module_identity(event.data)
        if identity is not None:
            return (image.casefold(), *identity)
    return None


def _module_identity(data: dict[str, JsonValue]) -> tuple[str, str] | None:
    module, path = data.get("module"), data.get("path")
    if not isinstance(module, str) or not module.strip():
        return None
    return module.casefold(), normcase(path) if isinstance(path, str) else ""


def version_key(event: Event) -> tuple[ModuleIdentity, str] | None:
    if (event.source, event.kind) != ("memory", "memory.module_version"):
        return None
    module, scope = event.data.get("module"), event.data.get("scope")
    version, image = event.data.get("version"), event.data.get("image")
    if not isinstance(module, str) or not module.strip():
        return None
    if not isinstance(version, str) or not re.fullmatch(
        r"[0-9]{1,5}(\.[0-9]{1,5}){3}", version
    ):
        return None
    if scope == "kernel":
        return ("kernel", "", module.casefold()), version
    if scope == "process" and isinstance(image, str) and image.strip():
        return ("process", image.casefold(), module.casefold()), version
    return None
