"""Conservatively identify structural changes in JSON Schema documents."""

import json
from collections.abc import Iterator

ANNOTATIONS = {"title", "description", "examples", "$comment"}
SCHEMA_MAPS = {
    "$defs",
    "definitions",
    "properties",
    "patternProperties",
    "dependentSchemas",
}
SCHEMA_LISTS = {"allOf", "anyOf", "oneOf", "prefixItems"}
SCHEMA_VALUES = {
    "additionalProperties",
    "contains",
    "contentSchema",
    "else",
    "if",
    "items",
    "not",
    "propertyNames",
    "then",
    "unevaluatedItems",
    "unevaluatedProperties",
}
UNORDERED_VALUES = {"enum", "required", "type"}


def _normalize(schema: object) -> object:
    if not isinstance(schema, dict):
        return schema
    normalized: dict[str, object] = {}
    for key, value in schema.items():
        if key in ANNOTATIONS:
            continue
        if key in SCHEMA_MAPS and isinstance(value, dict):
            value = {name: _normalize(child) for name, child in value.items()}
        elif key in SCHEMA_LISTS and isinstance(value, list):
            value = [_normalize(child) for child in value]
        elif key in SCHEMA_VALUES:
            value = _normalize(value)
        elif key in UNORDERED_VALUES and isinstance(value, list):
            value = sorted(value, key=lambda item: json.dumps(item, sort_keys=True))
        normalized[key] = value
    return normalized


def _paths(reference: object, candidate: object, pointer: str = "") -> Iterator[str]:
    if isinstance(reference, dict) and isinstance(candidate, dict):
        for key in sorted(reference.keys() | candidate.keys()):
            escaped = key.replace("~", "~0").replace("/", "~1")
            path = f"{pointer}/{escaped}"
            if key not in reference or key not in candidate:
                yield path
            else:
                yield from _paths(reference[key], candidate[key], path)
    elif (
        isinstance(reference, list)
        and isinstance(candidate, list)
        and (len(reference) == len(candidate))
    ):
        for index, (before, after) in enumerate(zip(reference, candidate, strict=True)):
            yield from _paths(before, after, f"{pointer}/{index}")
    elif type(reference) is not type(candidate) or reference != candidate:
        yield pointer


def compare_schemas(reference: object, candidate: object) -> list[str]:
    """Return changed JSON pointers after removing documentation annotations."""
    if not isinstance(reference, (dict, bool)) or not isinstance(
        candidate, (dict, bool)
    ):
        raise ValueError("Each JSON Schema must be an object or a boolean.")
    return list(_paths(_normalize(reference), _normalize(candidate)))
