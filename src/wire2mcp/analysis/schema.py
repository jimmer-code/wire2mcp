from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from wire2mcp.ir import SchemaNode, WireField

_ENUM_RE = re.compile(r"^[A-Za-z][A-Za-z_-]*$")
_SENSITIVE_FIELD_TOKENS = {
    "pass",
    "pwd",
    "pin",
    "passcode",
    "passphrase",
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "auth",
    "authorization",
    "credential",
    "credentials",
    "session",
    "sessionid",
    "sess",
    "sid",
    "jwt",
    "bearer",
    "cookie",
}
_NON_SECRET_KEY_QUALIFIERS = {
    "client",
    "idempotency",
    "public",
    "cache",
    "partition",
    "sort",
    "map",
    "primary",
    "foreign",
    "dedup",
    "dedupe",
    "routing",
    "group",
    "id",
}


def _is_sensitive_field_name(name: str) -> bool:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    tokens = [token for token in re.split(r"[^a-z0-9]+", spaced.lower()) if token]
    if not tokens:
        return False
    if any(token in _SENSITIVE_FIELD_TOKENS for token in tokens):
        return True
    if tokens[-1] == "key" and not (set(tokens) & _NON_SECRET_KEY_QUALIFIERS):
        return True
    return name.lower().endswith(("-api-key", "_api_key", "-apikey"))


def _strip_enum_values(schema: SchemaNode) -> SchemaNode:
    return replace(
        schema,
        enum=(),
        items=(
            _strip_enum_values(schema.items)
            if schema.items is not None
            else None
        ),
        properties={
            key: _strip_enum_values(value)
            for key, value in schema.properties.items()
        },
        union_types=tuple(
            _strip_enum_values(value) for value in schema.union_types
        ),
    )


def _kind_of(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (bytes, bytearray)):
        return "bytes"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, (list, tuple)):
        return "array"
    return "any"


def _unique_examples(values: Sequence[Any], limit: int = 5) -> tuple[Any, ...]:
    seen: list[Any] = []
    for value in values:
        if value not in seen:
            seen.append(value)
        if len(seen) >= limit:
            break
    return tuple(seen)


def _infer_string_schema(
    values: Sequence[str], nullable: bool
) -> SchemaNode:
    distinct = sorted(set(values))
    enum: tuple[Any, ...] = ()
    if (
        2 <= len(distinct) <= 8
        and all(len(value) <= 24 and _ENUM_RE.match(value) for value in distinct)
    ):
        enum = tuple(distinct)
    return SchemaNode(
        kind="string",
        enum=enum,
        nullable=nullable,
        examples=_unique_examples(distinct if len(distinct) > 5 else list(values)),
    )


def _infer_homogeneous(
    kind: str, values: Sequence[Any], nullable: bool
) -> SchemaNode:
    if kind == "object":
        dicts = [value for value in values if isinstance(value, dict)]
        all_keys = sorted({str(key) for item in dicts for key in item})
        required = tuple(
            key for key in all_keys if all(key in item for item in dicts)
        )
        properties: dict[str, SchemaNode] = {}
        for key in all_keys:
            property_schema = infer_schema_from_values(
                [item[key] for item in dicts if key in item]
            )
            if _is_sensitive_field_name(key):
                property_schema = _strip_enum_values(property_schema)
            properties[key] = property_schema
        return SchemaNode(
            kind="object",
            properties=properties,
            required=required,
            nullable=nullable,
        )

    if kind == "array":
        items: list[Any] = []
        for value in values:
            if isinstance(value, (list, tuple)):
                items.extend(value)
        item_schema = infer_schema_from_values(items) if items else None
        return SchemaNode(kind="array", items=item_schema, nullable=nullable)

    if kind == "string":
        strings = [value for value in values if isinstance(value, str)]
        return _infer_string_schema(strings, nullable)

    if kind == "boolean":
        bools = [value for value in values if isinstance(value, bool)]
        return SchemaNode(
            kind="boolean",
            nullable=nullable,
            examples=_unique_examples(bools),
        )

    if kind == "integer":
        ints = [value for value in values if isinstance(value, int) and not isinstance(value, bool)]
        return SchemaNode(
            kind="integer",
            nullable=nullable,
            examples=_unique_examples(ints),
        )

    if kind == "number":
        numbers = [
            value for value in values if isinstance(value, (int, float)) and not isinstance(value, bool)
        ]
        return SchemaNode(
            kind="number",
            nullable=nullable,
            examples=_unique_examples(numbers),
        )

    if kind == "bytes":
        return SchemaNode(kind="bytes", nullable=nullable)

    return SchemaNode(kind="any", nullable=nullable)


def infer_schema_from_values(values: Sequence[Any]) -> SchemaNode:
    """Infer a multi-sample structural schema with optional/nullable/enum/union support."""

    samples = list(values)
    if not samples:
        return SchemaNode(kind="any")

    non_null = [value for value in samples if value is not None]
    has_null = len(non_null) != len(samples)
    if not non_null:
        return SchemaNode(kind="null", nullable=True, examples=(None,))

    raw_kinds = {_kind_of(value) for value in non_null}
    normalized = set(raw_kinds)
    if "integer" in raw_kinds and "number" in raw_kinds:
        normalized.discard("integer")
        normalized.add("number")

    if len(normalized) == 1:
        kind = next(iter(normalized))
        return _infer_homogeneous(kind, non_null, has_null)

    union_types: list[SchemaNode] = []
    for kind in sorted(normalized):
        if kind == "number":
            subset = [
                value
                for value in non_null
                if isinstance(value, (int, float)) and not isinstance(value, bool)
            ]
        else:
            subset = [value for value in non_null if _kind_of(value) == kind]
        union_types.append(_infer_homogeneous(kind, subset, False))
    return SchemaNode(
        kind="union",
        union_types=tuple(union_types),
        nullable=has_null,
        examples=_unique_examples(non_null),
    )


def _printable_text(text: str) -> bool:
    return all(char.isprintable() or char in "\r\n\t" for char in text)


def _wire_notes(fields: Sequence[WireField], repeated: bool) -> tuple[str, ...]:
    keys: set[str] = set()
    for field in fields:
        keys.update(str(key) for key in field.interpretations)
    notes = tuple(sorted(keys))
    if repeated:
        notes = notes + ("repeated",)
    return notes


def _float_plausible(value: Any) -> bool:
    if not isinstance(value, float):
        return False
    if not math.isfinite(value):
        return False
    magnitude = abs(value)
    return magnitude == 0.0 or 1e-12 <= magnitude < 1e12


def _single_wire_schema(field: WireField) -> SchemaNode:
    if field.wire_type == 2:
        text = field.interpretations.get("string")
        if isinstance(text, str) and _printable_text(text):
            return SchemaNode(kind="string", examples=(text,))
        if field.children:
            child = infer_protobuf_schema((field.children,))
            return SchemaNode(
                kind="object",
                properties=child.properties,
                required=child.required,
            )
        return SchemaNode(kind="bytes")
    if field.wire_type == 0:
        return SchemaNode(kind="integer", examples=(int(field.raw_value),))
    if field.wire_type == 1:
        double_value = field.interpretations.get("double")
        if _float_plausible(double_value):
            return SchemaNode(kind="number", examples=(double_value,))
        return SchemaNode(kind="integer", examples=(int(field.raw_value),))
    if field.wire_type == 5:
        float_value = field.interpretations.get("float")
        if _float_plausible(float_value):
            return SchemaNode(kind="number", examples=(float_value,))
        return SchemaNode(kind="integer", examples=(int(field.raw_value),))
    return SchemaNode(kind="any")


def _wire_occurrence_schema(
    number: int, per_sample: list[list[WireField]]
) -> SchemaNode:
    all_occurrences = [
        occurrence for sample_occurrences in per_sample for occurrence in sample_occurrences
    ]
    repeated = any(len(sample_occurrences) > 1 for sample_occurrences in per_sample)
    notes = _wire_notes(all_occurrences, repeated)
    first = all_occurrences[0]
    if repeated:
        child_samples = [
            occurrence.children
            for occurrence in all_occurrences
            if occurrence.children is not None
        ]
        if child_samples:
            item_schema = infer_protobuf_schema(child_samples)
        else:
            item_schema = _single_wire_schema(first)
        return SchemaNode(
            kind="array",
            items=item_schema,
            wire_field_number=number,
            wire_type=first.wire_type,
            ambiguity_notes=notes,
        )
    base = _single_wire_schema(first)
    return SchemaNode(
        kind=base.kind,
        properties=base.properties,
        required=base.required,
        items=base.items,
        enum=base.enum,
        nullable=base.nullable,
        examples=base.examples,
        wire_field_number=number,
        wire_type=first.wire_type,
        ambiguity_notes=notes,
        union_types=base.union_types,
    )


def infer_protobuf_schema(samples: Sequence[tuple[WireField, ...]]) -> SchemaNode:
    """Infer recursive schema-less Protobuf schema keyed by `field_<number>`."""

    tuples = [tuple(sample) for sample in samples if sample]
    if not tuples:
        return SchemaNode(kind="object")

    by_number: dict[int, list[list[WireField]]] = {}
    for sample in tuples:
        local: dict[int, list[WireField]] = {}
        for field in sample:
            local.setdefault(field.field_number, []).append(field)
        for number, occurrences in local.items():
            by_number.setdefault(number, []).append(occurrences)

    properties: dict[str, SchemaNode] = {}
    required: list[str] = []
    for number in sorted(by_number):
        key = f"field_{number}"
        per_sample = by_number[number]
        properties[key] = _wire_occurrence_schema(number, per_sample)
        if all(any(field.field_number == number for field in sample) for sample in tuples):
            required.append(key)

    return SchemaNode(kind="object", properties=properties, required=tuple(required))


class _ProjectionNode:
    __slots__ = ("terminal", "children")

    def __init__(self) -> None:
        self.terminal = False
        self.children: dict[str, tuple[bool, _ProjectionNode]] = {}


def _parse_projection_path(path: str) -> list[tuple[str, bool]]:
    tokens: list[tuple[str, bool]] = []
    for part in path.split("."):
        if not part:
            continue
        is_list = False
        key = part
        while key.endswith("[]"):
            is_list = True
            key = key[:-2]
        if key:
            tokens.append((key, is_list))
    return tokens


def _apply_projection(node: _ProjectionNode, value: Any) -> Any:
    if node.terminal:
        return value
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, (is_list, child) in node.children.items():
            if key not in value:
                continue
            field_value = value[key]
            if child.terminal:
                out[key] = field_value
            elif is_list and isinstance(field_value, list):
                out[key] = [_apply_projection(child, item) for item in field_value]
            else:
                out[key] = _apply_projection(child, field_value)
        return out
    if isinstance(value, list):
        return [_apply_projection(node, item) for item in value]
    return value


def project_response(data: Any, fields: Sequence[str]) -> Any:
    """Trim response JSON to requested dot-path fields such as `items[].sku`."""

    if not fields:
        return data
    root = _ProjectionNode()
    for field in fields:
        tokens = _parse_projection_path(field)
        node = root
        for index, (key, is_list) in enumerate(tokens):
            existing = node.children.get(key)
            if existing is None:
                child = _ProjectionNode()
                node.children[key] = (is_list, child)
            else:
                existing_list, child = existing
                node.children[key] = (existing_list or is_list, child)
            node = child
            if index == len(tokens) - 1:
                node.terminal = True
    return _apply_projection(root, data)


__all__ = [
    "infer_protobuf_schema",
    "infer_schema_from_values",
    "project_response",
]
