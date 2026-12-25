from __future__ import annotations

import base64
import math
import struct
from collections.abc import Mapping, Sequence
from typing import Any

from wire2mcp.ir import WireField

_MAX_VARINT_BYTES = 10
_UINT64_MASK = (1 << 64) - 1


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(_MAX_VARINT_BYTES):
        if pos >= len(buf):
            raise ValueError("Truncated varint")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
    raise ValueError("Varint exceeds 10 bytes")


def _encode_varint(value: int) -> bytes:
    if value < 0:
        value &= _UINT64_MASK
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _zigzag_decode(value: int) -> int:
    return (value >> 1) ^ -(value & 1)


def _signed(value: int, bits: int) -> int:
    mask = (1 << bits) - 1
    value &= mask
    sign = 1 << (bits - 1)
    return value - (1 << bits) if value & sign else value


def _decode_packed_varints(payload: bytes) -> list[int] | None:
    if not payload:
        return None
    values: list[int] = []
    pos = 0
    try:
        while pos < len(payload):
            value, pos = _read_varint(payload, pos)
            values.append(value)
    except ValueError:
        return None
    return values


def _decode_children(payload: bytes, depth: int) -> tuple[WireField, ...] | None:
    if depth <= 0:
        return None
    try:
        return _decode_protobuf(payload, depth - 1)
    except (ValueError, struct.error):
        return None


def _decode_utf8(payload: bytes) -> str | None:
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _decode_protobuf(buf: bytes, depth: int) -> tuple[WireField, ...]:
    fields: list[WireField] = []
    pos = 0
    while pos < len(buf):
        key, pos = _read_varint(buf, pos)
        field_number = key >> 3
        wire_type = key & 0x07
        if field_number <= 0:
            raise ValueError(f"Invalid protobuf field number {field_number}")

        if wire_type == 0:
            raw_value, pos = _read_varint(buf, pos)
            interpretations: dict[str, Any] = {
                "uint64": raw_value,
                "int64": _signed(raw_value, 64),
                "sint64_zigzag": _zigzag_decode(raw_value),
                "bool": raw_value != 0,
            }
            fields.append(
                WireField(
                    field_number=field_number,
                    wire_type=wire_type,
                    raw_value=raw_value,
                    interpretations=interpretations,
                    children=None,
                    ambiguous=len(interpretations) > 1,
                )
            )
        elif wire_type == 1:
            if pos + 8 > len(buf):
                raise ValueError("Truncated fixed64 field")
            raw_value = int.from_bytes(buf[pos : pos + 8], "little", signed=False)
            pos += 8
            double_value = struct.unpack("<d", buf[pos - 8 : pos])[0]
            interpretations = {
                "fixed64": raw_value,
                "sfixed64": _signed(raw_value, 64),
                "double": double_value,
            }
            fields.append(
                WireField(
                    field_number=field_number,
                    wire_type=wire_type,
                    raw_value=raw_value,
                    interpretations=interpretations,
                    children=None,
                    ambiguous=len(interpretations) > 1,
                )
            )
        elif wire_type == 2:
            length, pos = _read_varint(buf, pos)
            end = pos + length
            if end > len(buf):
                raise ValueError("Truncated length-delimited field")
            raw_value = buf[pos:end]
            pos = end
            interpretations = {
                "bytes_b64": base64.b64encode(raw_value).decode("ascii"),
            }
            text = _decode_utf8(raw_value)
            if text is not None:
                interpretations["string"] = text
            children = _decode_children(raw_value, depth)
            if children is not None:
                interpretations["submessage"] = wire_fields_to_dict(children)
            packed = _decode_packed_varints(raw_value)
            if packed is not None:
                interpretations["packed_varints_candidate"] = packed
            fields.append(
                WireField(
                    field_number=field_number,
                    wire_type=wire_type,
                    raw_value=raw_value,
                    interpretations=interpretations,
                    children=children,
                    ambiguous=len(interpretations) > 1,
                )
            )
        elif wire_type == 5:
            if pos + 4 > len(buf):
                raise ValueError("Truncated fixed32 field")
            raw_value = int.from_bytes(buf[pos : pos + 4], "little", signed=False)
            pos += 4
            float_value = struct.unpack("<f", buf[pos - 4 : pos])[0]
            interpretations = {
                "fixed32": raw_value,
                "sfixed32": _signed(raw_value, 32),
                "float": float_value,
            }
            fields.append(
                WireField(
                    field_number=field_number,
                    wire_type=wire_type,
                    raw_value=raw_value,
                    interpretations=interpretations,
                    children=None,
                    ambiguous=len(interpretations) > 1,
                )
            )
        else:
            raise ValueError(f"Unsupported protobuf wire type {wire_type}")
    return tuple(fields)


def decode_protobuf(buf: bytes, max_depth: int = 8) -> tuple[WireField, ...]:
    """Decode schema-less protobuf wire bytes losslessly into recursive WireField records."""

    return _decode_protobuf(buf, max(0, max_depth))


def encode_protobuf(fields: Sequence[WireField]) -> bytes:
    """Encode WireField records back to protobuf wire bytes."""

    out = bytearray()
    for field in fields:
        if field.field_number <= 0:
            raise ValueError(f"Invalid protobuf field number {field.field_number}")
        out.extend(_encode_varint((field.field_number << 3) | field.wire_type))
        if field.wire_type == 0:
            raw = int(field.raw_value)
            out.extend(_encode_varint(raw))
        elif field.wire_type == 1:
            raw = int(field.raw_value) & _UINT64_MASK
            out.extend(struct.pack("<Q", raw))
        elif field.wire_type == 2:
            payload = (
                field.raw_value
                if isinstance(field.raw_value, bytes)
                else str(field.raw_value).encode("utf-8")
            )
            out.extend(_encode_varint(len(payload)))
            out.extend(payload)
        elif field.wire_type == 5:
            raw = int(field.raw_value) & 0xFFFFFFFF
            out.extend(struct.pack("<I", raw))
        else:
            raise ValueError(f"Unsupported protobuf wire type {field.wire_type}")
    return bytes(out)


def _mutation_value(existing: WireField | None, value: int | bytes | str) -> WireField:
    if existing is not None:
        field_number = existing.field_number
        wire_type = existing.wire_type
    else:
        field_number = -1
        if isinstance(value, int):
            wire_type = 0
        elif isinstance(value, (bytes, str)):
            wire_type = 2
        else:
            raise TypeError(f"Unsupported mutation value type {type(value).__name__}")

    if wire_type == 0:
        raw: int | bytes = int(value)
    elif wire_type == 1:
        raw = int(value) & _UINT64_MASK
    elif wire_type == 5:
        raw = int(value) & 0xFFFFFFFF
    elif wire_type == 2:
        if isinstance(value, bytes):
            raw = value
        elif isinstance(value, str):
            raw = value.encode("utf-8")
        else:
            raw = int(value).to_bytes(8, "little", signed=False)
    else:
        raise ValueError(f"Unsupported protobuf wire type {wire_type}")

    return WireField(field_number=field_number, wire_type=wire_type, raw_value=raw)


def mutate_wire_fields(
    fields: Sequence[WireField],
    mutations: Mapping[int, int | bytes | str],
) -> tuple[WireField, ...]:
    """Update top-level field numbers, preserving untouched wire fields bit-for-bit."""

    if not mutations:
        return tuple(fields)
    first_by_number: dict[int, WireField] = {}
    for field in fields:
        first_by_number.setdefault(field.field_number, field)

    mutation_specs: dict[int, WireField] = {}
    for number, value in mutations.items():
        existing = first_by_number.get(number)
        if existing is None:
            probe = _mutation_value(None, value)
            mutation_specs[number] = WireField(
                field_number=number,
                wire_type=probe.wire_type,
                raw_value=probe.raw_value,
            )
        else:
            mutation_specs[number] = WireField(
                field_number=number,
                wire_type=existing.wire_type,
                raw_value=_mutation_value(existing, value).raw_value,
            )

    out: list[WireField] = []
    emitted: set[int] = set()
    for field in fields:
        number = field.field_number
        if number in mutation_specs:
            if number not in emitted:
                out.append(mutation_specs[number])
                emitted.add(number)
        else:
            out.append(field)
    for number in sorted(mutation_specs):
        if number in first_by_number:
            continue
        out.append(mutation_specs[number])
    return tuple(out)


def _float_is_plausible(value: float) -> bool:
    if not math.isfinite(value):
        return False
    magnitude = abs(value)
    return magnitude == 0.0 or 1e-12 <= magnitude < 1e12


def _best_value(field: WireField) -> Any:
    if field.wire_type == 0:
        raw = int(field.raw_value)
        if raw in (0, 1):
            return raw != 0
        signed = _signed(raw, 64)
        return signed
    if field.wire_type == 1:
        double_value = field.interpretations.get("double")
        if isinstance(double_value, float) and _float_is_plausible(double_value):
            return double_value
        return int(field.raw_value)
    if field.wire_type == 5:
        float_value = field.interpretations.get("float")
        if isinstance(float_value, float) and _float_is_plausible(float_value):
            return float_value
        return int(field.raw_value)
    if field.wire_type == 2:
        text = field.interpretations.get("string")
        if isinstance(text, str) and text.isprintable():
            return text
        if field.children is not None:
            return wire_fields_to_dict(field.children)
        packed = field.interpretations.get("packed_varints_candidate")
        if isinstance(packed, list):
            return packed
        return field.interpretations.get("bytes_b64", "")
    return field.raw_value


def wire_fields_to_dict(fields: Sequence[WireField]) -> dict[str, Any]:
    """Return a JSON-friendly view: best inferred value plus `_ambiguity` candidates."""

    out: dict[str, Any] = {}
    for field in fields:
        key = str(field.field_number)
        entry: dict[str, Any] = {
            "wire_type": field.wire_type,
            "value": _best_value(field),
        }
        if field.ambiguous:
            entry["_ambiguity"] = dict(field.interpretations)
        if key in out:
            existing = out[key]
            if isinstance(existing, list) and all(isinstance(item, dict) for item in existing):
                existing.append(entry)
            else:
                out[key] = [existing, entry]
        else:
            out[key] = entry
    return out
