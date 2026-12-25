from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from wire2mcp.ir import BodyPayload, WireField

_PB_PREFIX_RE = re.compile(r"^pb\.(\d+)$")


def _path_join(prefix: str, key: str) -> str:
    if not prefix:
        return key
    if prefix.endswith("[]"):
        return f"{prefix}.{key}"
    return f"{prefix}.{key}"


def _scalar_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return type(left) is type(right) and left == right


def _diff_json(left: Any, right: Any, path: str, out: set[str]) -> None:
    if isinstance(left, dict) and isinstance(right, dict):
        for key in left:
            if key not in right:
                continue
            _diff_json(left[key], right[key], _path_join(path, str(key)), out)
        return
    if isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            return
        child_path = f"{path}[]" if path else "[]"
        for left_item, right_item in zip(left, right, strict=True):
            _diff_json(left_item, right_item, child_path, out)
        return
    if not _scalar_equal(left, right) and path:
        out.add(path)


def _field_blob(field: WireField) -> tuple[int, int, int | bytes]:
    raw = field.raw_value
    if isinstance(raw, bytes):
        return (field.field_number, field.wire_type, raw)
    return (field.field_number, field.wire_type, int(raw))


def _diff_pb_fields(
    baseline: Sequence[WireField], replay: Sequence[WireField], out: set[str]
) -> None:
    def grouped(fields: Sequence[WireField]) -> dict[int, list[tuple[int, int, int | bytes]]]:
        result: dict[int, list[tuple[int, int, int | bytes]]] = {}
        for field in fields:
            result.setdefault(field.field_number, []).append(_field_blob(field))
        return result

    left = grouped(baseline)
    right = grouped(replay)
    for number in set(left) & set(right):
        if left[number] != right[number]:
            out.add(f"pb.{number}")


def discover_volatile_paths(
    baseline: BodyPayload, replay: BodyPayload
) -> tuple[str, ...]:
    """Find JSON/SSE/Protobuf paths whose values differ across equivalent responses."""

    paths: set[str] = set()

    if baseline.sse_events or replay.sse_events:
        count = min(len(baseline.sse_events), len(replay.sse_events))
        for index in range(count):
            left_event = baseline.sse_events[index]
            right_event = replay.sse_events[index]
            if left_event.parsed_json is not None and right_event.parsed_json is not None:
                _diff_json(left_event.parsed_json, right_event.parsed_json, "events[]", paths)
        return tuple(sorted(paths))

    if baseline.grpc_frames or replay.grpc_frames:
        left_data = [frame for frame in baseline.grpc_frames if not frame.is_trailer]
        right_data = [frame for frame in replay.grpc_frames if not frame.is_trailer]
        for index in range(min(len(left_data), len(right_data))):
            _diff_pb_fields(
                left_data[index].protobuf_fields,
                right_data[index].protobuf_fields,
                paths,
            )
        return tuple(sorted(paths))

    if baseline.protobuf_fields or replay.protobuf_fields:
        _diff_pb_fields(baseline.protobuf_fields, replay.protobuf_fields, paths)
        return tuple(sorted(paths))

    if baseline.json_value is not None and replay.json_value is not None:
        _diff_json(baseline.json_value, replay.json_value, "", paths)
    return tuple(sorted(paths))


def _is_volatile(path: str, volatile: set[str]) -> bool:
    if path in volatile:
        return True
    return any(path.startswith(item + ".") or path.startswith(item + "[]") for item in volatile)


def _json_equivalent(
    left: Any, right: Any, volatile: set[str], path: str = ""
) -> bool:
    if path and _is_volatile(path, volatile):
        return True
    if isinstance(left, dict) and isinstance(right, dict):
        if set(left.keys()) != set(right.keys()):
            return False
        return all(
            _json_equivalent(left[key], right[key], volatile, _path_join(path, str(key)))
            for key in left
        )
    if isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            return False
        child_path = f"{path}[]" if path else "[]"
        return all(
            _json_equivalent(a, b, volatile, child_path)
            for a, b in zip(left, right, strict=True)
        )
    if isinstance(left, dict) or isinstance(right, dict):
        return False
    if isinstance(left, list) or isinstance(right, list):
        return False
    return _scalar_equal(left, right)


def _volatile_pb_numbers(volatile: set[str]) -> set[int]:
    numbers: set[int] = set()
    for path in volatile:
        match = _PB_PREFIX_RE.match(path)
        if match:
            numbers.add(int(match.group(1)))
    return numbers


def _pb_fields_equivalent(
    baseline: Sequence[WireField],
    replay: Sequence[WireField],
    volatile_numbers: set[int],
) -> bool:
    def grouped(fields: Sequence[WireField]) -> dict[int, list[tuple[int, int, int | bytes]]]:
        result: dict[int, list[tuple[int, int, int | bytes]]] = {}
        for field in fields:
            if field.field_number in volatile_numbers:
                continue
            result.setdefault(field.field_number, []).append(_field_blob(field))
        return result

    return grouped(baseline) == grouped(replay)


def _sse_equivalent(
    baseline: BodyPayload, replay: BodyPayload, volatile: set[str]
) -> bool:
    if len(baseline.sse_events) != len(replay.sse_events):
        return False
    for left_event, right_event in zip(
        baseline.sse_events, replay.sse_events, strict=True
    ):
        if left_event.event != right_event.event:
            return False
        if left_event.parsed_json is not None and right_event.parsed_json is not None:
            if not _json_equivalent(
                left_event.parsed_json, right_event.parsed_json, volatile, "events[]"
            ):
                return False
        elif left_event.data != right_event.data:
            return False
    return True


def _grpc_trailers(body: BodyPayload) -> dict[str, str]:
    trailers: dict[str, str] = {}
    for frame in body.grpc_frames:
        if frame.is_trailer:
            for key, value in frame.trailers.items():
                trailers[key.lower()] = value
    return trailers


def _grpc_equivalent(
    baseline: BodyPayload, replay: BodyPayload, volatile: set[str]
) -> bool:
    if _grpc_trailers(baseline) != _grpc_trailers(replay):
        return False
    left_data = [frame for frame in baseline.grpc_frames if not frame.is_trailer]
    right_data = [frame for frame in replay.grpc_frames if not frame.is_trailer]
    if len(left_data) != len(right_data):
        return False
    volatile_numbers = _volatile_pb_numbers(volatile)
    for left_frame, right_frame in zip(left_data, right_data, strict=True):
        if left_frame.protobuf_fields or right_frame.protobuf_fields:
            if not _pb_fields_equivalent(
                left_frame.protobuf_fields,
                right_frame.protobuf_fields,
                volatile_numbers,
            ):
                return False
        elif left_frame.payload != right_frame.payload:
            return False
    return True


def responses_equivalent(
    baseline_status: int,
    baseline_body: BodyPayload,
    replay_status: int,
    replay_body: BodyPayload,
    volatile_paths: Sequence[str],
) -> bool:
    """Compare status plus denoised business payload across JSON/SSE/Protobuf/gRPC/raw."""

    if baseline_status != replay_status:
        return False
    volatile = set(volatile_paths)

    if (
        baseline_body.protocol == "sse"
        or replay_body.protocol == "sse"
        or baseline_body.sse_events
        or replay_body.sse_events
    ):
        return _sse_equivalent(baseline_body, replay_body, volatile)

    if (
        baseline_body.protocol in ("grpc", "grpc-web", "grpc-web-text")
        or replay_body.protocol in ("grpc", "grpc-web", "grpc-web-text")
        or baseline_body.grpc_frames
        or replay_body.grpc_frames
    ):
        return _grpc_equivalent(baseline_body, replay_body, volatile)

    if (
        baseline_body.protocol == "protobuf"
        or replay_body.protocol == "protobuf"
        or baseline_body.protobuf_fields
        or replay_body.protobuf_fields
    ):
        return _pb_fields_equivalent(
            baseline_body.protobuf_fields,
            replay_body.protobuf_fields,
            _volatile_pb_numbers(volatile),
        )

    if (
        baseline_body.json_value is not None
        or replay_body.json_value is not None
        or baseline_body.protocol in ("json", "graphql")
        or replay_body.protocol in ("json", "graphql")
    ):
        if baseline_body.json_value is None or replay_body.json_value is None:
            return False
        return _json_equivalent(
            baseline_body.json_value, replay_body.json_value, volatile, ""
        )

    if baseline_body.text is not None or replay_body.text is not None:
        return baseline_body.text == replay_body.text
    return baseline_body.raw == replay_body.raw


__all__ = ["discover_volatile_paths", "responses_equivalent"]
