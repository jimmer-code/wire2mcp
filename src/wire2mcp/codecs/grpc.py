from __future__ import annotations

import base64
import binascii
import gzip
import struct
import zlib
from collections.abc import Sequence

from wire2mcp.codecs.protobuf import decode_protobuf, encode_protobuf
from wire2mcp.ir import GrpcFrame, WireField


def _is_text_content_type(content_type: str) -> bool:
    return "grpc-web-text" in content_type.lower()


def _decode_base64_text(raw: bytes) -> bytes:
    compact = b"".join(raw.split())
    if not compact:
        return b""
    segments: list[bytes] = []
    start = 0
    index = 0
    while index < len(compact):
        if compact[index : index + 1] != b"=":
            index += 1
            continue
        end = index
        while end < len(compact) and compact[end : end + 1] == b"=":
            end += 1
        segments.append(compact[start:end])
        start = end
        index = end
    if start < len(compact):
        segments.append(compact[start:])
    out = bytearray()
    try:
        for segment in segments:
            padding = (-len(segment)) % 4
            out.extend(base64.b64decode(segment + b"=" * padding, validate=False))
    except (ValueError, binascii.Error):
        return raw
    return bytes(out)


def _parse_trailers(payload: bytes) -> dict[str, str]:
    trailers: dict[str, str] = {}
    text = payload.decode("utf-8", errors="replace")
    for line in text.replace("\r\n", "\n").split("\n"):
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key:
            trailers[key] = value.strip()
    return trailers


def decode_grpc_body(
    raw: bytes,
    content_type: str,
    grpc_encoding: str | None = None,
) -> tuple[GrpcFrame, ...]:
    """Decode gRPC / gRPC-Web / gRPC-Web-Text 5-byte length-prefixed frames."""

    if not raw:
        return ()
    data = _decode_base64_text(raw) if _is_text_content_type(content_type) else raw
    encoding = (grpc_encoding or "").strip().lower()
    frames: list[GrpcFrame] = []
    pos = 0
    while pos < len(data):
        if pos + 5 > len(data):
            raise ValueError("Truncated gRPC frame header")
        flags = data[pos]
        length = struct.unpack(">I", data[pos + 1 : pos + 5])[0]
        start = pos + 5
        end = start + length
        if end > len(data):
            raise ValueError("Truncated gRPC frame payload")
        frame_payload = data[start:end]
        pos = end

        compressed = bool(flags & 0x01)
        is_trailer = bool(flags & 0x80)
        if is_trailer:
            frames.append(
                GrpcFrame(
                    flags=flags,
                    compressed=False,
                    is_trailer=True,
                    payload=frame_payload,
                    trailers=_parse_trailers(frame_payload),
                    protobuf_fields=(),
                )
            )
            continue

        decoded_payload = frame_payload
        decompression_failed = False
        if compressed and frame_payload:
            if encoding in ("", "gzip", "x-gzip"):
                try:
                    decoded_payload = gzip.decompress(frame_payload)
                except (OSError, EOFError, zlib.error):
                    decoded_payload = frame_payload
                    decompression_failed = True
            else:
                decompression_failed = True
        protobuf_fields: tuple[WireField, ...] = ()
        if not decompression_failed:
            try:
                protobuf_fields = decode_protobuf(decoded_payload)
            except ValueError:
                protobuf_fields = ()
        frames.append(
            GrpcFrame(
                flags=flags,
                compressed=compressed,
                is_trailer=False,
                payload=decoded_payload,
                trailers={},
                protobuf_fields=protobuf_fields,
            )
        )
    return tuple(frames)


def encode_grpc_body(frames: Sequence[GrpcFrame], content_type: str) -> bytes:
    """Encode GrpcFrame records into gRPC / gRPC-Web / gRPC-Web-Text bytes."""

    out = bytearray()
    for frame in frames:
        is_trailer = frame.is_trailer or bool(frame.flags & 0x80)
        flags = frame.flags
        if is_trailer:
            flags |= 0x80
            payload = frame.payload
            normalized_trailers = {k.lower(): v for k, v in frame.trailers.items()}
            if normalized_trailers and (
                not payload or _parse_trailers(payload) != normalized_trailers
            ):
                payload = (
                    "\r\n".join(f"{k}: {v}" for k, v in frame.trailers.items()) + "\r\n"
                ).encode("utf-8")
            flags &= ~0x01
        else:
            payload = encode_protobuf(frame.protobuf_fields) if frame.protobuf_fields else frame.payload
            if frame.compressed:
                flags |= 0x01
                payload = gzip.compress(payload, mtime=0)
            else:
                flags &= ~0x01
        out.extend(struct.pack("!BI", flags, len(payload)))
        out.extend(payload)
    encoded = bytes(out)
    if _is_text_content_type(content_type):
        return base64.b64encode(encoded)
    return encoded
