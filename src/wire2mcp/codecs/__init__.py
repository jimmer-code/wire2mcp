from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qsl

from wire2mcp.codecs.graphql import parse_graphql_request
from wire2mcp.codecs.grpc import decode_grpc_body
from wire2mcp.codecs.protobuf import decode_protobuf
from wire2mcp.codecs.sse import parse_sse
from wire2mcp.ir import BodyPayload, GraphqlOperation, ProtocolKind

_JSON_MIMES = {
    "application/json",
    "application/graphql-response+json",
    "application/problem+json",
    "text/json",
}
_FORM_MIMES = {
    "application/x-www-form-urlencoded",
}
_TEXT_MIMES = {
    "application/javascript",
    "application/x-javascript",
    "application/xml",
    "application/xhtml+xml",
    "application/graphql",
    "application/sql",
}
_BINARY_PREFIXES = (
    "image/",
    "audio/",
    "video/",
    "font/",
)
_BINARY_MIMES = {
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/wasm",
    "application/x-gzip",
}


def _base_mime(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower()


def _is_json_mime(mime: str) -> bool:
    return mime in _JSON_MIMES or mime.endswith("+json")


def _try_decode_text(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _looks_like_text(raw: bytes) -> bool:
    text = _try_decode_text(raw)
    if text is None:
        return False
    for char in text:
        if char in "\r\n\t":
            continue
        if not char.isprintable():
            return False
    return True


def _decode_json(raw: bytes) -> tuple[bool, Any]:
    text = _try_decode_text(raw)
    if text is None:
        return False, None
    try:
        return True, json.loads(text)
    except ValueError:
        return False, None


def _decode_form(raw: bytes) -> tuple[tuple[str, str], ...]:
    text = raw.decode("utf-8", errors="replace")
    return tuple(parse_qsl(text, keep_blank_values=True))


def _decode_protobuf_safe(raw: bytes) -> tuple[Any, ...]:
    try:
        return decode_protobuf(raw)
    except ValueError:
        return ()


def decode_body(
    raw: bytes,
    content_type: str,
    is_request: bool = True,
    grpc_encoding: str | None = None,
) -> BodyPayload:
    """Decode an HTTP body according to its content type while keeping raw bytes intact."""

    _ = is_request
    mime = _base_mime(content_type)

    if not raw:
        return BodyPayload(raw=b"", content_type=content_type, protocol="empty", text="")

    protocol: ProtocolKind
    json_value: Any = None
    form_fields: tuple[tuple[str, str], ...] = ()
    graphql: GraphqlOperation | None = None
    sse_events: tuple[Any, ...] = ()
    protobuf_fields: tuple[Any, ...] = ()
    grpc_frames: tuple[Any, ...] = ()
    text: str | None = None

    if "grpc-web-text" in mime:
        protocol = "grpc-web-text"
        try:
            grpc_frames = decode_grpc_body(raw, content_type, grpc_encoding)
        except ValueError:
            grpc_frames = ()
    elif "grpc-web" in mime:
        protocol = "grpc-web"
        try:
            grpc_frames = decode_grpc_body(raw, content_type, grpc_encoding)
        except ValueError:
            grpc_frames = ()
    elif mime == "application/grpc" or mime.startswith("application/grpc+"):
        protocol = "grpc"
        try:
            grpc_frames = decode_grpc_body(raw, content_type, grpc_encoding)
        except ValueError:
            grpc_frames = ()
    elif "protobuf" in mime:
        protocol = "protobuf"
        protobuf_fields = _decode_protobuf_safe(raw)
    elif mime == "text/event-stream":
        protocol = "sse"
        sse_events = parse_sse(raw)
        text = raw.decode("utf-8", errors="replace")
    elif mime == "application/graphql":
        protocol = "graphql"
        text = raw.decode("utf-8", errors="replace")
        graphql = parse_graphql_request({"query": text})
    elif _is_json_mime(mime) or "json" in mime:
        ok, parsed = _decode_json(raw)
        if ok:
            text = _try_decode_text(raw)
            graphql = parse_graphql_request(parsed)
            json_value = parsed
            protocol = "graphql" if graphql is not None else "json"
        else:
            protocol = "text"
            text = raw.decode("utf-8", errors="replace")
    elif mime in _FORM_MIMES:
        protocol = "form"
        form_fields = _decode_form(raw)
        text = raw.decode("utf-8", errors="replace")
    elif (
        mime.startswith("text/")
        or mime in _TEXT_MIMES
        or mime.endswith("+xml")
    ):
        protocol = "text"
        text = raw.decode("utf-8", errors="replace")
    elif mime in _BINARY_MIMES or mime.startswith(_BINARY_PREFIXES):
        protocol = "binary"
    elif not mime:
        if _looks_like_text(raw):
            protocol = "text"
            text = raw.decode("utf-8")
        else:
            protocol = "binary"
    else:
        if _looks_like_text(raw):
            protocol = "text"
            text = raw.decode("utf-8")
        else:
            protocol = "binary"

    return BodyPayload(
        raw=raw,
        content_type=content_type,
        protocol=protocol,
        json_value=json_value,
        form_fields=form_fields,
        graphql=graphql,
        sse_events=tuple(sse_events),
        protobuf_fields=tuple(protobuf_fields),
        grpc_frames=tuple(grpc_frames),
        text=text,
    )


__all__ = [
    "decode_body",
    "parse_graphql_request",
    "parse_sse",
    "decode_grpc_body",
    "decode_protobuf",
]
