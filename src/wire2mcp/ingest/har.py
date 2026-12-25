from __future__ import annotations

import base64
import json
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from wire2mcp.codecs import decode_body
from wire2mcp.ingest._util import (
    decompress_if_needed,
    header_value,
    pairs_from_any,
    parse_cookie_header,
    split_pseudo_headers,
)
from wire2mcp.ir import CanonicalFlow, CanonicalRequest, CanonicalResponse

_BINARY_HINTS = (
    "protobuf",
    "grpc",
    "octet-stream",
    "image/",
    "audio/",
    "video/",
    "pdf",
    "zip",
    "font/",
)


def _parse_started_at(value: Any) -> float:
    if not isinstance(value, str) or not value:
        return 0.0
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _is_binary_mime(mime: str) -> bool:
    lowered = mime.lower()
    return any(hint in lowered for hint in _BINARY_HINTS)


def _decode_post_text(text: str, mime: str, content_type: str) -> bytes:
    if not text:
        return b""
    combined = f"{mime} {content_type}".lower()
    if _is_binary_mime(combined):
        try:
            return text.encode("latin-1")
        except UnicodeEncodeError:
            pass
    return text.encode("utf-8")


def _request_body(req: dict[str, Any], content_type: str) -> bytes:
    post_data = req.get("postData") or {}
    if not isinstance(post_data, dict):
        return b""
    mime = str(post_data.get("mimeType") or "")
    text_value = post_data.get("text")
    if isinstance(text_value, str):
        if post_data.get("encoding") == "base64":
            try:
                return base64.b64decode(text_value)
            except ValueError:
                return text_value.encode("latin-1", errors="replace")
        return _decode_post_text(text_value, mime, content_type)
    params = post_data.get("params")
    if isinstance(params, list) and params:
        pairs = pairs_from_any(params)
        from urllib.parse import urlencode

        return urlencode(pairs).encode("utf-8")
    return b""


def _response_body(resp: dict[str, Any], content_encoding: str | None) -> bytes:
    content = resp.get("content") or {}
    if not isinstance(content, dict):
        return b""
    text_value = content.get("text")
    if not isinstance(text_value, str) or not text_value:
        raw = b""
    elif content.get("encoding") == "base64":
        try:
            raw = base64.b64decode(text_value)
        except ValueError:
            raw = b""
    else:
        mime = str(content.get("mimeType") or "")
        raw = _decode_post_text(text_value, mime, "")
    return decompress_if_needed(raw, content_encoding)


def _flow_id(entry: dict[str, Any], index: int) -> str:
    raw_id = entry.get("_id")
    if isinstance(raw_id, str) and raw_id:
        return raw_id
    return f"har-{index}"


def _load_entry(entry: dict[str, Any], index: int) -> CanonicalFlow:
    req = entry.get("request") or {}
    resp = entry.get("response") or {}

    url = str(req.get("url") or "")
    parts = urlsplit(url)
    scheme = parts.scheme or "http"
    host = parts.hostname or ""
    port = parts.port
    if port is None:
        port = 443 if scheme == "https" else 80
    path = parts.path or "/"
    query = tuple(parse_qsl(parts.query, keep_blank_values=True))

    raw_headers = pairs_from_any(req.get("headers"))
    pseudo_headers, headers = split_pseudo_headers(raw_headers)
    http_version = str(req.get("httpVersion") or "HTTP/1.1")

    har_cookies = pairs_from_any(req.get("cookies"))
    cookies = (
        har_cookies
        if har_cookies
        else parse_cookie_header(header_value(headers, "cookie") or "")
    )
    content_type = header_value(headers, "content-type")
    post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
    if not content_type and isinstance(post_data, dict):
        content_type = str(post_data.get("mimeType") or "")
    req_content_type = content_type or ""
    req_raw = _request_body(req, req_content_type)
    req_body = decode_body(req_raw, req_content_type, is_request=True)

    request = CanonicalRequest(
        method=str(req.get("method") or "GET").upper(),
        url=url,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        query=query,
        http_version=http_version,
        pseudo_headers=pseudo_headers,
        headers=headers,
        cookies=cookies,
        body=req_body,
    )

    response: CanonicalResponse | None = None
    if resp:
        resp_headers = pairs_from_any(resp.get("headers"))
        resp_pseudo, resp_headers = split_pseudo_headers(resp_headers)
        _ = resp_pseudo
        content_encoding = header_value(resp_headers, "content-encoding")
        content_value = resp.get("content")
        content: dict[str, Any] = content_value if isinstance(content_value, dict) else {}
        resp_content_type = (
            header_value(resp_headers, "content-type")
            or str(content.get("mimeType") or "")
        )
        resp_raw = _response_body(resp, content_encoding)
        resp_body = decode_body(resp_raw, resp_content_type, is_request=False)
        trailers = pairs_from_any(resp.get("trailers"))
        response = CanonicalResponse(
            status_code=int(resp.get("status") or 0),
            reason=str(resp.get("statusText") or ""),
            http_version=str(resp.get("httpVersion") or "HTTP/1.1"),
            headers=resp_headers,
            trailers=trailers,
            body=resp_body,
            content_encoding=content_encoding,
        )

    return CanonicalFlow(
        flow_id=_flow_id(entry, index),
        source="har",
        started_at=_parse_started_at(entry.get("startedDateTime")),
        duration_ms=float(entry.get("time") or 0.0),
        request=request,
        response=response,
    )


def load_har(path: Path) -> list[CanonicalFlow]:
    """Load a HAR 1.2 archive into canonical lossless flows."""

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = ((data.get("log") or {}).get("entries")) or []
    return [_load_entry(entry, index) for index, entry in enumerate(entries)]
