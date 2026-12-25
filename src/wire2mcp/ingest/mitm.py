from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from wire2mcp.codecs import decode_body
from wire2mcp.ingest._util import (
    decompress_if_needed,
    header_value,
    parse_cookie_header,
)
from wire2mcp.ir import CanonicalFlow, CanonicalRequest, CanonicalResponse


class _TnetstringParser:
    """Minimal zero-dependency parser for mitmproxy's tnetstring flow format."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def eof(self) -> bool:
        return self.pos >= len(self.data)

    def parse(self) -> Any:
        colon = self.data.find(b":", self.pos)
        if colon == -1:
            raise ValueError("Malformed tnetstring: missing length delimiter")
        raw_len = self.data[self.pos : colon]
        if not raw_len.isdigit():
            raise ValueError("Malformed tnetstring: invalid length")
        length = int(raw_len)
        start = colon + 1
        end = start + length
        if end >= len(self.data):
            raise ValueError("Malformed tnetstring: truncated payload")
        type_byte = self.data[end : end + 1]
        payload = self.data[start:end]
        self.pos = end + 1

        if type_byte == b",":
            return payload
        if type_byte == b";":
            return payload.decode("utf-8", errors="replace")
        if type_byte == b"#":
            return int(payload)
        if type_byte == b"^":
            return float(payload)
        if type_byte == b"!":
            return payload == b"true"
        if type_byte == b"~":
            return None
        if type_byte == b"}":
            return self._parse_container(payload, is_dict=True)
        if type_byte == b"]":
            return self._parse_container(payload, is_dict=False)
        raise ValueError(f"Unsupported tnetstring type {type_byte!r}")

    def _parse_container(self, payload: bytes, is_dict: bool) -> Any:
        nested = _TnetstringParser(payload)
        if is_dict:
            result: dict[Any, Any] = {}
            while not nested.eof():
                key = nested.parse()
                value = nested.parse()
                result[key] = value
            return result
        items: list[Any] = []
        while not nested.eof():
            items.append(nested.parse())
        return items


def _parse_mitm_records(data: bytes) -> list[dict[str, Any]]:
    parser = _TnetstringParser(data)
    records: list[dict[str, Any]] = []
    while not parser.eof():
        record = parser.parse()
        if isinstance(record, dict):
            records.append(record)
    return records


def _as_text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, bytes):
        return value.decode("latin-1", errors="replace")
    return str(value)


def _header_pairs(value: Any) -> tuple[tuple[str, str], ...]:
    out: list[tuple[str, str]] = []
    if not isinstance(value, list):
        return ()
    for item in value:
        if isinstance(item, list | tuple) and len(item) >= 2:
            out.append((_as_text(item[0]), _as_text(item[1])))
    return tuple(out)


def _decompress_mitm(raw: bytes, content_encoding: str | None) -> bytes:
    return decompress_if_needed(raw, content_encoding)


def _default_port(scheme: str, port: int | None) -> int:
    if port is not None:
        return port
    return 443 if scheme == "https" else 80


def _netloc(scheme: str, host: str, port: int, authority: str) -> str:
    if authority:
        return authority
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return host
    return f"{host}:{port}"


def _build_pseudo_headers(
    existing: tuple[tuple[str, str], ...],
    http_version: str,
    method: str,
    scheme: str,
    authority: str,
    path: str,
    method_header: str,
) -> tuple[tuple[str, str], ...]:
    pseudo = list(existing)
    existing_names = {key for key, _ in pseudo}
    if http_version.upper().startswith("HTTP/2"):
        for name, value in (
            (":method", method),
            (":scheme", scheme),
            (":authority", authority),
            (":path", path),
        ):
            if name not in existing_names:
                pseudo.append((name, value))
    _ = method_header
    return tuple(pseudo)


def _load_record(record: dict[str, Any], index: int) -> CanonicalFlow | None:
    flow_type = _as_text(record.get("type"), "http")
    if flow_type and flow_type != "http":
        return None
    req = record.get("request")
    if not isinstance(req, dict):
        return None
    resp = record.get("response")

    method = _as_text(req.get("method"), "GET").upper()
    scheme = _as_text(req.get("scheme"), "http") or "http"
    host = _as_text(req.get("host"), "")
    port = _default_port(scheme, req.get("port") if isinstance(req.get("port"), int) else None)
    authority = _as_text(req.get("authority"), "")
    raw_path = _as_text(req.get("path"), "/") or "/"
    split_path = urlsplit(raw_path)
    path = split_path.path or "/"
    query = tuple(parse_qsl(split_path.query, keep_blank_values=True))
    netloc = _netloc(scheme, host, port, authority)
    url = f"{scheme}://{netloc}{raw_path}"
    http_version = _as_text(req.get("http_version"), "HTTP/1.1") or "HTTP/1.1"

    raw_headers = _header_pairs(req.get("headers"))
    existing_pseudo = tuple((k, v) for k, v in raw_headers if k.startswith(":"))
    headers = tuple((k, v) for k, v in raw_headers if not k.startswith(":"))
    pseudo_headers = _build_pseudo_headers(
        existing_pseudo,
        http_version,
        method,
        scheme,
        authority or netloc,
        raw_path,
        method,
    )

    cookies = parse_cookie_header(header_value(headers, "cookie") or "")
    req_content_type = header_value(headers, "content-type") or ""
    req_encoding = header_value(headers, "content-encoding")
    raw_req_content = req.get("content")
    req_raw = raw_req_content if isinstance(raw_req_content, bytes) else b""
    req_raw = _decompress_mitm(req_raw, req_encoding)
    req_body = decode_body(req_raw, req_content_type, is_request=True)
    request = CanonicalRequest(
        method=method,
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
    if isinstance(resp, dict):
        resp_headers = _header_pairs(resp.get("headers"))
        resp_content_encoding = header_value(resp_headers, "content-encoding")
        resp_content_type = header_value(resp_headers, "content-type") or ""
        raw_resp_content = resp.get("content")
        resp_raw = raw_resp_content if isinstance(raw_resp_content, bytes) else b""
        resp_raw = _decompress_mitm(resp_raw, resp_content_encoding)
        resp_body = decode_body(resp_raw, resp_content_type, is_request=False)
        trailers = _header_pairs(resp.get("trailers"))
        response = CanonicalResponse(
            status_code=int(resp.get("status_code") or 0),
            reason=_as_text(resp.get("reason"), ""),
            http_version=_as_text(resp.get("http_version"), "HTTP/1.1") or "HTTP/1.1",
            headers=resp_headers,
            trailers=trailers,
            body=resp_body,
            content_encoding=resp_content_encoding,
        )

    started_at = float(record.get("timestamp_created") or 0.0)
    req_start = req.get("timestamp_start")
    req_end = req.get("timestamp_end")
    resp_start = resp.get("timestamp_start") if isinstance(resp, dict) else None
    resp_end = resp.get("timestamp_end") if isinstance(resp, dict) else None
    duration_ms = 0.0
    if isinstance(req_start, int | float):
        if not started_at:
            started_at = float(req_start)
        end_ref = resp_end if isinstance(resp_end, int | float) else req_end
        if isinstance(end_ref, int | float):
            duration_ms = max(0.0, (float(end_ref) - float(req_start)) * 1000.0)
    _ = resp_start

    raw_id = record.get("id")
    flow_id = raw_id if isinstance(raw_id, str) and raw_id else f"mitm-{index}"

    return CanonicalFlow(
        flow_id=flow_id,
        source="mitm",
        started_at=started_at,
        duration_ms=duration_ms,
        request=request,
        response=response,
    )


def load_mitm(path: Path) -> list[CanonicalFlow]:
    """Load mitmproxy `.mitm` flow dump (tnetstring format, version 21+) into flows."""

    data = Path(path).read_bytes()
    records = _parse_mitm_records(data)
    flows: list[CanonicalFlow] = []
    for index, record in enumerate(records):
        flow = _load_record(record, index)
        if flow is not None:
            flows.append(flow)
    return flows
