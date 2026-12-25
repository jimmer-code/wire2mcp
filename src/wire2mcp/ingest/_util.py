from __future__ import annotations

import gzip
import zlib
from typing import Any


def parse_cookie_header(header: str) -> tuple[tuple[str, str], ...]:
    cookies: list[tuple[str, str]] = []
    for part in header.split(";"):
        item = part.strip()
        if not item or "=" not in item:
            continue
        name, value = item.split("=", 1)
        name = name.strip()
        if not name:
            continue
        cookies.append((name, value.strip()))
    return tuple(cookies)


def header_value(headers: tuple[tuple[str, str], ...], name: str) -> str | None:
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value
    return None


def decompress_if_needed(raw: bytes, content_encoding: str | None) -> bytes:
    if not raw or not content_encoding:
        return raw
    encodings = [part.strip().lower() for part in content_encoding.split(",") if part.strip()]
    for encoding in reversed(encodings):
        if encoding in ("gzip", "x-gzip"):
            if raw[:2] == b"\x1f\x8b":
                try:
                    raw = gzip.decompress(raw)
                except (OSError, EOFError):
                    return raw
        elif encoding == "deflate":
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                try:
                    raw = zlib.decompress(raw, -zlib.MAX_WBITS)
                except zlib.error:
                    return raw
        else:
            return raw
    return raw


def pairs_from_any(value: Any) -> tuple[tuple[str, str], ...]:
    """Normalize [[k, v], ...] / [{"name","value"}, ...] / dict into string pairs."""

    if value is None:
        return ()
    if isinstance(value, dict):
        return tuple((str(k), str(v)) for k, v in value.items())
    out: list[tuple[str, str]] = []
    if isinstance(value, list | tuple):
        for item in value:
            if isinstance(item, dict):
                if "name" in item:
                    out.append((str(item.get("name", "")), str(item.get("value", ""))))
            elif isinstance(item, list | tuple) and len(item) >= 2:
                out.append((str(item[0]), str(item[1])))
    return tuple(out)


def split_pseudo_headers(
    headers: tuple[tuple[str, str], ...],
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, str], ...]]:
    pseudo: list[tuple[str, str]] = []
    normal: list[tuple[str, str]] = []
    for key, value in headers:
        if key.startswith(":"):
            pseudo.append((key, value))
        else:
            normal.append((key, value))
    return tuple(pseudo), tuple(normal)
