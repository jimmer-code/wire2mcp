"""Parse the literal subset of DevTools Copy as cURL. Never invoke a shell or read @files."""

from __future__ import annotations

import base64
import re
from collections.abc import Iterator
from dataclasses import replace
from urllib.parse import parse_qsl, quote_plus, urlsplit

from wire2mcp.codecs import decode_body
from wire2mcp.ingest._util import header_value, parse_cookie_header
from wire2mcp.ir import CanonicalFlow, CanonicalRequest

_TOKEN = re.compile(
    r"""(?P<space>[ \t]+)|(?P<newline>\r?\n)|(?P<continuation>\\\r?\n)"""
    r"""|(?P<ansi>\$'(?:[^'\\]|\\[\s\S])*')|(?P<single>'[^']*')"""
    r"""|(?P<double>"(?:[^"\\$`]|\\[\s\S]|\$(?![({\w]))*")"""
    r"""|(?P<escape>\\.)|(?P<literal>[^\s'"\\$`;&|<>()]+|\$(?![({\w]))"""
)
_ESCAPE = re.compile(r"\\(x[\da-fA-F]{1,2}|[0-7]{1,3}|u[\da-fA-F]{4}|U[\da-fA-F]{8}|[\s\S])")
_SIMPLE = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}
_SHORT = {
    "-X": "--request",
    "-H": "--header",
    "-b": "--cookie",
    "-u": "--user",
    "-d": "--data",
    "-A": "--user-agent",
    "-e": "--referer",
}
_DATA = {"--data", "--data-raw", "--data-binary", "--data-urlencode", "--json"}
_OPTIONS = set(_SHORT.values()) | _DATA | {"--url"}
_FIELD = re.compile(r"[!#$%&'*+.^_`|~0-9a-zA-Z-]+")
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


class CurlError(ValueError):
    """A diagnostic that never contains pasted input."""


def _ansi_escape(match: re.Match[str]) -> str:
    code = match[1]
    if code.startswith(("u", "U")) and len(code) > 1:
        return chr(int(code[1:], 16))
    if code[0] in "01234567" or (code.startswith("x") and len(code) > 1):
        number = int(code[1:], 16) if code.startswith("x") else int(code, 8)
        # Preserve individual bytes even when an escape splits a UTF-8 sequence.
        return bytes([number]).decode("utf-8", "surrogateescape")
    return _SIMPLE.get(code, match[0])


def _commands(text: str) -> Iterator[list[str]]:
    words: list[str] = []
    fragments: list[str] = []
    pos = 0
    while pos < len(text):
        token = _TOKEN.match(text, pos)
        if not token:
            raise CurlError("Check cURL quoting. Shell operators and expansions are unsupported.")
        pos = token.end()
        kind, value = token.lastgroup, token[0]
        if kind in ("space", "newline"):
            if fragments:
                words.append("".join(fragments))
                fragments.clear()
            if kind == "newline" and words:
                yield words
                words = []
        elif kind == "continuation":
            continue
        elif kind == "ansi":
            fragments.append(_ESCAPE.sub(_ansi_escape, value[2:-1]))
        elif kind == "single":
            fragments.append(value[1:-1])
        elif kind == "double":
            fragments.append(
                re.sub(r'\\(["$`\\]|\r?\n)', lambda m: m[1].rstrip("\r\n"), value[1:-1])
            )
        elif kind == "escape":
            fragments.append(value[1:])
        else:
            fragments.append(value)
    if fragments:
        words.append("".join(fragments))
    if words:
        yield words


def _options(words: list[str]) -> Iterator[tuple[str, str]]:
    if words[0] != "curl":
        raise CurlError("Each command must start with curl.")
    args = iter(words[1:])
    for word in args:
        if word in ("--compressed", "--globoff", "-g", "--http2", "--http1.1"):
            yield word, ""
            continue
        if not word.startswith("-"):
            yield "--url", word
            continue
        if word.startswith("--"):
            name, attached, value = word.partition("=")
        else:
            name = _SHORT.get(word[:2], "")
            attached = value = word[2:]
        if name not in _OPTIONS:
            raise CurlError("Unsupported cURL option. Paste a DevTools Copy as cURL command.")
        if not attached:
            argument = next(args, None)
            if argument is None or argument in _OPTIONS or argument in _SHORT:
                raise CurlError("Missing cURL option value.")
            value = argument
        yield name, value


def _data(name: str, value: str) -> bytes:
    if name == "--data-urlencode":
        key, sep, content = value.partition("=")
        if "@" in key and not sep:
            raise CurlError("File arguments are unsupported.")
        prefix = key + "=" if key and sep else ""
        return (prefix + quote_plus(content if sep else key, errors="surrogateescape")).encode()
    if name != "--data-raw" and value.startswith("@"):
        raise CurlError("File arguments are unsupported.")
    return value.encode("utf-8", "surrogateescape")


def _flow(words: list[str], index: int) -> CanonicalFlow:
    url = method = auth = ""
    version = "HTTP/1.1"
    headers: list[tuple[str, str]] = []
    chunks: list[bytes] = []
    as_json = compressed = False
    for name, value in _options(words):
        if name in _DATA:
            if chunks and name != "--json":
                chunks.append(b"&")
            chunks.append(_data(name, value))
            as_json |= name == "--json"
            continue
        value = value.encode("utf-8", "surrogateescape").decode()
        if _CONTROL.search(value):
            raise CurlError("Control characters are invalid in request metadata.")
        if name == "--url":
            if url or not value or re.search(r"[\\\s]", value):
                raise CurlError("Use one HTTP(S) URL per cURL command.")
            url = value
        elif name == "--request":
            if not _FIELD.fullmatch(value):
                raise CurlError("Invalid HTTP method.")
            method = value.upper()
        elif name == "--header":
            key, sep, content = value.partition(":")
            if not sep or not _FIELD.fullmatch(key):
                raise CurlError("Expected a literal HTTP header.")
            headers.append((key, content.lstrip(" \t")))
        elif name == "--cookie":
            if not parse_cookie_header(value) or value.startswith("@"):
                raise CurlError("Use literal name=value cookies.")
            headers.append(("Cookie", value))
        elif name == "--user":
            if ":" not in value:
                raise CurlError("Basic authentication requires user:password.")
            auth = "Basic " + base64.b64encode(value.encode()).decode()
        elif name in ("--user-agent", "--referer"):
            headers.append((name[2:].title(), value))
        elif name == "--compressed":
            compressed = True
        elif name in ("--http2", "--http1.1"):
            version = "HTTP/2" if name == "--http2" else "HTTP/1.1"

    parts = urlsplit(url)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.port == 0
        or parts.username is not None
    ):
        raise CurlError("Use an HTTP(S) URL without embedded credentials.")
    explicit_type = header_value(tuple(headers), "content-type")
    default_type = "application/json" if as_json else "application/x-www-form-urlencoded"
    defaults = {
        "Authorization": auth,
        "Accept-Encoding": "gzip, deflate" if compressed else "",
        "Accept": "application/json" if as_json else "",
        "Content-Type": default_type if chunks else "",
    }
    for key, content in defaults.items():
        if content and header_value(tuple(headers), key) is None:
            headers.append((key, content))
    cookies = tuple(
        pair
        for key, content in headers
        if key.lower() == "cookie"
        for pair in parse_cookie_header(content)
    )
    raw = b"".join(chunks)
    content_type = header_value(tuple(headers), "content-type") or ""
    body = decode_body(raw, content_type, is_request=True)
    # Unlabelled -d JSON still has curl's default form MIME type on the wire.
    if explicit_type is None and not as_json and raw.lstrip().startswith((b"{", b"[")):
        decoded = decode_body(raw, "application/json", is_request=True)
        if decoded.protocol in {"json", "graphql"}:
            body = replace(decoded, content_type=content_type)
    request = CanonicalRequest(
        method=method or ("POST" if chunks else "GET"),
        url=url,
        scheme=parts.scheme,
        host=parts.hostname,
        port=parts.port or (443 if parts.scheme == "https" else 80),
        path=parts.path or "/",
        query=tuple(parse_qsl(parts.query, keep_blank_values=True)),
        http_version=version,
        pseudo_headers=(),
        headers=tuple(headers),
        cookies=cookies,
        body=body,
    )
    return CanonicalFlow(f"curl-{index}", "curl", 0.0, 0.0, request)


def parse_curl(text: str) -> list[CanonicalFlow]:
    """Read one or more newline-separated commands atomically, without expanding input."""
    try:
        flows = [_flow(words, i) for i, words in enumerate(_commands(text))]
    except CurlError:
        raise
    except (ValueError, OverflowError, RecursionError) as exc:
        # URL and codec errors can contain pasted credentials.
        raise CurlError(
            "Invalid cURL. Check the URL, options and quoting. Use literal values only."
        ) from exc
    if not flows:
        raise CurlError("Paste at least one cURL command.")
    return flows
