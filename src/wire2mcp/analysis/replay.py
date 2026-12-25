from __future__ import annotations

import contextlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from wire2mcp.ir import TlsDiagnosis

HeadersInput = Mapping[str, str] | Sequence[tuple[str, str]] | None

_SKIP_REQUEST_HEADERS = {
    "content-length",
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "content-encoding",
    "expect",
}


@dataclass(frozen=True)
class ReplayResult:
    status_code: int
    headers: tuple[tuple[str, str], ...]
    body_raw: bytes
    content_type: str
    http_version: str
    engine: str
    error: str | None = None

    def header_map(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for key, value in self.headers:
            out[key.lower()] = value
        return out


def is_curl_cffi_available() -> bool:
    try:
        import curl_cffi  # noqa: F401
    except ImportError:
        return False
    return True


def _normalize_headers(headers: HeadersInput) -> list[tuple[str, str]]:
    if headers is None:
        return []
    items = headers.items() if isinstance(headers, Mapping) else headers
    out: list[tuple[str, str]] = []
    for key, value in items:
        lower = str(key).lower()
        if lower.startswith(":") or lower in _SKIP_REQUEST_HEADERS:
            continue
        out.append((str(key), str(value)))
    return out


def _normalize_body(body: bytes | str | None) -> bytes:
    if body is None:
        return b""
    if isinstance(body, str):
        return body.encode("utf-8")
    return bytes(body)


def _is_localhost(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1"} or host.startswith("127.")


def _curl_http_version(raw: object) -> str:
    if isinstance(raw, str):
        if raw.startswith("HTTP/"):
            return raw
        if raw == "3":
            return "HTTP/2"
        return raw
    mapping = {1: "HTTP/1.0", 2: "HTTP/1.1", 3: "HTTP/2", 30: "HTTP/3"}
    if isinstance(raw, int) and raw in mapping:
        return mapping[raw]
    return f"HTTP/{raw}" if raw is not None else ""


def _error_result(engine: str, exc: Exception) -> ReplayResult:
    return ReplayResult(
        status_code=0,
        headers=(),
        body_raw=b"",
        content_type="",
        http_version="",
        engine=engine,
        error=f"{type(exc).__name__}: {exc}",
    )


def _send_with_httpx(
    method: str,
    url: str,
    headers: list[tuple[str, str]],
    body: bytes,
    *,
    http_version: str,
    timeout: float,
    verify_ssl: bool,
    follow_redirects: bool,
) -> ReplayResult:
    use_http2 = http_version.upper().startswith("HTTP/2")
    timeout_cfg = httpx.Timeout(timeout)
    try:
        with httpx.Client(
            http2=use_http2,
            verify=verify_ssl,
            timeout=timeout_cfg,
            trust_env=not _is_localhost(url),
            follow_redirects=follow_redirects,
        ) as client:
            response = client.request(
                method.upper(),
                url,
                headers=headers,
                content=body if body else None,
            )
            header_pairs = tuple(
                (str(key), str(value)) for key, value in response.headers.multi_items()
            )
            version = str(getattr(response, "http_version", "") or http_version)
            content_type = response.headers.get("content-type", "")
            return ReplayResult(
                status_code=response.status_code,
                headers=header_pairs,
                body_raw=response.content,
                content_type=content_type,
                http_version=version,
                engine="httpx",
                error=None,
            )
    except Exception as exc:  # httpx wraps SSL/connection failures in various types
        return _error_result("httpx", exc)


def _send_with_curl_cffi(
    method: str,
    url: str,
    headers: list[tuple[str, str]],
    body: bytes,
    *,
    timeout: float,
    verify_ssl: bool,
    follow_redirects: bool,
) -> ReplayResult:
    try:
        from curl_cffi import requests as curl_requests
    except ImportError as exc:
        return _error_result("curl_cffi", exc)

    local = _is_localhost(url)
    proxies: dict[str, str] | None = {"http": "", "https": ""} if local else None
    header_dict: dict[str, str] = {}
    for key, value in headers:
        header_dict[key] = value
    session: Any = None
    method_arg: Any = method.upper()
    proxies_arg: Any = proxies
    try:
        session = curl_requests.Session(impersonate="chrome")
        response = session.request(
            method_arg,
            url,
            headers=header_dict,
            data=body if body else None,
            timeout=timeout,
            verify=verify_ssl,
            proxies=proxies_arg,
            allow_redirects=follow_redirects,
        )
        header_pairs = tuple(
            (str(key), str(value)) for key, value in response.headers.multi_items()
        )
        content_type = response.headers.get("content-type", "")
        return ReplayResult(
            status_code=int(response.status_code),
            headers=header_pairs,
            body_raw=bytes(response.content),
            content_type=str(content_type),
            http_version=_curl_http_version(getattr(response, "http_version", "")),
            engine="curl_cffi",
            error=None,
        )
    except Exception as exc:
        return _error_result("curl_cffi", exc)
    finally:
        if session is not None:
            with contextlib.suppress(Exception):
                session.close()


def send_request(
    method: str,
    url: str,
    *,
    headers: HeadersInput = None,
    body: bytes | str = b"",
    http_version: str = "HTTP/1.1",
    timeout: float = 10.0,
    verify_ssl: bool = True,
    engine: str = "httpx",
    follow_redirects: bool = False,
) -> ReplayResult:
    """Send an HTTP replay request through httpx or browser-impersonating curl_cffi."""

    header_list = _normalize_headers(headers)
    body_bytes = _normalize_body(body)
    if engine == "curl_cffi":
        return _send_with_curl_cffi(
            method,
            url,
            header_list,
            body_bytes,
            timeout=timeout,
            verify_ssl=verify_ssl,
            follow_redirects=follow_redirects,
        )
    return _send_with_httpx(
        method,
        url,
        header_list,
        body_bytes,
        http_version=http_version,
        timeout=timeout,
        verify_ssl=verify_ssl,
        follow_redirects=follow_redirects,
    )


def _has_waf_signal(result: ReplayResult) -> bool:
    header_bits: list[str] = []
    for key, value in result.headers:
        header_bits.append(key.lower())
        header_bits.append(value.lower())
    header_blob = " ".join(header_bits)
    if any(token in header_blob for token in ("cf-mitigated", "x-waf-reason", "cf-chl")):
        return True
    body_text = result.body_raw.decode("utf-8", errors="ignore").lower()
    return any(
        token in body_text
        for token in (
            "ja3",
            "tls_fingerprint",
            "tls fingerprint",
            "waf",
            "cloudflare",
            "challenge",
            "fingerprint_blocked",
        )
    )


def _matches_captured(result: ReplayResult, captured_status: int | None) -> bool:
    if result.error is not None or result.status_code == 0:
        return False
    if captured_status is not None:
        return result.status_code == captured_status
    return 200 <= result.status_code < 300


def diagnose_tls_and_replay(
    method: str,
    url: str,
    *,
    headers: HeadersInput = None,
    body: bytes | str = b"",
    http_version: str = "HTTP/1.1",
    timeout: float = 10.0,
    verify_ssl: bool = True,
    captured_status: int | None = None,
    preferred_engine: str | None = None,
) -> tuple[ReplayResult, TlsDiagnosis]:
    """Try httpx, then probe once with curl_cffi when TLS/JA3 rejection is suspected."""

    if preferred_engine == "curl_cffi" and is_curl_cffi_available():
        result = send_request(
            method,
            url,
            headers=headers,
            body=body,
            http_version=http_version,
            timeout=timeout,
            verify_ssl=verify_ssl,
            engine="curl_cffi",
        )
        diagnosis = TlsDiagnosis(
            requires_browser_tls=True,
            recommended_engine="curl_cffi",
            reason="PREFERRED_CURL_CFFI",
            httpx_status=None,
            httpx_error=None,
            curl_cffi_status=result.status_code if result.error is None else None,
        )
        return result, diagnosis

    result = send_request(
        method,
        url,
        headers=headers,
        body=body,
        http_version=http_version,
        timeout=timeout,
        verify_ssl=verify_ssl,
        engine="httpx",
    )
    httpx_matches = _matches_captured(result, captured_status)
    httpx_bad_conn = result.error is not None or result.status_code == 0
    waf_candidate = result.status_code in (403, 503) and (
        _has_waf_signal(result)
        or (captured_status is not None and 200 <= captured_status < 300)
    )
    needs_probe = (not httpx_matches) and (httpx_bad_conn or waf_candidate)

    if needs_probe and is_curl_cffi_available():
        probe = send_request(
            method,
            url,
            headers=headers,
            body=body,
            http_version=http_version,
            timeout=timeout,
            verify_ssl=verify_ssl,
            engine="curl_cffi",
        )
        probe_matches = _matches_captured(probe, captured_status)
        if probe_matches and not httpx_matches:
            reason = "TLS_HANDSHAKE_REJECTED" if httpx_bad_conn else "TLS_JA3_WAF_BLOCK"
            diagnosis = TlsDiagnosis(
                requires_browser_tls=True,
                recommended_engine="curl_cffi",
                reason=reason,
                httpx_status=None if httpx_bad_conn else result.status_code,
                httpx_error=result.error,
                curl_cffi_status=probe.status_code,
            )
            return probe, diagnosis
        diagnosis = TlsDiagnosis(
            requires_browser_tls=False,
            recommended_engine="httpx",
            reason=(
                "CURL_CFFI_PROBE_FAILED"
                if probe.error is not None
                else "CURL_CFFI_STATUS_MISMATCH"
            ),
            httpx_status=None if httpx_bad_conn else result.status_code,
            httpx_error=result.error,
            curl_cffi_status=probe.status_code if probe.error is None else None,
        )
        return result, diagnosis

    if needs_probe and not is_curl_cffi_available():
        diagnosis = TlsDiagnosis(
            requires_browser_tls=False,
            recommended_engine="httpx",
            reason="CURL_CFFI_UNAVAILABLE",
            httpx_status=None if httpx_bad_conn else result.status_code,
            httpx_error=result.error,
            curl_cffi_status=None,
        )
        return result, diagnosis

    if httpx_bad_conn:
        diagnosis = TlsDiagnosis(
            requires_browser_tls=False,
            recommended_engine="httpx",
            reason="CONNECTION_ERROR",
            httpx_status=None,
            httpx_error=result.error,
            curl_cffi_status=None,
        )
        return result, diagnosis

    diagnosis = TlsDiagnosis(
        requires_browser_tls=False,
        recommended_engine="httpx",
        reason="OK" if httpx_matches else "STATUS_MISMATCH",
        httpx_status=result.status_code,
        httpx_error=None,
        curl_cffi_status=None,
    )
    return result, diagnosis


__all__ = [
    "ReplayResult",
    "diagnose_tls_and_replay",
    "is_curl_cffi_available",
    "send_request",
]
