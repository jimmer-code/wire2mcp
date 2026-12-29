from __future__ import annotations

import sys
from pathlib import Path

from wire2mcp.ingest.capture import (
    CaptureConfig,
    get_ca_cert_info,
    load_jsonl_flows,
    start_capture_subprocess,
    write_addon_script,
)
from wire2mcp.ingest.curl import parse_curl
from wire2mcp.ingest.har import load_har
from wire2mcp.ingest.mitm import load_mitm
from wire2mcp.ir import CanonicalFlow


def load_flows(path: Path) -> list[CanonicalFlow]:
    """Dispatch flow loading by capture file suffix or read pasted cURL from stdin (-)."""

    target = Path(path)
    suffix = target.suffix.lower()
    if target == Path("-"):
        return parse_curl(sys.stdin.read())
    if suffix == ".curl":
        return parse_curl(target.read_bytes().decode("utf-8-sig"))
    if suffix == ".har":
        return load_har(target)
    if suffix == ".mitm":
        return load_mitm(target)
    if suffix == ".jsonl":
        return load_jsonl_flows(target)
    raise ValueError(f"Unsupported flow capture format: {target.suffix or target.name}")


__all__ = [
    "CaptureConfig",
    "get_ca_cert_info",
    "load_flows",
    "load_har",
    "load_jsonl_flows",
    "load_mitm",
    "parse_curl",
    "start_capture_subprocess",
    "write_addon_script",
]
