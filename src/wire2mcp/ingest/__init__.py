from __future__ import annotations

from pathlib import Path

from wire2mcp.ingest.capture import (
    CaptureConfig,
    get_ca_cert_info,
    load_jsonl_flows,
    start_capture_subprocess,
    write_addon_script,
)
from wire2mcp.ingest.har import load_har
from wire2mcp.ingest.mitm import load_mitm
from wire2mcp.ir import CanonicalFlow


def load_flows(path: Path) -> list[CanonicalFlow]:
    """Dispatch flow loading by capture file suffix (.har, .mitm, .jsonl)."""

    target = Path(path)
    suffix = target.suffix.lower()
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
    "start_capture_subprocess",
    "write_addon_script",
]
