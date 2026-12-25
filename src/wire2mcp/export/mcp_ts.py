from __future__ import annotations

from collections.abc import Sequence

from wire2mcp.export.ts_client import generate_ts_mcp_core
from wire2mcp.ir import EndpointSpec, ExportConfig


def generate_mcp_ts(specs: Sequence[EndpointSpec], config: ExportConfig) -> str:
    return generate_ts_mcp_core(specs, config)
