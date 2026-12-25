from __future__ import annotations

from collections.abc import Sequence

from wire2mcp.export.python_client import generate_python_mcp_core
from wire2mcp.ir import EndpointSpec, ExportConfig


def generate_mcp_python(specs: Sequence[EndpointSpec], config: ExportConfig) -> str:
    return generate_python_mcp_core(specs, config)
