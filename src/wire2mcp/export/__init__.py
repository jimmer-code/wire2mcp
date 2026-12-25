from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from wire2mcp.export._common import mcp_tools_list
from wire2mcp.export.bundle import build_mcp_bundle
from wire2mcp.export.curl_cmd import generate_curl_command, generate_curl_commands
from wire2mcp.export.mcp_python import generate_mcp_python
from wire2mcp.export.mcp_ts import generate_mcp_ts
from wire2mcp.export.python_client import generate_python_client
from wire2mcp.export.redact import (
    SecretLeakError,
    assert_no_leaks,
    extract_secret_bindings,
    render_env_template,
    scan_for_leaked_secrets,
)
from wire2mcp.export.spec import (
    export_spec_bundle,
    generate_contract_tests,
    generate_openapi_spec,
    generate_postman_collection,
    load_endpoints_from_input,
)
from wire2mcp.export.ts_client import generate_ts_client
from wire2mcp.ir import EndpointSpec, ExportConfig

__all__ = [
    "SecretLeakError",
    "assert_no_leaks",
    "build_mcp_bundle",
    "export_bundle",
    "export_spec_bundle",
    "extract_secret_bindings",
    "generate_contract_tests",
    "generate_curl_command",
    "generate_curl_commands",
    "generate_mcp_python",
    "generate_mcp_ts",
    "generate_openapi_spec",
    "generate_postman_collection",
    "generate_python_client",
    "generate_ts_client",
    "load_endpoints_from_input",
    "render_env_template",
    "scan_for_leaked_secrets",
]


def export_bundle(
    specs: Sequence[EndpointSpec], out_dir: Path, config: ExportConfig
) -> dict[str, Path]:
    spec_list = list(specs)
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    bindings = extract_secret_bindings(spec_list)
    tools = mcp_tools_list(spec_list, config)
    files: dict[str, str] = {
        "client.py": generate_python_client(spec_list, config),
        "client.ts": generate_ts_client(spec_list, config),
        "commands.sh": generate_curl_commands(spec_list, config),
        ".env.example": render_env_template(bindings, include_values=False),
    }
    if config.runtime in {"python", "both"}:
        files["mcp_server.py"] = generate_mcp_python(spec_list, config)
    if config.runtime in {"ts", "both"}:
        files["mcp_server.ts"] = generate_mcp_ts(spec_list, config)
    assert_no_leaks(files, bindings, mcp_tools_schema=tools)
    written: dict[str, Path] = {}
    for name, content in files.items():
        path = output_dir / name
        path.write_text(content, encoding="utf-8")
        if name == "commands.sh":
            path.chmod(0o755)
        written[name] = path
    return written
