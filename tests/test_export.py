from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import threading
from contextlib import contextmanager
from dataclasses import replace
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from wire2mcp.export import (
    SecretLeakError,
    assert_no_leaks,
    export_bundle,
    extract_secret_bindings,
    generate_curl_command,
    generate_curl_commands,
    generate_mcp_python,
    generate_mcp_ts,
    generate_python_client,
    generate_ts_client,
    render_env_template,
    scan_for_leaked_secrets,
)
from wire2mcp.export.redact import scrub_secret_text
from wire2mcp.ir import (
    AblationReport,
    EndpointSpec,
    ExportConfig,
    ParamSpec,
    SchemaNode,
    SecretBinding,
    SignatureDiagnosis,
    TlsDiagnosis,
    ToolAnnotations,
)
from wire2mcp.verify import verify_exported_bundle

REPO_ROOT = Path(__file__).resolve().parent.parent

TOK_SESSION = "tok_9f8e7d6c5b4a3210fedcba9876543210"
TOK_WALLET = "w2m_wallet_bearer_a1b2c3d4e5f60718"
TOK_SSE = "w2m_sse_live_secret_88421a9c"
TOK_GQL = "w2m_gql_token_771029ff"
TOK_RPC = "rpc_sec_5544332211aabbcc"
ALL_TOKENS = [TOK_SESSION, TOK_WALLET, TOK_SSE, TOK_GQL, TOK_RPC]

READ_ONLY = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)
MUTATION = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=True,
)
WRITE_SAFE = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=True,
)


def _ablation(
    *,
    dynamic: bool = False,
    reason: str | None = None,
    tls_browser: bool = False,
    notes: tuple[str, ...] = (),
) -> AblationReport:
    return AblationReport(
        ran_live=False,
        total_candidates=4,
        kept_atoms=(),
        dropped_atoms=(),
        probe_count=0,
        volatile_response_paths=(),
        signature=SignatureDiagnosis(
            is_dynamic_signature=dynamic,
            reason=reason,
            baseline_status=200 if dynamic else None,
            replay_status=401 if dynamic else None,
            error_snippet="SIGNATURE_EXPIRED" if dynamic else None,
            candidate_headers=("x-timestamp", "x-nonce", "x-signature") if dynamic else (),
        ),
        tls=TlsDiagnosis(
            requires_browser_tls=tls_browser,
            recommended_engine="curl_cffi" if tls_browser else "httpx",
            reason="HTTP2 fingerprint rejected by edge" if tls_browser else "OK",
        ),
        replay_verified=True,
        notes=notes,
    )


def _param(
    name: str,
    location: str,
    kind: str,
    schema: SchemaNode,
    *,
    required: bool = True,
    default_value: Any = None,
    example_values: tuple[Any, ...] = (),
    env_var: str | None = None,
    note: str | None = None,
) -> ParamSpec:
    return ParamSpec(
        name=name,
        location=location,  # type: ignore[arg-type]
        kind=kind,  # type: ignore[arg-type]
        required=required,
        schema=schema,
        default_value=default_value,
        env_var=env_var,
        example_values=example_values,
        note=note,
    )


def _build_specs(base_url: str) -> list[EndpointSpec]:
    str_schema = SchemaNode(kind="string")
    int_schema = SchemaNode(kind="integer")
    bool_schema = SchemaNode(kind="boolean")

    orders = EndpointSpec(
        endpoint_id="ep_orders",
        tool_name="get_order",
        description="Fetch one order with isolated session cookie and required tenant headers.",
        method="GET",
        base_url=base_url,
        path_template="/api/v2/orders/{order_id}",
        protocol="json",
        request_content_type="",
        response_content_type="application/json",
        graphql_operation=None,
        graphql_query=None,
        params=(
            _param("x-app-client-id", "header", "constant", str_schema, required=True, default_value="w2m-web-prod-77"),
            _param("x-tenant-zone", "header", "constant", str_schema, required=True, default_value="ap-east-2"),
            _param(
                "w2m_sess",
                "cookie",
                "credential",
                str_schema,
                required=True,
                example_values=(TOK_SESSION,),
            ),
            _param("order_id", "path", "variable", str_schema, required=True, example_values=("ord_1001",)),
        ),
        request_schema=None,
        response_schema=SchemaNode(kind="object", properties={"id": str_schema}),
        response_projection=("id", "status", "trace_id"),
        ablation=_ablation(),
        annotations=READ_ONLY,
    )

    catalog = EndpointSpec(
        endpoint_id="ep_catalog",
        tool_name="list_catalog_items",
        description="List catalog items with pagination, optional stock filter, and response trimming.",
        method="GET",
        base_url=base_url,
        path_template="/api/v2/catalog/items",
        protocol="json",
        request_content_type="",
        response_content_type="application/json",
        graphql_operation=None,
        graphql_query=None,
        params=(
            _param("x-app-client-id", "header", "constant", str_schema, required=True, default_value="w2m-web-prod-77"),
            _param(
                "w2m_sess",
                "cookie",
                "credential",
                str_schema,
                required=True,
                example_values=(TOK_SESSION,),
            ),
            _param(
                "category",
                "query",
                "variable",
                SchemaNode(kind="string", enum=("electronics", "books", "hardware")),
                required=True,
                example_values=("electronics",),
            ),
            _param("page", "query", "variable", int_schema, required=False, default_value=1),
            _param("page_size", "query", "variable", int_schema, required=False, default_value=2),
            _param("in_stock", "query", "variable", bool_schema, required=False),
            _param("tag", "query", "variable", str_schema, required=False),
        ),
        request_schema=None,
        response_schema=SchemaNode(kind="object", properties={"items": SchemaNode(kind="array", items=SchemaNode(kind="object"))}),
        response_projection=("items", "total_items", "trace_id"),
        ablation=_ablation(),
        annotations=READ_ONLY,
    )

    graphql_common_headers = (
        _param("x-workspace-id", "header", "constant", str_schema, required=True, default_value="ws_alpha"),
        _param(
            "authorization",
            "header",
            "credential",
            str_schema,
            required=True,
            example_values=(f"Bearer {TOK_GQL}",),
        ),
    )

    gql_query = EndpointSpec(
        endpoint_id="ep_gql_query",
        tool_name="get_project_issues",
        description="GraphQL query returning issues for a project.",
        method="POST",
        base_url=base_url,
        path_template="/api/v2/graphql",
        protocol="graphql",
        request_content_type="application/json",
        response_content_type="application/json",
        graphql_operation="GetProjectIssues",
        graphql_query=(
            "query GetProjectIssues($projectId: ID!, $states: [String!], $limit: Int) { "
            "projectIssues(projectId: $projectId, states: $states, limit: $limit) { id title state } }"
        ),
        params=(
            *graphql_common_headers,
            _param("projectId", "body", "variable", str_schema, required=True, example_values=("proj_42",)),
            _param(
                "states",
                "body",
                "variable",
                SchemaNode(kind="array", items=str_schema),
                required=False,
            ),
            _param("limit", "body", "variable", int_schema, required=False, default_value=10),
        ),
        request_schema=None,
        response_schema=None,
        response_projection=(),
        ablation=_ablation(),
        annotations=READ_ONLY,
    )

    gql_mutation = EndpointSpec(
        endpoint_id="ep_gql_mutation",
        tool_name="create_issue_comment",
        description="GraphQL mutation creating a comment on an issue.",
        method="POST",
        base_url=base_url,
        path_template="/api/v2/graphql",
        protocol="graphql",
        request_content_type="application/json",
        response_content_type="application/json",
        graphql_operation="CreateIssueComment",
        graphql_query=(
            "mutation CreateIssueComment($issueId: ID!, $body: String!) { "
            "createIssueComment(issueId: $issueId, body: $body) { id issueId body created } }"
        ),
        params=(
            *graphql_common_headers,
            _param("issueId", "body", "variable", str_schema, required=True),
            _param("body", "body", "variable", str_schema, required=True, note="Markdown comment body"),
        ),
        request_schema=None,
        response_schema=None,
        response_projection=("data",),
        ablation=_ablation(),
        annotations=MUTATION,
    )

    sse = EndpointSpec(
        endpoint_id="ep_sse",
        tool_name="stream_deployment_events",
        description="Subscribe to deployment events over Server-Sent Events.",
        method="GET",
        base_url=base_url,
        path_template="/api/v2/events/stream",
        protocol="sse",
        request_content_type="",
        response_content_type="text/event-stream",
        graphql_operation=None,
        graphql_query=None,
        params=(
            _param(
                "authorization",
                "header",
                "credential",
                str_schema,
                required=True,
                example_values=(f"Bearer {TOK_SSE}",),
            ),
            _param("topic", "query", "variable", str_schema, required=False, default_value="deployments"),
            _param("count", "query", "variable", int_schema, required=False, default_value=3),
        ),
        request_schema=None,
        response_schema=None,
        response_projection=(),
        ablation=_ablation(),
        annotations=READ_ONLY,
    )

    proto_params = (
        _param(
            "x-rpc-token",
            "header",
            "credential",
            str_schema,
            required=True,
            example_values=(TOK_RPC,),
        ),
        _param(
            "service_name",
            "body",
            "variable",
            SchemaNode(
                kind="string",
                wire_field_number=1,
                wire_type=2,
            ),
            required=True,
            example_values=("checkout-api",),
        ),
        _param(
            "region",
            "body",
            "variable",
            SchemaNode(kind="string", wire_field_number=2, wire_type=2),
            required=False,
            example_values=("us-west-1",),
        ),
        _param(
            "limit",
            "body",
            "variable",
            SchemaNode(kind="integer", wire_field_number=3, wire_type=0),
            required=False,
            default_value=2,
        ),
        _param(
            "sampling_rate",
            "body",
            "variable",
            SchemaNode(kind="number", wire_field_number=8, wire_type=1),
            required=False,
            default_value=0.5,
        ),
        _param(
            "filter",
            "body",
            "variable",
            SchemaNode(
                kind="object",
                wire_field_number=5,
                wire_type=2,
                properties={
                    "window": SchemaNode(
                        kind="object",
                        wire_field_number=1,
                        wire_type=2,
                        properties={
                            "start_epoch_ms": SchemaNode(
                                kind="integer", wire_field_number=1, wire_type=0
                            )
                        },
                    )
                },
            ),
            required=False,
        ),
        _param(
            "client_build_rev",
            "body",
            "variable",
            SchemaNode(kind="integer", wire_field_number=100, wire_type=0),
            required=False,
            default_value=7,
        ),
    )

    protobuf = EndpointSpec(
        endpoint_id="ep_protobuf",
        tool_name="query_metrics_protobuf",
        description="Query telemetry metrics as schema-less protobuf over HTTP.",
        method="POST",
        base_url=base_url,
        path_template="/api/v2/rpc/telemetry.v1.QueryMetrics",
        protocol="protobuf",
        request_content_type="application/x-protobuf",
        response_content_type="application/x-protobuf",
        graphql_operation=None,
        graphql_query=None,
        params=proto_params,
        request_schema=None,
        response_schema=None,
        response_projection=(),
        ablation=_ablation(),
        annotations=WRITE_SAFE,
        sample_request_body_raw=b"\x0a\x0cservice_name",
    )

    grpc_web = EndpointSpec(
        endpoint_id="ep_grpc_web",
        tool_name="query_metrics_grpc_web",
        description="Query telemetry metrics over gRPC-Web.",
        method="POST",
        base_url=base_url,
        path_template="/telemetry.v1.TelemetryService/QueryMetrics",
        protocol="grpc-web",
        request_content_type="application/grpc-web+proto",
        response_content_type="application/grpc-web+proto",
        graphql_operation=None,
        graphql_query=None,
        params=proto_params,
        request_schema=None,
        response_schema=None,
        response_projection=(),
        ablation=_ablation(),
        annotations=WRITE_SAFE,
        sample_request_body_raw=b"\x00\x00\x00\x00\x02\x0a\x01x",
    )

    form = EndpointSpec(
        endpoint_id="ep_form",
        tool_name="submit_feedback",
        description="Submit feedback using an HTML form encoded POST body.",
        method="POST",
        base_url=base_url,
        path_template="/api/v2/feedback",
        protocol="form",
        request_content_type="application/x-www-form-urlencoded",
        response_content_type="application/json",
        graphql_operation=None,
        graphql_query=None,
        params=(
            _param("channel", "body", "constant", str_schema, required=True, default_value="web"),
            _param("title", "body", "variable", str_schema, required=True),
            _param("rating", "body", "variable", int_schema, required=True),
            _param("comment", "body", "variable", str_schema, required=False),
        ),
        request_schema=None,
        response_schema=None,
        response_projection=(),
        ablation=_ablation(),
        annotations=WRITE_SAFE,
    )

    wallet = EndpointSpec(
        endpoint_id="ep_wallet",
        tool_name="wallet_transfer",
        description="Transfer wallet funds; requires timestamp, nonce, and HMAC request signature.",
        method="POST",
        base_url=base_url,
        path_template="/api/v2/wallet/transfer",
        protocol="json",
        request_content_type="application/json",
        response_content_type="application/json",
        graphql_operation=None,
        graphql_query=None,
        params=(
            _param(
                "authorization",
                "header",
                "credential",
                str_schema,
                required=True,
                example_values=(f"Bearer {TOK_WALLET}",),
            ),
            _param("x-timestamp", "header", "dynamic_signature", str_schema, required=True),
            _param("x-nonce", "header", "dynamic_signature", str_schema, required=True),
            _param("x-signature", "header", "dynamic_signature", str_schema, required=True),
            _param("from_account", "body", "variable", str_schema, required=True),
            _param("to_account", "body", "variable", str_schema, required=True),
            _param("amount_cents", "body", "variable", int_schema, required=True),
            _param("currency", "body", "variable", str_schema, required=False, default_value="USD"),
        ),
        request_schema=None,
        response_schema=None,
        response_projection=(),
        ablation=_ablation(
            dynamic=True,
            reason="replay returned HTTP 401 INVALID_SIGNATURE; timestamp/nonce/HMAC required",
        ),
        annotations=MUTATION,
    )

    tls_probe = EndpointSpec(
        endpoint_id="ep_tls_probe",
        tool_name="browser_tls_health",
        description="Health check on an edge that requires a browser-like TLS fingerprint.",
        method="GET",
        base_url=base_url,
        path_template="/api/v2/health",
        protocol="json",
        request_content_type="",
        response_content_type="application/json",
        graphql_operation=None,
        graphql_query=None,
        params=(),
        request_schema=None,
        response_schema=None,
        response_projection=(),
        ablation=_ablation(tls_browser=True),
        annotations=READ_ONLY,
    )

    return [
        orders,
        catalog,
        gql_query,
        gql_mutation,
        sse,
        protobuf,
        grpc_web,
        form,
        wallet,
        tls_probe,
    ]


@pytest.fixture(scope="module")
def exported(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    out_dir = tmp_path_factory.mktemp("bundle")
    specs = _build_specs("http://127.0.0.1:9")
    config = ExportConfig(runtime="both", http_engine="auto")
    files = export_bundle(specs, out_dir, config)
    return {"dir": out_dir, "files": files, "specs": specs, "config": config}


def _run(command: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=True,
        timeout=120,
    )


def _ruff_binary() -> str:
    candidate = Path(sys.executable).parent / "ruff"
    return str(candidate) if candidate.exists() else "ruff"


def _pyright_binary() -> str:
    candidate = Path(sys.executable).parent / "pyright"
    return str(candidate) if candidate.exists() else "pyright"


def test_extract_bindings_is_deterministic_and_splits_prefixes() -> None:
    specs = _build_specs("http://127.0.0.1:9")
    bindings = extract_secret_bindings(specs)
    by_env = {binding.env_var: binding for binding in bindings}
    assert set(by_env) == {
        "WIRE2MCP_COOKIE_W2M_SESS",
        "WIRE2MCP_HEADER_AUTHORIZATION",
        "WIRE2MCP_HEADER_AUTHORIZATION_2",
        "WIRE2MCP_HEADER_AUTHORIZATION_3",
        "WIRE2MCP_HEADER_X_RPC_TOKEN",
    }
    assert by_env["WIRE2MCP_HEADER_AUTHORIZATION"].prefix == "Bearer "
    assert by_env["WIRE2MCP_HEADER_AUTHORIZATION"].sample_value == TOK_GQL
    assert by_env["WIRE2MCP_HEADER_AUTHORIZATION_2"].sample_value == TOK_SSE
    assert by_env["WIRE2MCP_HEADER_AUTHORIZATION_3"].sample_value == TOK_WALLET
    assert by_env["WIRE2MCP_COOKIE_W2M_SESS"].sample_value == TOK_SESSION
    assert by_env["WIRE2MCP_HEADER_X_RPC_TOKEN"].prefix == ""
    assert by_env["WIRE2MCP_HEADER_X_RPC_TOKEN"].sample_value == TOK_RPC
    assert [b.env_var for b in extract_secret_bindings(specs)] == [b.env_var for b in bindings]
    assert len({b.sample_value for b in bindings}) == 5


def test_env_template_placeholders_and_local_values() -> None:
    bindings = extract_secret_bindings(_build_specs("http://127.0.0.1:9"))
    example = render_env_template(bindings)
    assert "WIRE2MCP_COOKIE_W2M_SESS=replace_me" in example
    assert TOK_SESSION not in example
    assert all(token not in example for token in ALL_TOKENS)
    local = render_env_template(bindings, include_values=True)
    for token in (TOK_SESSION, TOK_GQL, TOK_SSE, TOK_WALLET, TOK_RPC):
        assert token in local
    assert "WIRE2MCP_HEADER_AUTHORIZATION=" in local


def test_scanner_detects_leaks_and_accepts_clean_text() -> None:
    assert scan_for_leaked_secrets("print('hello world')\n", []) == []
    assert scan_for_leaked_secrets(f"token = '{TOK_GQL}'", [TOK_GQL])
    assert scan_for_leaked_secrets('headers["Authorization"] = "Bearer abcdef0123456789"')
    assert scan_for_leaked_secrets('headers["Cookie"] = "w2m_sess=tok_9f8e7d6c5b4a3210fedcba9876543210"')
    assert scan_for_leaked_secrets(f"value = {TOK_WALLET}")
    clean = (
        'token = os.environ["WIRE2MCP_HEADER_AUTHORIZATION"]\n'
        'headers["Authorization"] = "Bearer " + token\n'
        'content_type = "application/grpc-web+proto"\n'
        "def generate_python_client(specs):\n"
        "    return 'String.fromCharCode'\n"
    )
    assert scan_for_leaked_secrets(clean, [TOK_GQL]) == []


def test_assert_no_leaks_raises_for_file_and_schema() -> None:
    bindings = [SecretBinding(env_var="WIRE2MCP_HEADER_AUTHORIZATION", location="header", name="authorization", prefix="Bearer ", sample_value=TOK_WALLET)]
    with pytest.raises(SecretLeakError):
        assert_no_leaks({"client.py": f"leak = {TOK_WALLET}"}, bindings)
    with pytest.raises(SecretLeakError):
        assert_no_leaks(
            {"client.py": "clean = True"},
            bindings,
            mcp_tools_schema={"tools": [{"name": "x", "inputSchema": {"properties": {"k": {"default": TOK_WALLET}}}}]},
        )
    schema = {"tools": [{"name": "x", "inputSchema": {"properties": {"heading": {"type": "string"}}}}]}
    assert_no_leaks({"client.py": "clean = True"}, bindings, mcp_tools_schema=schema)


def test_export_bundle_writes_all_expected_files_and_no_leaks(exported: dict[str, Any]) -> None:
    files: dict[str, Path] = exported["files"]
    assert set(files) == {
        "client.py",
        "client.ts",
        "commands.sh",
        ".env.example",
        "mcp_server.py",
        "mcp_server.ts",
    }
    for path in files.values():
        assert path.exists()
        text = path.read_text(encoding="utf-8")
        for token in ALL_TOKENS:
            assert token not in text
    bindings = extract_secret_bindings(exported["specs"])
    contents = {name: path.read_text(encoding="utf-8") for name, path in files.items()}
    assert_no_leaks(contents, bindings)
    client_py = contents["client.py"]
    mcp_py = contents["mcp_server.py"]
    client_ts = contents["client.ts"]
    mcp_ts = contents["mcp_server.ts"]
    for text in (client_py, mcp_py):
        assert "os.environ[\"WIRE2MCP_COOKIE_W2M_SESS\"]" in text
        assert "os.environ[\"WIRE2MCP_HEADER_AUTHORIZATION\"]" in text
        assert "os.environ[\"WIRE2MCP_HEADER_AUTHORIZATION_2\"]" in text
        assert "os.environ[\"WIRE2MCP_HEADER_AUTHORIZATION_3\"]" in text
        assert "os.environ[\"WIRE2MCP_HEADER_X_RPC_TOKEN\"]" in text
        assert "# WARNING: wallet_transfer requires a dynamic request signature" in text
        assert "WIRE2MCP_SIGNER_CMD" in text
        assert "SignerHook" in text
        assert "_project_response" in text
        assert "curl_cffi" in text
        assert 'http2=True' in text
    for text in (client_ts, mcp_ts):
        assert 'process.env["WIRE2MCP_COOKIE_W2M_SESS"]' in text
        assert 'process.env["WIRE2MCP_HEADER_AUTHORIZATION"]' in text
        assert 'process.env["WIRE2MCP_HEADER_AUTHORIZATION_2"]' in text
        assert 'process.env["WIRE2MCP_HEADER_AUTHORIZATION_3"]' in text
        assert 'process.env["WIRE2MCP_HEADER_X_RPC_TOKEN"]' in text
        assert "// WARNING: wallet_transfer requires a dynamic request signature" in text
        assert "WIRE2MCP_SIGNER_CMD" in text
        assert "SignerHook" in text
        assert "_project_response" in text
    commands = contents["commands.sh"]
    assert commands.startswith("#!/usr/bin/env bash\nset -euo pipefail")
    assert "--http2" in commands
    assert "${WIRE2MCP_COOKIE_W2M_SESS}" in commands
    assert "${WIRE2MCP_HEADER_AUTHORIZATION}" in commands
    assert "${WIRE2MCP_HEADER_AUTHORIZATION_2}" in commands
    assert "${WIRE2MCP_HEADER_AUTHORIZATION_3}" in commands
    assert "--insecure" not in commands
    assert "# WARNING: wallet_transfer requires a dynamic request signature" in commands
    env_example = contents[".env.example"]
    assert "WIRE2MCP_COOKIE_W2M_SESS=replace_me" in env_example


def test_generated_python_passes_ruff_and_pyright(exported: dict[str, Any]) -> None:
    bundle_dir: Path = exported["dir"]
    pycheck_dir = bundle_dir / "pycheck"
    pycheck_dir.mkdir(exist_ok=True)
    for name in ("client.py", "mcp_server.py"):
        content = (bundle_dir / name).read_text(encoding="utf-8")
        (pycheck_dir / name).write_text(content, encoding="utf-8")
    result = _run(
        [_ruff_binary(), "check", "--config", str(REPO_ROOT / "pyproject.toml"), str(pycheck_dir)],
        cwd=REPO_ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    (pycheck_dir / "pyrightconfig.json").write_text(
        json.dumps(
            {
                "typeCheckingMode": "standard",
                "pythonVersion": "3.12",
                "include": ["client.py", "mcp_server.py"],
            }
        ),
        encoding="utf-8",
    )
    result = _run(
        [_pyright_binary(), "--pythonpath", sys.executable, "--project", str(pycheck_dir)],
        cwd=pycheck_dir,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_generated_typescript_passes_tsc_strict(exported: dict[str, Any]) -> None:
    bundle_dir: Path = exported["dir"]
    tsc = shutil.which("tsc") or "tsc"
    for name in ("client.ts", "mcp_server.ts"):
        result = _run([tsc, "--noEmit", "--strict", str(bundle_dir / name)], cwd=bundle_dir)
        assert result.returncode == 0, result.stdout + result.stderr


def test_generated_scripts_have_valid_shell_syntax(exported: dict[str, Any]) -> None:
    result = _run(["bash", "-n", str(exported["dir"] / "commands.sh")])
    assert result.returncode == 0, result.stdout + result.stderr


def _jsonrpc_lines() -> str:
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "wire2mcp-test", "version": "0.1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
    ]
    return "".join(json.dumps(message) + "\n" for message in messages)


def _assert_tools_list(tools: list[dict[str, Any]]) -> None:
    by_name = {tool["name"]: tool for tool in tools}
    assert set(by_name) == {
        "get_order",
        "list_catalog_items",
        "get_project_issues",
        "create_issue_comment",
        "stream_deployment_events",
        "query_metrics_protobuf",
        "query_metrics_grpc_web",
        "submit_feedback",
        "wallet_transfer",
        "browser_tls_health",
    }
    for tool in tools:
        assert isinstance(tool["description"], str) and tool["description"]
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert schema.get("additionalProperties") is False
        props = schema.get("properties", {})
        for forbidden_name in (
            "authorization",
            "w2m_sess",
            "x-rpc-token",
            "x-timestamp",
            "x-nonce",
            "x-signature",
        ):
            assert forbidden_name not in props
            assert forbidden_name not in schema.get("required", [])
        annotations = tool["annotations"]
        assert {
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        } <= set(annotations)
        assert all(
            value is None
            for key, value in annotations.items()
            if key not in {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
        )
    assert by_name["get_order"]["annotations"]["readOnlyHint"] is True
    assert by_name["list_catalog_items"]["annotations"]["readOnlyHint"] is True
    assert by_name["get_project_issues"]["annotations"]["readOnlyHint"] is True
    assert by_name["create_issue_comment"]["annotations"]["readOnlyHint"] is False
    assert by_name["wallet_transfer"]["annotations"]["readOnlyHint"] is False
    assert "WARNING" in by_name["wallet_transfer"]["description"]
    assert "projectId" in by_name["get_project_issues"]["inputSchema"]["properties"]
    assert "category" in by_name["list_catalog_items"]["inputSchema"]["properties"]
    assert by_name["list_catalog_items"]["inputSchema"]["required"] == ["category"]
    serialized = json.dumps(tools)
    for token in ALL_TOKENS:
        assert token not in serialized


@pytest.mark.parametrize("server_name", ["mcp_server.py", "mcp_server.ts"])
def test_mcp_server_stdio_jsonrpc(exported: dict[str, Any], server_name: str) -> None:
    path = exported["dir"] / server_name
    if server_name.endswith(".py"):
        command = [sys.executable, str(path)]
    else:
        command = [shutil.which("node") or "node", str(path)]
    result = subprocess.run(
        command,
        input=_jsonrpc_lines(),
        text=True,
        capture_output=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    responses = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    by_id = {response.get("id"): response for response in responses}
    assert by_id[1]["result"]["protocolVersion"] == "2025-06-18"
    assert "tools" in by_id[1]["result"]["capabilities"]
    assert by_id[2]["result"] == {}
    tools = by_id[3]["result"]["tools"]
    _assert_tools_list(tools)
    for token in ALL_TOKENS:
        assert token not in result.stdout


@pytest.mark.parametrize("server_name", ["mcp_server.py", "mcp_server.ts"])
async def test_mcp_server_works_with_real_mcp_client_session(
    exported: dict[str, Any], server_name: str
) -> None:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    path = exported["dir"] / server_name
    if server_name.endswith(".py"):
        command = sys.executable
        args = [str(path)]
    else:
        command = shutil.which("node") or "node"
        args = [str(path)]
    env = os.environ.copy()
    env["WIRE2MCP_COOKIE_W2M_SESS"] = TOK_SESSION
    env["WIRE2MCP_HEADER_AUTHORIZATION"] = TOK_WALLET
    env["WIRE2MCP_HEADER_X_RPC_TOKEN"] = TOK_RPC
    parameters = StdioServerParameters(command=command, args=args, env=env)
    async with (
        stdio_client(parameters) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        init_result = await session.initialize()
        assert init_result.server_info.name == "wire2mcp-mcp-server"
        listed = await session.list_tools()
        tools = [tool.model_dump(by_alias=True) for tool in listed.tools]
        _assert_tools_list(tools)


def test_generate_functions_return_strings_and_curl_command_supports_insecure() -> None:
    specs = _build_specs("http://127.0.0.1:9")
    config = ExportConfig(runtime="python", verify_ssl=False)
    assert generate_python_client(specs, config).endswith("\n")
    assert generate_ts_client(specs, config).endswith("\n")
    assert generate_mcp_python(specs, config).endswith("\n")
    assert generate_mcp_ts(specs, config).endswith("\n")
    commands = generate_curl_commands(specs, config)
    assert "--insecure" in commands
    bindings = extract_secret_bindings(specs)
    command = generate_curl_command(specs[0], bindings, insecure=True)
    assert command.startswith("curl -sS --http2 --insecure")
    assert "${WIRE2MCP_COOKIE_W2M_SESS}" in command
    assert TOK_SESSION not in command
    assert "x-app-client-id: w2m-web-prod-77" in command
    assert "/api/v2/orders/ord_1001" in command


def test_curl_cffi_and_httpx_engine_selection() -> None:
    specs = _build_specs("http://127.0.0.1:9")
    auto_client = generate_python_client(specs, ExportConfig(http_engine="auto"))
    assert "httpx.Client(http2=True" in auto_client
    assert 'curl_requests.Session(impersonate="chrome"' in auto_client
    curl_only = generate_python_client(specs, ExportConfig(http_engine="curl_cffi"))
    assert 'curl_requests.Session(impersonate="chrome"' in curl_only
    assert "import httpx" not in curl_only
    httpx_only = generate_python_client(specs, ExportConfig(http_engine="httpx"))
    assert "httpx.Client(http2=True" in httpx_only
    assert "curl_cffi" not in httpx_only


def _pb_varint(field_number: int, value: int) -> bytes:
    out = bytearray()
    key = field_number << 3
    while key >= 0x80:
        out.append((key & 0x7F) | 0x80)
        key >>= 7
    out.append(key)
    current = value
    while current >= 0x80:
        out.append((current & 0x7F) | 0x80)
        current >>= 7
    out.append(current)
    return bytes(out)


def _pb_bytes(field_number: int, payload: bytes) -> bytes:
    key = (field_number << 3) | 2
    out = bytearray()
    while key >= 0x80:
        out.append((key & 0x7F) | 0x80)
        key >>= 7
    out.append(key)
    length = len(payload)
    while length >= 0x80:
        out.append((length & 0x7F) | 0x80)
        length >>= 7
    out.append(length)
    out.extend(payload)
    return bytes(out)


def _proto_response() -> bytes:
    return (
        _pb_bytes(1, b"checkout-api")
        + _pb_varint(3, 2)
        + _pb_bytes(5, b"\x80\xff\x00\xfe\x12\x34")
        + _pb_bytes(6, b"tr_proto")
        + _pb_varint(100, 9)
    )


class _LiveHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _cookies(self) -> dict[str, str]:
        jar = SimpleCookie()
        jar.load(self.headers.get("cookie", ""))
        return {key: morsel.value for key, morsel in jar.items()}

    def _read_body(self) -> bytes:
        length = int(self.headers.get("content-length", "0"))
        return self.rfile.read(length) if length > 0 else b""

    def _reply(
        self,
        status: int,
        body: bytes,
        content_type: str = "application/json",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if headers:
            for key, value in headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload: Any, status: int = 200) -> None:
        self._reply(status, json.dumps(payload).encode("utf-8"))

    def _auth_failure(self) -> None:
        self._json({"error": "UNAUTHORIZED"}, status=401)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        if path == "/api/v2/catalog/items":
            if (
                self.headers.get("x-app-client-id") != "w2m-web-prod-77"
                or self._cookies().get("w2m_sess") != TOK_SESSION
            ):
                self._auth_failure()
                return
            if query.get("category") != ["electronics"]:
                self._json({"error": "INVALID_CATEGORY"}, status=400)
                return
            self._json(
                {
                    "category": "electronics",
                    "items": [{"sku": "EL-1001", "title": "USB-C Logic Analyzer 16ch"}],
                    "total_items": 3,
                    "trace_id": "tr_catalog",
                    "noise": "drop_me",
                }
            )
            return
        if path.startswith("/api/v2/orders/"):
            if (
                self.headers.get("x-app-client-id") != "w2m-web-prod-77"
                or self.headers.get("x-tenant-zone") != "ap-east-2"
                or self._cookies().get("w2m_sess") != TOK_SESSION
            ):
                self._auth_failure()
                return
            order_id = path.rsplit("/", 1)[-1]
            self._json(
                {
                    "id": order_id,
                    "status": "PAID",
                    "trace_id": "tr_order",
                    "noise": "drop_me",
                }
            )
            return
        if path == "/api/v2/events/stream":
            if self.headers.get("authorization") != f"Bearer {TOK_SSE}":
                self._auth_failure()
                return
            count = int(query.get("count", ["3"])[0])
            topic = query.get("topic", ["deployments"])[0]
            events: list[str] = []
            for index in range(1, count + 1):
                payload = {
                    "seq": index,
                    "topic": topic,
                    "stage": "done" if index == count else "chunk",
                }
                events.append(
                    f"id: {index}\nevent: status\ndata: {json.dumps(payload)}\n\n"
                )
            self._reply(
                200,
                "".join(events).encode("utf-8"),
                content_type="text/event-stream",
            )
            return
        if path == "/api/v2/health":
            self._json({"ok": True})
            return
        self._json({"error": "NOT_FOUND"}, status=404)

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        body = self._read_body()
        if path == "/api/v2/graphql":
            if (
                self.headers.get("authorization") != f"Bearer {TOK_GQL}"
                or self.headers.get("x-workspace-id") != "ws_alpha"
            ):
                self._auth_failure()
                return
            payload = json.loads(body.decode("utf-8"))
            operation = payload.get("operationName")
            variables = payload.get("variables", {})
            if operation == "GetProjectIssues":
                if variables.get("projectId") != "proj_42" or variables.get("limit") != 5:
                    self._json({"errors": [{"message": "BAD_VARIABLES"}]}, status=400)
                    return
                self._json(
                    {
                        "data": {
                            "projectIssues": [
                                {"id": "iss_1", "title": "Auth regression", "state": "OPEN"}
                            ]
                        },
                        "extensions": {"trace_id": "tr_gql"},
                    }
                )
                return
            if operation == "CreateIssueComment":
                self._json(
                    {
                        "data": {
                            "createIssueComment": {
                                "id": "cmt_1",
                                "issueId": variables.get("issueId"),
                                "body": variables.get("body"),
                                "created": True,
                            }
                        },
                        "extensions": {"trace_id": "tr_gql_mut"},
                    }
                )
                return
            self._json({"errors": [{"message": "UNKNOWN_OPERATION"}]}, status=400)
            return
        if path == "/api/v2/rpc/telemetry.v1.QueryMetrics":
            if self.headers.get("x-rpc-token") != TOK_RPC:
                self._json({"error": "UNAUTHORIZED"}, status=401)
                return
            if "protobuf" not in self.headers.get("content-type", ""):
                self._json({"error": "BAD_CONTENT_TYPE"}, status=415)
                return
            if len(body) < 5 or b"checkout-api" not in body:
                self._json({"error": "BAD_PROTO_BODY"}, status=400)
                return
            self._reply(
                200,
                _proto_response(),
                content_type="application/x-protobuf",
            )
            return
        if path == "/telemetry.v1.TelemetryService/QueryMetrics":
            if self.headers.get("x-rpc-token") != TOK_RPC:
                self._reply(200, b"", content_type="application/grpc-web+proto", headers={"grpc-status": "16"})
                return
            if "grpc-web" not in self.headers.get("content-type", ""):
                self._json({"error": "BAD_CONTENT_TYPE"}, status=415)
                return
            if len(body) < 7 or body[0] != 0:
                self._json({"error": "BAD_GRPC_FRAME"}, status=400)
                return
            proto = _proto_response()
            data_frame = b"\x00" + len(proto).to_bytes(4, "big") + proto
            trailer = b"grpc-status: 0\r\ngrpc-message: OK\r\n"
            trailer_frame = b"\x80" + len(trailer).to_bytes(4, "big") + trailer
            self._reply(
                200,
                data_frame + trailer_frame,
                content_type="application/grpc-web+proto",
                headers={"grpc-status": "0"},
            )
            return
        if path == "/api/v2/feedback":
            if "application/x-www-form-urlencoded" not in self.headers.get("content-type", ""):
                self._json({"error": "BAD_CONTENT_TYPE"}, status=415)
                return
            form = {key: values[0] for key, values in parse_qs(body.decode("utf-8")).items()}
            self._json({"ok": True, "received": form})
            return
        if path == "/api/v2/wallet/transfer":
            if self.headers.get("authorization") != f"Bearer {TOK_WALLET}":
                self._auth_failure()
                return
            if (
                self.headers.get("x-timestamp") != "1700000000000"
                or self.headers.get("x-nonce") != "nonce-123"
                or self.headers.get("x-signature") != "sig-456"
            ):
                self._json({"error": "MISSING_SIGNATURE_HEADERS"}, status=401)
                return
            payload = json.loads(body.decode("utf-8"))
            self._json(
                {
                    "transfer_id": "tx_1",
                    "status": "ACCEPTED",
                    "to_account": payload.get("to_account"),
                    "amount_cents": payload.get("amount_cents"),
                    "currency": payload.get("currency"),
                }
            )
            return
        self._json({"error": "NOT_FOUND"}, status=404)


@contextmanager
def _live_server() -> Any:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LiveHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _client_env(specs: list[EndpointSpec]) -> dict[str, str]:
    env = os.environ.copy()
    for binding in extract_secret_bindings(specs):
        env[binding.env_var] = binding.sample_value
    return env


def _run_generated_client(
    exported: dict[str, Any],
    runtime_kind: str,
    tool_name: str,
    arguments: dict[str, Any],
    base_url: str,
    extra_env: dict[str, str] | None = None,
) -> Any:
    bundle_dir: Path = exported["dir"]
    env = _client_env(exported["specs"])
    if extra_env:
        env.update(extra_env)
    if runtime_kind == "python":
        command = [
            sys.executable,
            str(bundle_dir / "client.py"),
            "--call",
            tool_name,
            "--args",
            json.dumps(arguments),
            "--base-url",
            base_url,
        ]
    else:
        command = [
            shutil.which("node") or "node",
            str(bundle_dir / "client.ts"),
            "--call",
            tool_name,
            "--args",
            json.dumps(arguments),
            "--base-url",
            base_url,
        ]
    result = subprocess.run(command, text=True, capture_output=True, env=env, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


def _write_signer_script(directory: Path) -> Path:
    path = directory / "signer.py"
    path.write_text(
        "import json, sys\n"
        "data = json.load(sys.stdin)\n"
        "assert 'authorization' in {k.lower() for k in data['headers']}\n"
        "json.dump({'headers': {'x-timestamp': '1700000000000', 'x-nonce': 'nonce-123', 'x-signature': 'sig-456'}, 'body_base64': data['body_base64']}, sys.stdout)\n",
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize("runtime_kind", ["python", "ts"])
def test_generated_clients_execute_live_protocol_requests(
    exported: dict[str, Any], runtime_kind: str
) -> None:
    signer_script = _write_signer_script(exported["dir"])
    signer_cmd = f"{sys.executable} {signer_script}"
    with _live_server() as base_url:
        catalog = _run_generated_client(
            exported,
            runtime_kind,
            "list_catalog_items",
            {"category": "electronics", "page": 1, "page_size": 2},
            base_url,
        )
        assert set(catalog) == {"items", "total_items", "trace_id"}
        assert catalog["total_items"] == 3
        assert catalog["items"][0]["sku"] == "EL-1001"

        order = _run_generated_client(
            exported, runtime_kind, "get_order", {"order_id": "ord_77"}, base_url
        )
        assert order == {"id": "ord_77", "status": "PAID", "trace_id": "tr_order"}

        gql_query = _run_generated_client(
            exported,
            runtime_kind,
            "get_project_issues",
            {"projectId": "proj_42", "states": ["OPEN"], "limit": 5},
            base_url,
        )
        assert gql_query["data"]["projectIssues"][0]["id"] == "iss_1"

        gql_mutation = _run_generated_client(
            exported,
            runtime_kind,
            "create_issue_comment",
            {"issueId": "iss_1", "body": "Looks good"},
            base_url,
        )
        assert set(gql_mutation) == {"data"}
        assert gql_mutation["data"]["createIssueComment"]["body"] == "Looks good"

        events = _run_generated_client(
            exported,
            runtime_kind,
            "stream_deployment_events",
            {"topic": "deployments", "count": 3},
            base_url,
        )
        assert isinstance(events, list) and len(events) == 3
        assert events[0]["event"] == "status"
        assert events[2]["data"]["stage"] == "done"

        proto_args = {
            "service_name": "checkout-api",
            "region": "us-west-1",
            "limit": 2,
            "sampling_rate": 0.5,
            "filter": {"window": {"start_epoch_ms": 1700000000000}},
            "client_build_rev": 9,
        }
        proto = _run_generated_client(
            exported, runtime_kind, "query_metrics_protobuf", proto_args, base_url
        )
        assert proto["status_code"] == 200
        assert any(
            entry.get("field") == 1 and entry.get("text") == "checkout-api"
            for entry in proto["protobuf"]
        )
        assert any(
            entry.get("field") == 3 and entry.get("value") == 2
            for entry in proto["protobuf"]
        )

        grpc = _run_generated_client(
            exported, runtime_kind, "query_metrics_grpc_web", proto_args, base_url
        )
        assert grpc["grpc_status"] == "0"
        assert len(grpc["frames"]) == 2
        assert any(
            entry.get("field") == 1 and entry.get("text") == "checkout-api"
            for entry in grpc["protobuf"]
        )

        feedback = _run_generated_client(
            exported,
            runtime_kind,
            "submit_feedback",
            {"title": "Great", "rating": 5, "comment": "nice"},
            base_url,
        )
        assert feedback["ok"] is True
        assert feedback["received"] == {
            "channel": "web",
            "title": "Great",
            "rating": "5",
            "comment": "nice",
        }

        wallet = _run_generated_client(
            exported,
            runtime_kind,
            "wallet_transfer",
            {
                "from_account": "acc_1",
                "to_account": "acc_2",
                "amount_cents": 2500,
                "currency": "EUR",
            },
            base_url,
            extra_env={"WIRE2MCP_SIGNER_CMD": signer_cmd},
        )
        assert wallet["status"] == "ACCEPTED"
        assert wallet["to_account"] == "acc_2"
        assert wallet["amount_cents"] == 2500
        assert wallet["currency"] == "EUR"

        health = _run_generated_client(
            exported, runtime_kind, "browser_tls_health", {}, base_url
        )
        assert health == {"ok": True}


@pytest.mark.parametrize("runtime_kind", ["python", "ts"])
def test_mcp_servers_handle_tools_call(
    exported: dict[str, Any], runtime_kind: str
) -> None:
    with _live_server() as base_url:
        env = _client_env(exported["specs"])
        env["WIRE2MCP_BASE_URL"] = base_url
        if runtime_kind == "python":
            command = [sys.executable, str(exported["dir"] / "mcp_server.py")]
        else:
            command = [shutil.which("node") or "node", str(exported["dir"] / "mcp_server.ts")]
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "wire2mcp-test", "version": "0.1.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "list_catalog_items",
                    "arguments": {"category": "electronics"},
                },
            },
        ]
        payload = "".join(json.dumps(message) + "\n" for message in messages)
        result = subprocess.run(
            command,
            input=payload,
            text=True,
            capture_output=True,
            env=env,
            timeout=60,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        responses = {
            response.get("id"): response
            for response in (json.loads(line) for line in result.stdout.splitlines() if line.strip())
        }
        call_result = responses[2]["result"]
        assert call_result["isError"] is False
        body = json.loads(call_result["content"][0]["text"])
        assert set(body) == {"items", "total_items", "trace_id"}
        assert body["items"][0]["sku"] == "EL-1001"
        for token in ALL_TOKENS:
            assert token not in result.stdout


def _pb_entries(data: bytes) -> list[tuple[int, int, Any, int]]:
    entries: list[tuple[int, int, Any, int]] = []
    pos = 0

    def read_varint() -> tuple[int, int]:
        nonlocal pos
        result = 0
        shift = 0
        start = pos
        while pos < len(data):
            byte = data[pos]
            pos += 1
            result |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                return result, pos - start
            shift += 7
            if shift > 63:
                raise ValueError("varint too long")
        raise ValueError("truncated varint")

    while pos < len(data):
        key, _ = read_varint()
        field_number = key >> 3
        wire_type = key & 7
        if wire_type == 0:
            value, size = read_varint()
            entries.append((field_number, wire_type, value, size))
        elif wire_type == 1:
            payload = data[pos : pos + 8]
            pos += 8
            entries.append((field_number, wire_type, payload, 8))
        elif wire_type == 2:
            length, _ = read_varint()
            payload = data[pos : pos + length]
            pos += length
            entries.append((field_number, wire_type, payload, length))
        elif wire_type == 5:
            payload = data[pos : pos + 4]
            pos += 4
            entries.append((field_number, wire_type, payload, 4))
        else:
            raise ValueError(f"unsupported wire type {wire_type}")
    return entries


def _minimal_spec(
    tool_name: str,
    *,
    base_url: str = "http://127.0.0.1:9",
    path_template: str = "/api/v2/test",
    method: str = "POST",
    protocol: Any = "json",
    request_content_type: str = "application/json",
    response_content_type: str = "application/json",
    params: tuple[ParamSpec, ...] = (),
    graphql_operation: str | None = None,
    graphql_query: str | None = None,
    sample_request_body_raw: bytes = b"",
) -> EndpointSpec:
    return EndpointSpec(
        endpoint_id=f"ep_{tool_name}",
        tool_name=tool_name,
        description=f"Synthetic endpoint {tool_name}",
        method=method,
        base_url=base_url,
        path_template=path_template,
        protocol=protocol,
        request_content_type=request_content_type,
        response_content_type=response_content_type,
        graphql_operation=graphql_operation,
        graphql_query=graphql_query,
        params=params,
        request_schema=None,
        response_schema=None,
        response_projection=(),
        ablation=_ablation(),
        annotations=WRITE_SAFE,
        sample_request_body_raw=sample_request_body_raw,
    )


def test_extract_bindings_covers_every_credential_location() -> None:
    str_schema = SchemaNode(kind="string")
    secret_values = {
        "path": "sk_live_path_1234567890abcdef",
        "query": "sk_live_query_1234567890abcdef",
        "header": "Bearer sk_live_header_1234567890abcdef",
        "cookie": "w2m_cookie_1234567890abcdef",
        "body": "sk_live_body_1234567890abcdef",
    }
    spec = _minimal_spec(
        "all_locations",
        path_template="/v1/{tenant_token}/run",
        params=(
            _param(
                "tenant_token",
                "path",
                "credential",
                str_schema,
                required=True,
                example_values=(secret_values["path"],),
            ),
            _param(
                "api_key",
                "query",
                "credential",
                str_schema,
                required=True,
                example_values=(secret_values["query"],),
            ),
            _param(
                "authorization",
                "header",
                "credential",
                str_schema,
                required=True,
                example_values=(secret_values["header"],),
            ),
            _param(
                "w2m_sess",
                "cookie",
                "credential",
                str_schema,
                required=True,
                example_values=(secret_values["cookie"],),
            ),
            _param(
                "password",
                "body",
                "credential",
                str_schema,
                required=True,
                example_values=(secret_values["body"],),
            ),
            _param("name", "body", "variable", str_schema, required=True, example_values=("widget",)),
        ),
    )
    bindings = extract_secret_bindings([spec])
    by_env = {binding.env_var: binding for binding in bindings}
    assert set(by_env) == {
        "WIRE2MCP_PATH_TENANT_TOKEN",
        "WIRE2MCP_QUERY_API_KEY",
        "WIRE2MCP_HEADER_AUTHORIZATION",
        "WIRE2MCP_COOKIE_W2M_SESS",
        "WIRE2MCP_BODY_PASSWORD",
    }
    assert by_env["WIRE2MCP_HEADER_AUTHORIZATION"].prefix == "Bearer "
    assert by_env["WIRE2MCP_PATH_TENANT_TOKEN"].sample_value == secret_values["path"]
    assert by_env["WIRE2MCP_QUERY_API_KEY"].sample_value == secret_values["query"]
    assert by_env["WIRE2MCP_BODY_PASSWORD"].sample_value == secret_values["body"]

    config = ExportConfig(runtime="both")
    for text in (
        generate_python_client([spec], config),
        generate_ts_client([spec], config),
        generate_mcp_python([spec], config),
        generate_mcp_ts([spec], config),
        generate_curl_commands([spec], config),
    ):
        for value in secret_values.values():
            assert value.removeprefix("Bearer ") not in text
            assert value not in text
        for env_var in by_env:
            assert env_var in text or env_var.split("_")[-1] in text


def test_scanner_rejects_urls_graphql_and_encoded_secret_forms() -> None:
    secret = TOK_GQL
    encoded_forms = {
        "plain": secret,
        "urlencoded": quote(secret, safe=""),
        "full_percent": "".join(f"%{byte:02x}" for byte in secret.encode()),
        "base64": base64.b64encode(secret.encode()).decode(),
        "hex_escaped": "".join(f"\\x{byte:02x}" for byte in secret.encode()),
        "hex_0x": ", ".join(f"0x{byte:02x}" for byte in secret.encode()),
        "decimal": ", ".join(str(byte) for byte in secret.encode()),
    }
    assert scan_for_leaked_secrets(f"https://api.example.com/v2?api_key={secret}")
    assert scan_for_leaked_secrets(f"https://api.example.com/hooks/{secret}")
    assert scan_for_leaked_secrets('mutation Login { login(password: "hunter2") { token } }')
    assert scan_for_leaked_secrets('{"client_secret": "super-value"}')
    assert scan_for_leaked_secrets('{"api_key": "value-12345"}')
    assert scan_for_leaked_secrets("https://api.example.com/v2?api_key=Zx9Qw2Er7Ty4Ui8Op5")
    for label, form in encoded_forms.items():
        assert scan_for_leaked_secrets(f"payload = {form}", [secret]), label
    bindings = [
        SecretBinding(
            env_var="WIRE2MCP_HEADER_AUTHORIZATION",
            location="header",
            name="authorization",
            prefix="Bearer ",
            sample_value=secret,
        )
    ]
    for form in encoded_forms.values():
        with pytest.raises(SecretLeakError):
            assert_no_leaks({"client.py": f"leaked = {form}"}, bindings)

    clean_texts = [
        "def snake_case_identifier_name(pascal_case_name):\n    return 1\n",
        'env = os.environ["WIRE2MCP_HEADER_AUTHORIZATION"]\n',
        'schema = {"type": "string", "contentEncoding": "base64", "properties": {"heading": {}}}\n',
        "cookie_name = \"w2m_sess\"\n",
        'api_key = os.environ["WIRE2MCP_QUERY_API_KEY"]\n',
    ]
    for text in clean_texts:
        assert scan_for_leaked_secrets(text, []) == [], text


def test_curl_shell_injection_literals_are_inert(tmp_path: Path) -> None:
    str_schema = SchemaNode(kind="string")
    marker = tmp_path / "w2m_pwned_marker"
    injection = f"$(touch {marker})"
    spec = _minimal_spec(
        "injection_probe",
        method="GET",
        protocol="json",
        request_content_type="",
        path_template="/api/v2/items/{item_id}",
        params=(
            _param(
                "w2m_sess",
                "cookie",
                "credential",
                str_schema,
                required=True,
                example_values=(TOK_SESSION,),
            ),
            _param(
                "lang",
                "cookie",
                "constant",
                str_schema,
                required=True,
                default_value=injection,
            ),
            _param(
                "x-trace",
                "header",
                "variable",
                str_schema,
                required=False,
                default_value="trace_1",
            ),
            _param(
                "item_id",
                "path",
                "variable",
                str_schema,
                required=True,
                default_value="item_7",
            ),
            _param(
                "note",
                "query",
                "variable",
                str_schema,
                required=False,
                example_values=("hello",),
            ),
        ),
    )
    config = ExportConfig(runtime="python")
    out_dir = tmp_path / "bundle"
    files = export_bundle([spec], out_dir, config)
    commands = files["commands.sh"].read_text(encoding="utf-8")
    assert injection in commands
    assert "x-trace" in commands and "lang=" in commands
    syntax = _run(["bash", "-n", str(files["commands.sh"])])
    assert syntax.returncode == 0, syntax.stdout + syntax.stderr

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    log_path = tmp_path / "curl_args.log"
    fake_curl = fake_bin / "curl"
    fake_curl.write_text(
        "#!/usr/bin/env bash\n"
        f'printf "%s\\n" "$*" > {log_path}\n'
        "exit 0\n",
        encoding="utf-8",
    )
    fake_curl.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
    env["WIRE2MCP_COOKIE_W2M_SESS"] = TOK_SESSION
    execution = _run(["bash", str(files["commands.sh"])], env=env)
    assert execution.returncode == 0, execution.stdout + execution.stderr
    assert not marker.exists()
    assert injection in log_path.read_text(encoding="utf-8")

    bindings = extract_secret_bindings([spec])
    env_template = render_env_template(
        [
            SecretBinding(
                env_var="WIRE2MCP_COOKIE_W2M_SESS",
                location="cookie",
                name="w2m_sess",
                sample_value=injection,
            )
        ],
        include_values=True,
    )
    assert "WIRE2MCP_COOKIE_W2M_SESS='" + injection.replace("'", "'\\''") + "'" in env_template
    assert bindings


def test_curl_json_post_sse_renders_body_and_variable_cookie_header() -> None:
    str_schema = SchemaNode(kind="string")
    spec = _minimal_spec(
        "stream_with_json",
        method="POST",
        protocol="sse",
        request_content_type="application/json",
        response_content_type="text/event-stream",
        path_template="/api/v2/events",
        params=(
            _param("topic", "body", "variable", str_schema, required=True, default_value="deploy"),
            _param(
                "password",
                "body",
                "credential",
                str_schema,
                required=True,
                example_values=(TOK_GQL,),
            ),
            _param("x-trace", "header", "variable", str_schema, required=False, default_value="tr_9"),
            _param("lang", "cookie", "variable", str_schema, required=False, default_value="en"),
        ),
    )
    bindings = extract_secret_bindings([spec])
    command = generate_curl_command(spec, bindings)
    assert "--data" in command
    assert '"topic":"deploy"' in command
    assert "${WIRE2MCP_BODY_PASSWORD}" in command
    assert TOK_GQL not in command
    assert "x-trace: tr_9" in command
    assert "lang=en" in command
    assert "application/json" in command

    commands = generate_curl_commands([spec], ExportConfig(runtime="python"))
    assert "--data" in commands
    assert '"topic"' in commands
    assert "${WIRE2MCP_BODY_PASSWORD}" in commands
    assert TOK_GQL not in commands
    assert "x-trace" in commands and "lang=" in commands


def test_generated_clients_do_not_embed_sensitive_sample_bodies_or_defaults(tmp_path: Path) -> None:
    str_schema = SchemaNode(kind="string")
    secret = TOK_RPC
    proto_spec = _minimal_spec(
        "proto_credential",
        protocol="protobuf",
        request_content_type="application/x-protobuf",
        response_content_type="application/x-protobuf",
        params=(
            _param(
                "service",
                "body",
                "variable",
                str_schema,
                required=True,
                example_values=("checkout-api",),
            ),
            _param(
                "api_secret",
                "body",
                "credential",
                SchemaNode(kind="string", wire_field_number=2, wire_type=2),
                required=True,
                example_values=(secret,),
            ),
        ),
        sample_request_body_raw=_pb_bytes(1, b"captured") + _pb_bytes(2, secret.encode()),
    )
    text_spec = _minimal_spec(
        "text_sample",
        protocol="text",
        request_content_type="text/plain; charset=utf-8",
        response_content_type="text/plain",
        params=(
            _param(
                "authorization",
                "header",
                "credential",
                str_schema,
                required=True,
                example_values=(f"Bearer {secret}",),
            ),
            _param(
                "password",
                "body",
                "variable",
                str_schema,
                required=False,
                default_value=secret,
                example_values=(secret,),
            ),
        ),
        sample_request_body_raw=(
            f'token="{secret}"\n'.encode()
        ),
    )
    config = ExportConfig(runtime="both")
    out_dir = tmp_path / "bundle"
    files = export_bundle([proto_spec, text_spec], out_dir, config)
    for name, path in files.items():
        text = path.read_text(encoding="utf-8")
        assert secret not in text, name
        assert base64.b64encode(secret.encode()).decode() not in text, name
        assert ", ".join(str(byte) for byte in secret.encode()) not in text, name
        assert ", ".join(f"0x{byte:02x}" for byte in secret.encode()) not in text, name
        assert "".join(f"\\x{byte:02x}" for byte in secret.encode()) not in text, name
    assert_no_leaks(
        {name: path.read_text(encoding="utf-8") for name, path in files.items()},
        extract_secret_bindings([proto_spec, text_spec]),
    )
    assert "_merge_proto_fields" in files["client.py"].read_text(encoding="utf-8")
    assert "_merge_proto_fields" in files["client.ts"].read_text(encoding="utf-8")


class _CaptureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    captured: list[bytes] = []

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("content-length", "0"))
        type(self).captured.append(self.rfile.read(length) if length > 0 else b"")
        body = _pb_bytes(1, b"ok")
        self.send_response(200)
        self.send_header("Content-Type", "application/x-protobuf")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.mark.parametrize("runtime_kind", ["python", "ts"])
def test_protobuf_override_negative_varint_and_int64_precision(
    tmp_path: Path, runtime_kind: str
) -> None:
    spec = _minimal_spec(
        "proto_probe",
        protocol="protobuf",
        request_content_type="application/x-protobuf",
        response_content_type="application/x-protobuf",
        params=(
            _param(
                "values",
                "body",
                "variable",
                SchemaNode(
                    kind="array",
                    wire_field_number=1,
                    wire_type=2,
                    items=SchemaNode(kind="string"),
                ),
                required=True,
            ),
            _param(
                "delta",
                "body",
                "variable",
                SchemaNode(kind="integer", wire_field_number=2, wire_type=0),
                required=True,
            ),
            _param(
                "big",
                "body",
                "variable",
                SchemaNode(kind="integer", wire_field_number=3, wire_type=0),
                required=True,
            ),
        ),
        sample_request_body_raw=_pb_bytes(1, b"a") + _pb_bytes(1, b"b") + _pb_bytes(4, b"keep"),
    )
    out_dir = tmp_path / "bundle"
    config = ExportConfig(runtime="both")
    files = export_bundle([spec], out_dir, config)
    assert files["client.py"].exists() and files["client.ts"].exists()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _CaptureHandler)
    _CaptureHandler.captured = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        base_url = f"http://{host}:{port}"
        exported_like = {"dir": out_dir, "specs": [spec], "config": config}
        result = _run_generated_client(
            exported_like,
            runtime_kind,
            "proto_probe",
            {"values": ["z"], "delta": -7, "big": "1234567890123456789"},
            base_url,
        )
        assert result["protobuf"][0]["text"] == "ok"
        assert len(_CaptureHandler.captured) == 1
        entries = _pb_entries(_CaptureHandler.captured[0])
        field1 = [entry for entry in entries if entry[0] == 1]
        assert len(field1) == 1
        assert field1[0][2] == b"z"
        field2 = [entry for entry in entries if entry[0] == 2]
        assert len(field2) == 1
        assert field2[0][2] == (1 << 64) - 7
        assert field2[0][3] == 10
        field3 = [entry for entry in entries if entry[0] == 3]
        assert len(field3) == 1
        assert field3[0][2] == 1234567890123456789
        field4 = [entry for entry in entries if entry[0] == 4]
        assert len(field4) == 1 and field4[0][2] == b"keep"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("runtime_kind", ["python", "ts"])
def test_grpc_web_text_segmented_base64_decodes_trailers(
    tmp_path: Path, runtime_kind: str
) -> None:
    payload = _proto_response()
    data_frame = b"\x00" + len(payload).to_bytes(4, "big") + payload
    trailer = b"grpc-status: 0\r\ngrpc-message: OK\r\n"
    trailer_frame = b"\x80" + len(trailer).to_bytes(4, "big") + trailer
    segmented = base64.b64encode(data_frame) + base64.b64encode(trailer_frame)

    class _GrpcTextHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length", "0"))
            if length > 0:
                self.rfile.read(length)
            body = segmented
            self.send_response(200)
            self.send_header("Content-Type", "application/grpc-web-text+proto")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    spec = _minimal_spec(
        "grpc_text_probe",
        protocol="grpc-web-text",
        request_content_type="application/grpc-web-text+proto",
        response_content_type="application/grpc-web-text+proto",
        path_template="/probe.Service/Method",
        params=(),
    )
    out_dir = tmp_path / "bundle"
    config = ExportConfig(runtime="both")
    export_bundle([spec], out_dir, config)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _GrpcTextHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        base_url = f"http://{host}:{port}"
        result = _run_generated_client(
            {"dir": out_dir, "specs": [spec], "config": config},
            runtime_kind,
            "grpc_text_probe",
            {},
            base_url,
        )
        assert result["grpc_status"] == "0"
        assert len(result["frames"]) == 2
        assert result["frames"][1]["trailers"]["grpc-message"] == "OK"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_comment_and_code_injection_via_param_names_is_inert(tmp_path: Path) -> None:
    marker = tmp_path / "w2m_comment_pwned"
    injection_name = f'bad"\n$(touch {marker})\n"""%0A'
    str_schema = SchemaNode(kind="string")
    spec = _minimal_spec(
        "comment_injection",
        method="POST",
        protocol="json",
        path_template="/api/v2/comment-inject",
        params=(
            _param(
                injection_name,
                "header",
                "credential",
                str_schema,
                required=True,
                example_values=("tok_header_secret_123456",),
            ),
            _param(
                f"q{injection_name}",
                "query",
                "variable",
                str_schema,
                required=False,
            ),
            _param(
                f"b{injection_name}",
                "body",
                "variable",
                str_schema,
                required=False,
            ),
        ),
    )
    out_dir = tmp_path / "comment_bundle"
    files = export_bundle(
        [spec], out_dir, ExportConfig(runtime="both", verify_ssl=True)
    )
    for name in ("client.py", "mcp_server.py"):
        compile(files[name].read_text(encoding="utf-8"), name, "exec")

    tsc = shutil.which("tsc") or "tsc"
    for name in ("client.ts", "mcp_server.ts"):
        checked = _run(
            [tsc, "--noEmit", "--strict", str(files[name])], cwd=out_dir
        )
        assert checked.returncode == 0, name + "\n" + checked.stdout + checked.stderr

    env_example = files[".env.example"]
    sourced = _run(
        ["bash", "-c", 'source "$1"', "bash", str(env_example)]
    )
    assert sourced.returncode == 0, sourced.stdout + sourced.stderr
    assert not marker.exists()

    syntax = _run(["bash", "-n", str(files["commands.sh"])])
    assert syntax.returncode == 0, syntax.stdout + syntax.stderr

    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    fake_curl = fake_bin / "curl"
    fake_curl.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    fake_curl.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
    for binding in extract_secret_bindings([spec]):
        env[binding.env_var] = binding.sample_value or "value"
    execution = _run(
        ["bash", str(files["commands.sh"]), "comment_injection"],
        cwd=out_dir,
        env=env,
    )
    assert execution.returncode == 0, execution.stdout + execution.stderr
    assert not marker.exists()


def test_short_credential_names_scrubbed_in_graphql_and_never_leak(
    tmp_path: Path,
) -> None:
    for key in ("pass", "pwd", "pin"):
        query = f'mutation Login {{ login({key}: "hunter2") {{ token }} }}'
        assert scan_for_leaked_secrets(query), key
        redacted = scrub_secret_text(query, [])
        assert "hunter2" not in redacted, redacted
        assert "<redacted>" in redacted

    secret_values = {
        "pass": "inline-pass-secret-1111",
        "pwd": "inline-pwd-secret-2222",
        "pin": "inline-pin-secret-3333",
    }
    query = (
        "mutation Login { login("
        f'pass: "{secret_values["pass"]}", '
        f'pwd: "{secret_values["pwd"]}", '
        f'pin: "{secret_values["pin"]}"'
        ") { token } }"
    )
    str_schema = SchemaNode(kind="string")
    spec = _minimal_spec(
        "login_graphql",
        method="POST",
        protocol="graphql",
        path_template="/api/v2/graphql",
        graphql_operation="Login",
        graphql_query=query,
        params=tuple(
            _param(
                name,
                "body",
                "credential",
                str_schema,
                required=True,
                example_values=(value,),
            )
            for name, value in secret_values.items()
        ),
    )
    out_dir = tmp_path / "short_cred_bundle"
    files = export_bundle(
        [spec], out_dir, ExportConfig(runtime="both", verify_ssl=True)
    )
    for name, path in files.items():
        text = path.read_text(encoding="utf-8")
        for secret in secret_values.values():
            assert secret not in text, f"{name} leaked {secret}"
        if name in ("client.py", "client.ts"):
            assert "<redacted>" in text, name
            assert "WIRE2MCP_BODY_PASS" in text
            assert "WIRE2MCP_BODY_PWD" in text
            assert "WIRE2MCP_BODY_PIN" in text
    assert scan_for_leaked_secrets(query, list(secret_values.values()))

    env = _client_env([spec])
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "wire2mcp-test", "version": "0.1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    payload = "".join(json.dumps(message) + "\n" for message in messages)
    for server_name, command in (
        ("mcp_server.py", [sys.executable, str(out_dir / "mcp_server.py")]),
        (
            "mcp_server.ts",
            [shutil.which("node") or "node", str(out_dir / "mcp_server.ts")],
        ),
    ):
        result = subprocess.run(
            command,
            cwd=str(out_dir),
            env=env,
            input=payload,
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, server_name + result.stdout + result.stderr
        for secret in secret_values.values():
            assert secret not in result.stdout
        responses = {
            response.get("id"): response
            for response in (
                json.loads(line)
                for line in result.stdout.splitlines()
                if line.strip()
            )
        }
        tools = responses[2]["result"]["tools"]
        assert tools
        for tool in tools:
            assert tool["inputSchema"]["properties"] == {}
            serialized = json.dumps(tool)
            for secret in secret_values.values():
                assert secret not in serialized


@pytest.mark.parametrize("runtime_kind", ["python", "ts"])
def test_protobuf_repeated_string_client_roundtrip(
    tmp_path: Path, runtime_kind: str
) -> None:
    spec = _minimal_spec(
        "proto_repeated_tags",
        protocol="protobuf",
        request_content_type="application/x-protobuf",
        response_content_type="application/x-protobuf",
        params=(
            _param(
                "tags",
                "body",
                "variable",
                SchemaNode(
                    kind="array",
                    items=SchemaNode(kind="string"),
                    wire_field_number=5,
                    wire_type=2,
                ),
                required=False,
                default_value=["tag-a", "tag-b", "tag-c"],
                example_values=(["tag-a", "tag-b", "tag-c"],),
            ),
        ),
        sample_request_body_raw=b"",
    )
    out_dir = tmp_path / "repeated_bundle"
    export_bundle([spec], out_dir, ExportConfig(runtime="both"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CaptureHandler)
    _CaptureHandler.captured = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        base_url = f"http://{host}:{port}"
        _run_generated_client(
            {"dir": out_dir, "specs": [spec], "config": ExportConfig(runtime="both")},
            runtime_kind,
            "proto_repeated_tags",
            {},
            base_url,
        )
        assert len(_CaptureHandler.captured) == 1
        entries = _pb_entries(_CaptureHandler.captured[0])
        repeated = [
            entry[2]
            for entry in entries
            if entry[0] == 5 and entry[1] == 2
        ]
        assert repeated == [b"tag-a", b"tag-b", b"tag-c"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("runtime_kind", ["python", "ts"])
def test_protobuf_large_int64_and_unsigned_varint_precision(
    tmp_path: Path, runtime_kind: str
) -> None:
    unsigned_max_minus_seven = 18446744073709551609
    unsafe_positive = 9007199254740993
    spec = _minimal_spec(
        "proto_big_ints",
        protocol="protobuf",
        request_content_type="application/x-protobuf",
        response_content_type="application/x-protobuf",
        params=(
            _param(
                "u64_default",
                "body",
                "variable",
                SchemaNode(kind="integer", wire_field_number=1, wire_type=0),
                required=False,
                default_value=unsigned_max_minus_seven,
            ),
            _param(
                "i64_default",
                "body",
                "variable",
                SchemaNode(kind="integer", wire_field_number=2, wire_type=0),
                required=False,
                default_value=unsafe_positive,
            ),
            _param(
                "neg_arg",
                "body",
                "variable",
                SchemaNode(kind="integer", wire_field_number=3, wire_type=0),
                required=True,
            ),
            _param(
                "u64_arg",
                "body",
                "variable",
                SchemaNode(kind="integer", wire_field_number=4, wire_type=0),
                required=True,
            ),
            _param(
                "i64_arg",
                "body",
                "variable",
                SchemaNode(kind="integer", wire_field_number=5, wire_type=0),
                required=True,
            ),
        ),
        sample_request_body_raw=b"",
    )
    out_dir = tmp_path / "bigint_bundle"
    files = export_bundle([spec], out_dir, ExportConfig(runtime="both"))
    ts_text = files["client.ts"].read_text(encoding="utf-8")
    assert '"18446744073709551609"' in ts_text
    assert '"9007199254740993"' in ts_text
    assert "function _parseJsonPreserveBigInt" in ts_text
    assert "number | string | bigint" in ts_text

    if runtime_kind == "ts":
        server = ThreadingHTTPServer(("127.0.0.1", 0), _CaptureHandler)
        _CaptureHandler.captured = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address[:2]
            base_url = f"http://{host}:{port}"
            exported_like = {
                "dir": out_dir,
                "specs": [spec],
                "config": ExportConfig(runtime="both"),
            }
            arguments = {
                "neg_arg": -7,
                "u64_arg": unsigned_max_minus_seven,
                "i64_arg": unsafe_positive,
            }
            _run_generated_client(
                exported_like,
                "ts",
                "proto_big_ints",
                arguments,
                base_url,
            )
            assert len(_CaptureHandler.captured) == 1
            entries = _pb_entries(_CaptureHandler.captured[0])
            values = {
                entry[0]: entry[2] for entry in entries if entry[1] == 0
            }
            assert values[1] == unsigned_max_minus_seven
            assert values[2] == unsafe_positive
            assert values[3] == unsigned_max_minus_seven
            assert values[4] == unsigned_max_minus_seven
            assert values[5] == unsafe_positive

            _CaptureHandler.captured = []
            env = _client_env([spec])
            env["WIRE2MCP_BASE_URL"] = base_url
            raw_arguments = (
                '{"neg_arg": -7, "u64_arg": 18446744073709551609, '
                '"i64_arg": 9007199254740993}'
            )
            messages = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {
                            "name": "wire2mcp-test",
                            "version": "0.1.0",
                        },
                    },
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                (
                    '{"jsonrpc": "2.0", "id": 2, "method": "tools/call", '
                    '"params": {"name": "proto_big_ints", "arguments": '
                    + raw_arguments
                    + "}}"
                ),
            ]
            payload = "\n".join(
                message if isinstance(message, str) else json.dumps(message)
                for message in messages
            ) + "\n"
            result = subprocess.run(
                [
                    shutil.which("node") or "node",
                    str(out_dir / "mcp_server.ts"),
                ],
                cwd=str(out_dir),
                env=env,
                input=payload,
                text=True,
                capture_output=True,
                timeout=60,
                check=False,
            )
            assert result.returncode == 0, result.stdout + result.stderr
            responses = {
                response.get("id"): response
                for response in (
                    json.loads(line)
                    for line in result.stdout.splitlines()
                    if line.strip()
                )
            }
            assert responses[2]["result"]["isError"] is False
            assert len(_CaptureHandler.captured) == 1
            entries = _pb_entries(_CaptureHandler.captured[0])
            values = {
                entry[0]: entry[2] for entry in entries if entry[1] == 0
            }
            assert values == {
                1: unsigned_max_minus_seven,
                2: unsafe_positive,
                3: unsigned_max_minus_seven,
                4: unsigned_max_minus_seven,
                5: unsafe_positive,
            }
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def test_verify_exported_bundle_accepts_empty_json_list_and_object(
    tmp_path: Path,
) -> None:
    class _EmptyJsonHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            body = b"[]" if urlsplit(self.path).path == "/empty-list" else b"{}"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _EmptyJsonHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        base_url = f"http://{host}:{port}"
        specs = [
            replace(
                _minimal_spec(
                    "get_empty_list",
                    base_url=base_url,
                    method="GET",
                    protocol="json",
                    request_content_type="",
                    response_content_type="application/json",
                    path_template="/empty-list",
                    params=(),
                ),
                sample_response_body_raw=b"[]",
                sample_response_status=200,
            ),
            replace(
                _minimal_spec(
                    "get_empty_object",
                    base_url=base_url,
                    method="GET",
                    protocol="json",
                    request_content_type="",
                    response_content_type="application/json",
                    path_template="/empty-object",
                    params=(),
                ),
                sample_response_body_raw=b"{}",
                sample_response_status=200,
            ),
        ]
        out_dir = tmp_path / "empty_json_bundle"
        export_bundle(specs, out_dir, ExportConfig(runtime="both"))
        report = verify_exported_bundle(
            specs, out_dir, timeout=20.0, insecure=True
        )
        assert report.passed, "\n".join(
            f"{check.target} {check.tool_name}: {check.detail}"
            for check in report.checks
            if not check.passed
        )
        expected = {
            ("client.py", "get_empty_list"),
            ("client.ts", "get_empty_list"),
            ("commands.sh", "get_empty_list"),
            ("mcp_server.py", "get_empty_list"),
            ("mcp_server.ts", "get_empty_list"),
            ("client.py", "get_empty_object"),
            ("client.ts", "get_empty_object"),
            ("commands.sh", "get_empty_object"),
            ("mcp_server.py", "get_empty_object"),
            ("mcp_server.ts", "get_empty_object"),
        }
        replayed = {
            (check.target, check.tool_name)
            for check in report.replay_checks
            if check.passed
        }
        assert expected <= replayed
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_commands_sh_url_query_and_json_credential_encoding(tmp_path: Path) -> None:
    class _EncodingHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        requests: list[tuple[str, str, bytes]] = []

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _reply(self) -> None:
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            type(self).requests.append((self.command, self.path, b""))
            self._reply()

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            type(self).requests.append((self.command, self.path, raw))
            self._reply()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _EncodingHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        base_url = f"http://{host}:{port}"
        str_schema = SchemaNode(kind="string")
        search_spec = _minimal_spec(
            "search_secure",
            base_url=base_url,
            method="GET",
            protocol="json",
            request_content_type="",
            response_content_type="application/json",
            path_template="/api/v2/search",
            params=(
                _param(
                    "api_key",
                    "query",
                    "credential",
                    str_schema,
                    required=True,
                    example_values=("a+b&c=d",),
                ),
            ),
        )
        password_value = 'p"a\\s'
        login_spec = _minimal_spec(
            "login_secure",
            base_url=base_url,
            method="POST",
            protocol="json",
            request_content_type="application/json",
            response_content_type="application/json",
            path_template="/api/v2/login",
            params=(
                _param(
                    "username",
                    "body",
                    "variable",
                    str_schema,
                    required=True,
                    example_values=("alice",),
                ),
                _param(
                    "password",
                    "body",
                    "credential",
                    str_schema,
                    required=True,
                    example_values=(password_value,),
                ),
            ),
        )
        out_dir = tmp_path / "encoding_bundle"
        files = export_bundle(
            [search_spec, login_spec], out_dir, ExportConfig(runtime="both")
        )
        commands_text = files["commands.sh"].read_text(encoding="utf-8")
        assert "_w2m_json_str()" in commands_text
        assert "--url-query" in commands_text
        syntax = _run(["bash", "-n", str(files["commands.sh"])])
        assert syntax.returncode == 0, syntax.stdout + syntax.stderr

        env = os.environ.copy()
        for binding in extract_secret_bindings([search_spec, login_spec]):
            env[binding.env_var] = binding.sample_value
        curl_home = tmp_path / "curlhome"
        curl_home.mkdir()
        (curl_home / ".curlrc").write_text('noproxy = "*"\n', encoding="utf-8")
        (curl_home / "curlrc").write_text('noproxy = "*"\n', encoding="utf-8")
        env["CURL_HOME"] = str(curl_home)
        env["XDG_CONFIG_HOME"] = str(curl_home)
        env["HOME"] = str(curl_home)
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env.pop(key, None)

        _EncodingHandler.requests = []
        get_result = _run(
            ["bash", str(files["commands.sh"]), "search_secure"],
            cwd=out_dir,
            env=env,
        )
        assert get_result.returncode == 0, get_result.stdout + get_result.stderr
        assert len(_EncodingHandler.requests) == 1
        method, path, _body = _EncodingHandler.requests[0]
        assert method == "GET"
        parsed = urlsplit(path)
        assert parsed.path == "/api/v2/search"
        query = parse_qs(parsed.query, keep_blank_values=True)
        assert query == {"api_key": ["a+b&c=d"]}

        _EncodingHandler.requests = []
        post_result = _run(
            ["bash", str(files["commands.sh"]), "login_secure"],
            cwd=out_dir,
            env=env,
        )
        assert post_result.returncode == 0, post_result.stdout + post_result.stderr
        assert len(_EncodingHandler.requests) == 1
        method, path, raw_body = _EncodingHandler.requests[0]
        assert method == "POST"
        assert urlsplit(path).path == "/api/v2/login"
        parsed_body = json.loads(raw_body.decode("utf-8"))
        assert parsed_body == {"username": "alice", "password": password_value}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_graphql_inline_camelcase_pin_pass_and_numeric_pin_are_scrubbed(
    tmp_path: Path,
) -> None:
    from wire2mcp.export.redact import scrub_secret_text

    query = (
        'mutation L { l(userPin: "83920175", newPass: "zebra-hunter", pin: 83920175) { ok } }'
    )
    findings = scan_for_leaked_secrets(query)
    assert len(findings) >= 3, findings
    scrubbed = scrub_secret_text(query)
    assert "83920175" not in scrubbed
    assert "zebra-hunter" not in scrubbed

    gql_spec = EndpointSpec(
        endpoint_id="gql-inline-camel",
        tool_name="graphql_login_camel",
        description="GraphQL mutation with inline camelCase secrets",
        method="POST",
        base_url="http://127.0.0.1:9999",
        path_template="/api/v2/graphql",
        protocol="graphql",
        request_content_type="application/json",
        response_content_type="application/json",
        graphql_operation="L",
        graphql_query=query,
        params=(),
        request_schema=None,
        response_schema=None,
        response_projection=(),
        ablation=_ablation(),
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=True,
        ),
    )
    out_dir = tmp_path / "camel_gql_bundle"
    files = export_bundle([gql_spec], out_dir, ExportConfig(runtime="both"))
    for name in ("client.py", "client.ts", "commands.sh", "mcp_server.py", "mcp_server.ts"):
        text = files[name].read_text(encoding="utf-8")
        assert "83920175" not in text, name
        assert "zebra-hunter" not in text, name


def test_mime_with_charset_and_baidu_analytics_cookie_name_do_not_false_positive() -> None:
    from wire2mcp.export.redact import looks_like_secret_token

    assert looks_like_secret_token("application/json;charset=UTF-8") is False
    assert looks_like_secret_token("text/html;charset=UTF-8") is False
    assert looks_like_secret_token("Hm_lvt_9c14e7a660000edd280005fedf9fec5c") is False
    assert looks_like_secret_token("Hm_lpvt_9c14e7a660000edd280005fedf9fec5c") is False


def test_env_file_hot_reload_and_auth_refresh_clients_and_mcp(tmp_path: Path) -> None:
    expected_token = {"value": "tok-v1-secret-9988"}

    class _RefreshHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            if parsed.path == "/passport/login":
                body = b"<html><body>Please sign in</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if parsed.path != "/api/v2/protected":
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            jar = SimpleCookie()
            jar.load(self.headers.get("cookie", ""))
            sess = jar["w2m_sess"].value if "w2m_sess" in jar else ""
            query = parse_qs(parsed.query)
            mode = query.get("mode", ["401"])[0]
            if sess != expected_token["value"]:
                if mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "/passport/login")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if mode == "body":
                    payload = json.dumps(
                        {"code": 500, "msg": "session expired"}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                payload = json.dumps({"error": "UNAUTHORIZED"}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            payload = json.dumps(
                {"ok": True, "token_seen": sess, "mode": mode}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _RefreshHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    base_url = f"http://{host}:{port}"

    spec = EndpointSpec(
        endpoint_id="protected-refresh",
        tool_name="get_protected",
        description="Protected endpoint for env hot-reload and auth refresh tests",
        method="GET",
        base_url=base_url,
        path_template="/api/v2/protected",
        protocol="json",
        request_content_type=None,
        response_content_type="application/json",
        graphql_operation=None,
        graphql_query=None,
        params=(
            ParamSpec(
                name="w2m_sess",
                location="cookie",
                kind="credential",
                required=True,
                schema=SchemaNode(kind="string"),
                example_values=("tok-captured-initial-7788",),
            ),
            ParamSpec(
                name="mode",
                location="query",
                kind="variable",
                required=False,
                schema=SchemaNode(kind="string"),
                default_value="401",
                example_values=("401",),
            ),
        ),
        request_schema=None,
        response_schema=None,
        response_projection=(),
        ablation=_ablation(),
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        ),
    )

    out_dir = tmp_path / "refresh_bundle"
    files = export_bundle([spec], out_dir, ExportConfig(runtime="both"))

    # Toolchain checks on generated Python & TypeScript artifacts
    ruff_proc = _run(
        [
            "ruff",
            "check",
            "--isolated",
            "--select",
            "E,F,W,I,B,UP,SIM",
            "--ignore",
            "E501",
            str(files["client.py"]),
            str(files["mcp_server.py"]),
        ],
        cwd=out_dir,
    )
    assert ruff_proc.returncode == 0, ruff_proc.stdout + ruff_proc.stderr
    tsc_bin = shutil.which("tsc")
    if tsc_bin is not None:
        tsc_proc = _run(
            [
                tsc_bin,
                "--noEmit",
                "--strict",
                "--target",
                "ES2022",
                "--module",
                "ESNext",
                "--moduleResolution",
                "bundler",
                str(files["client.ts"]),
                str(files["mcp_server.ts"]),
            ],
            cwd=out_dir,
        )
        assert tsc_proc.returncode == 0, tsc_proc.stdout + tsc_proc.stderr

    env_file = tmp_path / ".env.local"
    refresh_file_script = tmp_path / "refresh_file.py"
    refresh_file_script.write_text(
        "import json, os, sys\n"
        "payload = json.loads(sys.stdin.read())\n"
        "assert payload['tool'] == 'get_protected'\n"
        "assert payload['status'] == 401\n"
        "target = payload['env_file']\n"
        "with open(target, 'w', encoding='utf-8') as f:\n"
        "    f.write(\"WIRE2MCP_COOKIE_W2M_SESS='tok-refreshed-401'\\n\")\n"
        "st = os.stat(target)\n"
        "os.utime(target, (st.st_atime + 5, st.st_mtime + 5))\n",
        encoding="utf-8",
    )
    refresh_stdout_script = tmp_path / "refresh_stdout.py"
    refresh_stdout_script.write_text(
        "import json, sys\n"
        "payload = json.loads(sys.stdin.read())\n"
        "assert 'passport/login' in payload['location'], payload\n"
        "print(json.dumps({'env': {'WIRE2MCP_COOKIE_W2M_SESS': 'tok-refreshed-302'}}))\n",
        encoding="utf-8",
    )
    refresh_body_script = tmp_path / "refresh_body.py"
    refresh_body_script.write_text(
        "import json, sys\n"
        "payload = json.loads(sys.stdin.read())\n"
        "assert payload['status'] == 200, payload\n"
        "print(json.dumps({'env': {'WIRE2MCP_COOKIE_W2M_SESS': 'tok-refreshed-body'}}))\n",
        encoding="utf-8",
    )

    clean_env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("WIRE2MCP_")
        and key.lower() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
    }

    try:
        node_bin = shutil.which("node") or "node"

        # 1. 401 -> refresh hook rewrites WIRE2MCP_ENV_FILE -> auto-retry succeeds
        for runtime_cmd in (
            [sys.executable, str(files["client.py"])],
            [node_bin, str(files["client.ts"])],
        ):
            expected_token["value"] = "tok-refreshed-401"
            env_file.write_text("WIRE2MCP_COOKIE_W2M_SESS='tok-stale-401'\n", encoding="utf-8")
            run_env = dict(clean_env)
            run_env["WIRE2MCP_ENV_FILE"] = str(env_file)
            run_env["WIRE2MCP_AUTH_REFRESH_CMD"] = f"{sys.executable} {refresh_file_script}"
            proc = _run(
                [*runtime_cmd, "--call", "get_protected", "--args", '{"mode":"401"}'],
                cwd=out_dir,
                env=run_env,
            )
            assert proc.returncode == 0, proc.stdout + proc.stderr
            data = json.loads(proc.stdout)
            assert data == {"ok": True, "token_seen": "tok-refreshed-401", "mode": "401"}

        # 2. 302 login redirect -> refresh hook returns {"env": {...}} on stdout -> auto-retry succeeds
        for runtime_cmd in (
            [sys.executable, str(files["client.py"])],
            [node_bin, str(files["client.ts"])],
        ):
            expected_token["value"] = "tok-refreshed-302"
            run_env = dict(clean_env)
            run_env["WIRE2MCP_COOKIE_W2M_SESS"] = "tok-stale-302"
            run_env["WIRE2MCP_AUTH_REFRESH_CMD"] = f"{sys.executable} {refresh_stdout_script}"
            proc = _run(
                [*runtime_cmd, "--call", "get_protected", "--args", '{"mode":"redirect"}'],
                cwd=out_dir,
                env=run_env,
            )
            assert proc.returncode == 0, proc.stdout + proc.stderr
            data = json.loads(proc.stdout)
            assert data == {"ok": True, "token_seen": "tok-refreshed-302", "mode": "redirect"}

        # 3. HTTP 200 business-code auth failure matched via WIRE2MCP_AUTH_FAILURE_REGEX
        for runtime_cmd in (
            [sys.executable, str(files["client.py"])],
            [node_bin, str(files["client.ts"])],
        ):
            expected_token["value"] = "tok-refreshed-body"
            run_env = dict(clean_env)
            run_env["WIRE2MCP_COOKIE_W2M_SESS"] = "tok-stale-body"
            run_env["WIRE2MCP_AUTH_FAILURE_REGEX"] = r'"code"\s*:\s*500'
            run_env["WIRE2MCP_AUTH_REFRESH_CMD"] = f"{sys.executable} {refresh_body_script}"
            proc = _run(
                [*runtime_cmd, "--call", "get_protected", "--args", '{"mode":"body"}'],
                cwd=out_dir,
                env=run_env,
            )
            assert proc.returncode == 0, proc.stdout + proc.stderr
            data = json.loads(proc.stdout)
            assert data == {"ok": True, "token_seen": "tok-refreshed-body", "mode": "body"}

        # 4. Long-lived MCP server (Python & TypeScript) hot-reloads WIRE2MCP_ENV_FILE without restart
        for server_cmd in (
            [sys.executable, str(files["mcp_server.py"])],
            [node_bin, str(files["mcp_server.ts"])],
        ):
            expected_token["value"] = "tok-hot-1"
            env_file.write_text("WIRE2MCP_COOKIE_W2M_SESS='tok-hot-1'\n", encoding="utf-8")
            run_env = dict(clean_env)
            run_env["WIRE2MCP_ENV_FILE"] = str(env_file)
            proc_mcp = subprocess.Popen(
                server_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=out_dir,
                env=run_env,
            )
            try:
                assert proc_mcp.stdin is not None and proc_mcp.stdout is not None
                init_req = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1.0"},
                    },
                }
                proc_mcp.stdin.write(json.dumps(init_req) + "\n")
                proc_mcp.stdin.flush()
                init_resp = json.loads(proc_mcp.stdout.readline())
                assert "result" in init_resp, init_resp

                call_1 = {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "get_protected", "arguments": {"mode": "401"}},
                }
                proc_mcp.stdin.write(json.dumps(call_1) + "\n")
                proc_mcp.stdin.flush()
                resp_1 = json.loads(proc_mcp.stdout.readline())
                assert resp_1["result"]["isError"] is False, resp_1
                body_1 = json.loads(resp_1["result"]["content"][0]["text"])
                assert body_1 == {"ok": True, "token_seen": "tok-hot-1", "mode": "401"}

                # Rotate token on server & update .env.local while MCP server stays running
                expected_token["value"] = "tok-hot-2"
                env_file.write_text("WIRE2MCP_COOKIE_W2M_SESS='tok-hot-2'\n", encoding="utf-8")
                st = os.stat(env_file)
                os.utime(env_file, (st.st_atime + 5, st.st_mtime + 5))

                call_2 = {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "get_protected", "arguments": {"mode": "401"}},
                }
                proc_mcp.stdin.write(json.dumps(call_2) + "\n")
                proc_mcp.stdin.flush()
                resp_2 = json.loads(proc_mcp.stdout.readline())
                assert resp_2["result"]["isError"] is False, resp_2
                body_2 = json.loads(resp_2["result"]["content"][0]["text"])
                assert body_2 == {"ok": True, "token_seen": "tok-hot-2", "mode": "401"}
            finally:
                if proc_mcp.stdin is not None:
                    proc_mcp.stdin.close()
                proc_mcp.wait(timeout=5)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
