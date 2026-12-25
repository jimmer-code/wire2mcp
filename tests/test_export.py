from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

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
