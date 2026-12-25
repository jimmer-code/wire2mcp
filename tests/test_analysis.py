from __future__ import annotations

import json
import os
import random
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
import pytest

import wire2mcp.analysis.ablate as ablate_module
from wire2mcp.analysis import (
    ablate_cluster,
    analyze_flows,
    classify_cluster_params,
    cluster_flows,
    diagnose_tls_and_replay,
    discover_volatile_paths,
    infer_schema_from_values,
    is_noise_flow,
    normalize_path,
    project_response,
    responses_equivalent,
    send_request,
)
from wire2mcp.analysis.replay import ReplayResult
from wire2mcp.codecs import decode_body
from wire2mcp.codecs.protobuf import decode_protobuf, encode_protobuf
from wire2mcp.ingest import load_flows
from wire2mcp.ir import (
    AblationReport,
    BodyPayload,
    CanonicalFlow,
    CanonicalRequest,
    CanonicalResponse,
    EndpointCluster,
    TlsDiagnosis,
    WireField,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@dataclass(frozen=True)
class ServerPorts:
    http_port: int
    h2_port: int
    tls_gate_port: int
    tls_reset_port: int


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_port(port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise TimeoutError(f"Port {port} did not open within {timeout}s")


def _wait_for_health(http_port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{http_port}/health"
    while time.monotonic() < deadline:
        try:
            response = httpx.get(url, timeout=1.0, trust_env=False)
            if response.status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise TimeoutError(f"Target server health endpoint did not become ready on port {http_port}")


@pytest.fixture(scope="module")
def server(tmp_path_factory: pytest.TempPathFactory) -> ServerPorts:
    http_port = _free_port()
    h2_port = _free_port()
    tls_gate_port = _free_port()
    tls_reset_port = _free_port()
    cert_dir = tmp_path_factory.mktemp("wire2mcp_certs")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "tests.target_server.server",
            "--http-port",
            str(http_port),
            "--h2-port",
            str(h2_port),
            "--tls-gate-port",
            str(tls_gate_port),
            "--tls-reset-port",
            str(tls_reset_port),
            "--cert-dir",
            str(cert_dir),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for_health(http_port)
        for port in (h2_port, tls_gate_port, tls_reset_port):
            _wait_for_port(port)
        time.sleep(0.2)
        yield ServerPorts(
            http_port=http_port,
            h2_port=h2_port,
            tls_gate_port=tls_gate_port,
            tls_reset_port=tls_reset_port,
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


@pytest.fixture(scope="module")
def analyzed(
    server: ServerPorts,
) -> tuple[list[Any], list[Any]]:
    flows = load_flows(FIXTURES / "dirty_session.mitm")
    specs = analyze_flows(
        flows,
        live_ablate=True,
        allow_mutations=True,
        base_url_override=f"https://127.0.0.1:{server.h2_port}",
        verify_ssl=False,
    )
    return flows, specs


def test_noise_filtering_and_clustering(analyzed: tuple[list[Any], list[Any]]) -> None:
    flows, _specs = analyzed
    assert len(flows) == 20
    noise = [flow for flow in flows if is_noise_flow(flow)]
    assert len(noise) == 5
    assert {flow.request.path for flow in noise} == {
        "/static/app.bundle.js",
        "/static/styles.css",
        "/static/logo.png",
        "/analytics/collect",
        "/cdn-cgi/rum",
    }

    clusters = cluster_flows(flows)
    assert len(clusters) == 9
    assert all("static" not in cluster.normalized_path for cluster in clusters)
    assert all(cluster.normalized_path != "/analytics/collect" for cluster in clusters)

    orders = next(
        cluster for cluster in clusters if cluster.normalized_path == "/api/v2/orders/{order_id}"
    )
    assert len(orders.flows) == 2
    assert orders.path_param_names == ("order_id",)

    graphql = [cluster for cluster in clusters if cluster.normalized_path == "/api/v2/graphql"]
    assert len(graphql) == 2
    assert {cluster.graphql_operation for cluster in graphql} == {
        "GetProjectIssues",
        "CreateIssueComment",
    }

    assert normalize_path("/api/v2/orders/ord_9001") == (
        "/api/v2/orders/{order_id}",
        ("order_id",),
    )
    assert normalize_path("/api/v2/orders/9001") == (
        "/api/v2/orders/{order_id}",
        ("order_id",),
    )
    assert normalize_path("/api/v2/users/550e8400-e29b-41d4-a716-446655440000") == (
        "/api/v2/users/{user_id}",
        ("user_id",),
    )
    assert normalize_path("/api/v2/files/deadbeef1234") == (
        "/api/v2/files/{file_id}",
        ("file_id",),
    )
    assert normalize_path("/api/v2/999") == ("/api/v2/{id_1}", ("id_1",))
    assert normalize_path(
        "/api/v2/teams/alpha/members",
        peer_paths=("/api/v2/teams/beta/members",),
    ) == ("/api/v2/teams/{team_id}/members", ("team_id",))


def test_orders_ablation_and_classification(analyzed: tuple[list[Any], list[Any]]) -> None:
    _flows, specs = analyzed
    spec = next(
        item for item in specs if item.path_template == "/api/v2/orders/{order_id}"
    )
    ablation = spec.ablation
    assert ablation.ran_live is True
    assert ablation.replay_verified is True
    assert ablation.probe_count <= 30

    required = {"x-app-client-id", "x-tenant-zone", "w2m_sess"}
    assert required <= set(ablation.kept_atoms)
    noise_total = ablation.total_candidates - len(required)
    noise_removed = len([atom for atom in ablation.dropped_atoms if atom not in required])
    assert noise_removed / noise_total >= 0.95
    assert "user-agent" in ablation.dropped_atoms
    assert "_ga" in ablation.dropped_atoms
    assert "x-request-id" in ablation.dropped_atoms

    assert {
        "trace_id",
        "server_time",
        "meta.request_nonce",
    } <= set(ablation.volatile_response_paths)

    params = {param.name: param for param in spec.params}
    assert params["order_id"].location == "path"
    assert params["order_id"].kind == "variable"
    assert params["w2m_sess"].location == "cookie"
    assert params["w2m_sess"].kind == "credential"
    assert params["x-app-client-id"].location == "header"
    assert params["x-app-client-id"].kind == "constant"
    assert params["x-tenant-zone"].kind == "constant"
    assert "user-agent" not in params
    assert "w2m_sess" not in params["x-app-client-id"].name
    assert spec.tool_name == "get_api_v2_orders_by_order_id"
    assert spec.annotations.read_only_hint is True
    assert spec.annotations.idempotent_hint is True


def test_catalog_multisample_schema_and_query_preservation(
    analyzed: tuple[list[Any], list[Any]],
) -> None:
    _flows, specs = analyzed
    spec = next(item for item in specs if item.path_template == "/api/v2/catalog/items")
    ablation = spec.ablation
    assert ablation.replay_verified is True
    kept = set(ablation.kept_atoms)
    dropped = set(ablation.dropped_atoms)
    assert {"x-app-client-id", "category", "page", "page_size", "sort", "in_stock", "tag"} <= kept
    assert {"_t", "utm_source", "spm", "ref_click_id"} <= dropped

    params = {param.name: param for param in spec.params}
    assert params["category"].location == "query"
    assert params["category"].kind == "variable"
    assert params["category"].required is True
    for name in ("page", "page_size", "in_stock", "tag"):
        assert name in params
        assert params[name].location == "query"
        assert params[name].kind == "variable"
    for name in ("_t", "utm_source", "spm", "ref_click_id"):
        assert name not in params
    assert params["x-app-client-id"].kind == "constant"

    schema = spec.response_schema
    assert schema is not None
    assert schema.kind == "object"
    assert schema.properties["category"].enum == ("books", "electronics", "hardware")
    assert schema.properties["page"].kind == "integer"
    items = schema.properties["items"]
    assert items.kind == "array"
    assert items.items is not None
    item_schema = items.items
    assert item_schema.kind == "object"
    assert "discount_pct" in item_schema.properties
    assert "discount_pct" not in item_schema.required
    assert "warranty" in item_schema.properties
    assert "warranty" not in item_schema.required
    assert item_schema.properties["warranty"].nullable is True
    assert item_schema.properties["warranty"].kind == "object"
    assert "months" in item_schema.properties["warranty"].properties
    assert item_schema.properties["status"].enum == (
        "ACTIVE",
        "BACKORDER",
        "DISCONTINUED",
    )
    assert item_schema.properties["seller"].kind == "object"
    assert "sku" in item_schema.required
    assert "seller" in item_schema.required
    assert spec.tool_name == "get_api_v2_catalog_items"


def test_wallet_dynamic_signature_detection_and_classification(
    analyzed: tuple[list[Any], list[Any]],
) -> None:
    _flows, specs = analyzed
    spec = next(item for item in specs if item.path_template == "/api/v2/wallet/transfer")
    ablation = spec.ablation
    assert ablation.replay_verified is False
    assert ablation.signature.is_dynamic_signature is True
    assert ablation.probe_count == 1
    assert {"x-timestamp", "x-nonce", "x-signature"} <= set(
        ablation.signature.candidate_headers
    )
    assert ablation.signature.baseline_status == 200
    assert ablation.signature.replay_status == 401
    assert ablation.signature.error_snippet is not None
    assert "SIGNATURE" in ablation.signature.error_snippet or "EXPIRED" in ablation.signature.error_snippet

    params = {param.name: param for param in spec.params}
    assert params["authorization"].location == "header"
    assert params["authorization"].kind == "credential"
    for name in ("x-timestamp", "x-nonce", "x-signature"):
        assert params[name].location == "header"
        assert params[name].kind == "dynamic_signature"
    for name in ("to_account", "amount_cents", "currency"):
        assert params[name].location == "body"
        assert params[name].kind == "variable"
    assert spec.tool_name == "post_api_v2_wallet_transfer"
    assert spec.annotations.read_only_hint is False
    assert spec.annotations.idempotent_hint is False


def test_graphql_split_annotations_and_variables(
    analyzed: tuple[list[Any], list[Any]],
) -> None:
    _flows, specs = analyzed
    gql_specs = [spec for spec in specs if spec.path_template == "/api/v2/graphql"]
    assert len(gql_specs) == 2
    by_op = {spec.graphql_operation: spec for spec in gql_specs}
    query_spec = by_op["GetProjectIssues"]
    mutation_spec = by_op["CreateIssueComment"]

    assert query_spec.tool_name == "graphql_get_project_issues"
    assert mutation_spec.tool_name == "graphql_create_issue_comment"
    assert query_spec.graphql_query is not None and query_spec.graphql_query.startswith("query")
    assert mutation_spec.graphql_query is not None and mutation_spec.graphql_query.startswith(
        "mutation"
    )

    assert query_spec.annotations.read_only_hint is True
    assert query_spec.annotations.destructive_hint is False
    assert query_spec.annotations.idempotent_hint is True
    assert mutation_spec.annotations.read_only_hint is False
    assert mutation_spec.annotations.destructive_hint is False
    assert mutation_spec.annotations.idempotent_hint is False

    assert query_spec.ablation.replay_verified is True
    assert mutation_spec.ablation.replay_verified is True
    query_params = {param.name for param in query_spec.params}
    assert {
        "variables.projectId",
        "variables.states",
        "variables.limit",
    } <= query_params
    mutation_params = {param.name for param in mutation_spec.params}
    assert {"variables.issueId", "variables.body"} <= mutation_params
    auth = next(param for param in query_spec.params if param.name == "authorization")
    assert auth.kind == "credential"
    workspace = next(param for param in query_spec.params if param.name == "x-workspace-id")
    assert workspace.kind == "constant"


def test_sse_protobuf_and_grpc_replay_verification(
    analyzed: tuple[list[Any], list[Any]],
) -> None:
    _flows, specs = analyzed

    events_spec = next(
        spec for spec in specs if spec.path_template == "/api/v2/events/stream"
    )
    assert events_spec.protocol == "sse"
    assert events_spec.ablation.replay_verified is True
    assert {"events[].trace_id", "events[].server_time"} <= set(
        events_spec.ablation.volatile_response_paths
    )
    assert events_spec.tool_name == "get_api_v2_events_stream"
    events_schema = events_spec.response_schema
    assert events_schema is not None
    assert {"seq", "topic", "stage", "progress_pct"} <= set(events_schema.properties)
    assert events_schema.properties["seq"].kind == "integer"

    protobuf_spec = next(
        spec
        for spec in specs
        if spec.path_template == "/api/v2/rpc/telemetry.v1.QueryMetrics"
    )
    assert protobuf_spec.protocol == "protobuf"
    assert protobuf_spec.ablation.replay_verified is True
    assert {"pb.6", "pb.7"} <= set(protobuf_spec.ablation.volatile_response_paths)
    assert protobuf_spec.tool_name == "rpc_telemetry_v1_query_metrics"
    pb_schema = protobuf_spec.response_schema
    assert pb_schema is not None
    assert pb_schema.properties["field_6"].wire_field_number == 6
    assert pb_schema.properties["field_6"].kind == "string"
    assert pb_schema.properties["field_6"].ambiguity_notes
    assert pb_schema.properties["field_7"].wire_type == 0
    points = pb_schema.properties["field_4"]
    assert points.kind == "array"
    assert points.items is not None and points.items.kind == "object"
    assert {"field_1", "field_2", "field_3"} <= set(points.items.properties)
    pb_params = {param.name for param in protobuf_spec.params}
    assert {"field_1", "field_2", "field_3"} <= pb_params
    token = next(param for param in protobuf_spec.params if param.name == "x-rpc-token")
    assert token.kind == "credential"

    grpc_specs = [
        spec
        for spec in specs
        if spec.path_template == "/telemetry.v1.TelemetryService/QueryMetrics"
    ]
    assert len(grpc_specs) == 2
    assert {spec.protocol for spec in grpc_specs} == {"grpc-web", "grpc-web-text"}
    for grpc_spec in grpc_specs:
        assert grpc_spec.ablation.replay_verified is True
        assert {"pb.6", "pb.7"} <= set(grpc_spec.ablation.volatile_response_paths)
        assert grpc_spec.response_schema is not None
        assert "field_6" in grpc_spec.response_schema.properties
        assert grpc_spec.grpc_compressed is False
    assert {spec.tool_name for spec in grpc_specs} == {
        "grpc_telemetry_v1_telemetry_service_query_metrics",
        "grpc_telemetry_v1_telemetry_service_query_metrics_text",
    }


def test_tls_ja3_diagnosis_against_gate_and_reset(server: ServerPorts) -> None:
    headers = [("x-app-client-id", "w2m-web-prod-77")]
    gate_url = (
        f"https://127.0.0.1:{server.tls_gate_port}/api/v2/protected/quote?symbol=AAPL"
    )
    reset_url = (
        f"https://127.0.0.1:{server.tls_reset_port}/api/v2/protected/quote?symbol=AAPL"
    )

    httpx_gate = send_request("GET", gate_url, headers=headers, verify_ssl=False)
    assert httpx_gate.status_code == 403
    assert httpx_gate.engine == "httpx"

    gate_result, gate_diag = diagnose_tls_and_replay(
        "GET",
        gate_url,
        headers=headers,
        verify_ssl=False,
        captured_status=200,
    )
    assert gate_result.status_code == 200
    assert gate_result.engine == "curl_cffi"
    assert gate_diag.requires_browser_tls is True
    assert gate_diag.recommended_engine == "curl_cffi"
    assert gate_diag.reason == "TLS_JA3_WAF_BLOCK"
    assert gate_diag.httpx_status == 403
    assert gate_diag.curl_cffi_status == 200

    httpx_reset = send_request("GET", reset_url, headers=headers, verify_ssl=False)
    assert httpx_reset.status_code == 0
    assert httpx_reset.error is not None

    reset_result, reset_diag = diagnose_tls_and_replay(
        "GET",
        reset_url,
        headers=headers,
        verify_ssl=False,
        captured_status=200,
    )
    assert reset_result.status_code == 200
    assert reset_result.engine == "curl_cffi"
    assert reset_diag.requires_browser_tls is True
    assert reset_diag.recommended_engine == "curl_cffi"
    assert reset_diag.reason == "TLS_HANDSHAKE_REJECTED"
    assert reset_diag.httpx_error is not None
    assert reset_diag.curl_cffi_status == 200


def test_project_response_trims_nested_json() -> None:
    data = {
        "order_id": "ord_9001",
        "status": "SHIPPED",
        "items": [
            {
                "sku": "EL-1001",
                "qty": 2,
                "seller": {"name": "SignalWorks", "verified": True},
            },
            {
                "sku": "EL-1002",
                "qty": 1,
                "seller": {"name": "VoltSupply", "verified": True},
            },
        ],
        "meta": {"zone": "ap-east-2", "request_nonce": "abc123"},
        "trace_id": "tr_123",
    }
    projected = project_response(
        data,
        ["order_id", "items[].sku", "items[].seller.name", "meta.zone"],
    )
    assert projected == {
        "order_id": "ord_9001",
        "items": [
            {"sku": "EL-1001", "seller": {"name": "SignalWorks"}},
            {"sku": "EL-1002", "seller": {"name": "VoltSupply"}},
        ],
        "meta": {"zone": "ap-east-2"},
    }
    assert data["items"][0]["qty"] == 2
    assert project_response([{"sku": "a", "price": 1}, {"sku": "b", "price": 2}], ["sku"]) == [
        {"sku": "a"},
        {"sku": "b"},
    ]
    assert project_response(data, []) is data


def test_schema_inference_optional_nullable_union() -> None:
    schema = infer_schema_from_values(
        [
            {"a": 1, "b": "x", "tags": ["one", "two"]},
            {"a": None, "c": True, "tags": ["three"]},
        ]
    )
    assert schema.kind == "object"
    assert schema.required == ("a", "tags")
    assert "b" not in schema.required
    assert "c" not in schema.required
    assert schema.properties["a"].nullable is True
    assert schema.properties["a"].kind == "integer"
    assert schema.properties["c"].kind == "boolean"
    assert schema.properties["tags"].kind == "array"

    union = infer_schema_from_values([1, "one", None])
    assert union.kind == "union"
    assert union.nullable is True
    assert {sub.kind for sub in union.union_types} == {"integer", "string"}
    json_schema = union.to_json_schema()
    assert "anyOf" in json_schema


def _make_flow(
    *,
    flow_id: str = "flow-1",
    method: str = "GET",
    scheme: str = "http",
    host: str = "127.0.0.1",
    port: int = 80,
    path: str = "/api/v2/test",
    query: tuple[tuple[str, str], ...] = (),
    headers: tuple[tuple[str, str], ...] = (),
    cookies: tuple[tuple[str, str], ...] = (),
    body_bytes: bytes | None = None,
    body_content_type: str = "application/json",
    response_status: int = 200,
    response_body: bytes = b'{"ok":true}',
    response_content_type: str = "application/json",
    http_version: str = "HTTP/1.1",
) -> CanonicalFlow:
    body = (
        BodyPayload()
        if body_bytes is None
        else decode_body(body_bytes, body_content_type, is_request=True)
    )
    url = f"{scheme}://{host}:{port}{path}"
    if query:
        url = f"{url}?{urlencode(list(query))}"
    request = CanonicalRequest(
        method=method,
        url=url,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        query=query,
        http_version=http_version,
        pseudo_headers=(),
        headers=headers,
        cookies=cookies,
        body=body,
    )
    response = CanonicalResponse(
        status_code=response_status,
        reason="OK",
        http_version=http_version,
        headers=(),
        trailers=(),
        body=decode_body(response_body, response_content_type, is_request=False),
    )
    return CanonicalFlow(
        flow_id=flow_id,
        source="test",
        started_at=0.0,
        duration_ms=1.0,
        request=request,
        response=response,
    )


def _make_cluster(
    flows: tuple[CanonicalFlow, ...] | list[CanonicalFlow],
    *,
    normalized_path: str | None = None,
    path_param_names: tuple[str, ...] = (),
    protocol: str = "json",
    graphql_operation: str | None = None,
    graphql_op_type: str | None = None,
    method: str | None = None,
) -> EndpointCluster:
    flow_list = tuple(flows)
    first = flow_list[0]
    return EndpointCluster(
        cluster_id="test-cluster",
        method=method or first.request.method.upper(),
        scheme=first.request.scheme,
        host=first.request.host,
        port=first.request.port,
        normalized_path=normalized_path or first.request.path,
        path_param_names=path_param_names,
        protocol=protocol,  # type: ignore[arg-type]
        graphql_operation=graphql_operation,
        graphql_op_type=graphql_op_type,  # type: ignore[arg-type]
        flows=flow_list,
    )


def _replay_result(
    status: int,
    body: bytes = b"",
    content_type: str = "application/json",
    error: str | None = None,
) -> ReplayResult:
    return ReplayResult(
        status_code=status,
        headers=(),
        body_raw=body,
        content_type=content_type,
        http_version="HTTP/1.1",
        engine="httpx",
        error=error,
    )


def _tls_ok(status: int = 200) -> TlsDiagnosis:
    return TlsDiagnosis(
        requires_browser_tls=False,
        recommended_engine="httpx",
        reason="OK",
        httpx_status=status,
        httpx_error=None,
        curl_cffi_status=None,
    )


def _empty_ablation(kept_atoms: tuple[str, ...] = ()) -> AblationReport:
    return AblationReport(
        ran_live=True,
        total_candidates=len(kept_atoms),
        kept_atoms=kept_atoms,
        dropped_atoms=(),
        probe_count=0,
        volatile_response_paths=(),
    )


def test_credentials_classified_across_all_locations() -> None:
    json_flow = _make_flow(
        method="POST",
        path="/api/v2/users/sk_live_path_secret",
        query=(
            ("api_key", "sk_live_query_secret"),
            ("session", "abc"),
            ("opaque", "sk_live_value_secret"),
            ("page", "1"),
        ),
        headers=(
            ("x-app-key", "k9Xp2mQ7"),
            ("x-vendor-key", "k9Xp2mQ7"),
            ("x-app-client-id", "w2m-web-prod-77"),
            ("x-tenant-zone", "ap-east-2"),
        ),
        cookies=(
            ("sessionid", "sess_123"),
            ("sidebar_collapsed", "0"),
        ),
        body_bytes=b'{"password":"hunter2","opaque_credential":"sk_live_body_secret","note":"hello"}',
    )
    kept = (
        "api_key",
        "session",
        "opaque",
        "page",
        "x-app-key",
        "x-vendor-key",
        "x-app-client-id",
        "x-tenant-zone",
        "sessionid",
        "sidebar_collapsed",
    )
    json_cluster = _make_cluster(
        [json_flow],
        normalized_path="/api/v2/users/{token}",
        path_param_names=("token",),
    )
    params = {
        param.name: param
        for param in classify_cluster_params(json_cluster, _empty_ablation(kept))
    }
    assert params["token"].location == "path"
    assert params["token"].kind == "credential"
    assert params["token"].env_var == "WIRE2MCP_TOKEN"
    assert params["api_key"].location == "query"
    assert params["api_key"].kind == "credential"
    assert params["api_key"].env_var == "WIRE2MCP_API_KEY"
    assert params["session"].kind == "credential"
    assert params["opaque"].kind == "credential"
    assert params["page"].kind == "variable"
    assert params["x-app-key"].location == "header"
    assert params["x-app-key"].kind == "credential"
    assert params["x-app-key"].env_var == "WIRE2MCP_X_APP_KEY"
    assert params["x-vendor-key"].kind == "credential"
    assert params["x-vendor-key"].env_var == "WIRE2MCP_X_VENDOR_KEY"
    assert params["x-app-client-id"].kind == "constant"
    assert params["x-tenant-zone"].kind == "constant"
    assert params["sessionid"].location == "cookie"
    assert params["sessionid"].kind == "credential"
    assert params["sessionid"].env_var == "WIRE2MCP_SESSIONID"
    assert params["sidebar_collapsed"].kind == "constant"
    assert params["password"].location == "body"
    assert params["password"].kind == "credential"
    assert params["password"].env_var == "WIRE2MCP_PASSWORD"
    assert params["opaque_credential"].kind == "credential"
    assert params["opaque_credential"].env_var == "WIRE2MCP_OPAQUE_CREDENTIAL"
    assert params["note"].kind == "variable"

    form_flow = _make_flow(
        method="POST",
        path="/api/v2/login",
        body_bytes=b"client_secret=supersecret&name=alice",
        body_content_type="application/x-www-form-urlencoded",
    )
    form_cluster = _make_cluster([form_flow], protocol="form")
    form_params = {
        param.name: param
        for param in classify_cluster_params(form_cluster, _empty_ablation())
    }
    assert form_params["client_secret"].location == "body"
    assert form_params["client_secret"].kind == "credential"
    assert form_params["client_secret"].env_var == "WIRE2MCP_CLIENT_SECRET"
    assert form_params["name"].kind == "variable"

    gql_body = (
        b'{"query":"query Q($accessToken: String!) { viewer }",'
        b'"operationName":"Q","variables":{"accessToken":"sk_live_gql","limit":5}}'
    )
    gql_flow = _make_flow(
        method="POST",
        path="/api/v2/graphql",
        body_bytes=gql_body,
    )
    gql_cluster = _make_cluster(
        [gql_flow],
        protocol="graphql",
        graphql_operation="Q",
        graphql_op_type="query",
    )
    gql_params = {
        param.name: param
        for param in classify_cluster_params(gql_cluster, _empty_ablation())
    }
    assert gql_params["variables.accessToken"].kind == "credential"
    assert gql_params["variables.accessToken"].env_var == "WIRE2MCP_VARIABLES_ACCESSTOKEN"
    assert gql_params["variables.limit"].kind == "variable"

    pb_raw = encode_protobuf(
        [
            WireField(field_number=1, wire_type=2, raw_value=b"hello"),
            WireField(
                field_number=2,
                wire_type=2,
                raw_value=b"ghp_abcdefghijklmnopqrstuvwxyz012345",
            ),
            WireField(field_number=3, wire_type=0, raw_value=42),
        ]
    )
    pb_flow = _make_flow(
        method="POST",
        path="/api/v2/rpc/QueryThing",
        body_bytes=pb_raw,
        body_content_type="application/x-protobuf",
    )
    pb_cluster = _make_cluster([pb_flow], protocol="protobuf")
    pb_params = {
        param.name: param
        for param in classify_cluster_params(pb_cluster, _empty_ablation())
    }
    assert pb_params["field_1"].kind == "variable"
    assert pb_params["field_2"].kind == "credential"
    assert pb_params["field_2"].env_var == "WIRE2MCP_FIELD_2"
    assert pb_params["field_3"].kind == "variable"


def test_mutating_endpoints_skipped_without_allow_mutations(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_replay(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("live replay must not be sent for mutating endpoints")

    def fail_send(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("live request must not be sent for mutating endpoints")

    monkeypatch.setattr(ablate_module, "diagnose_tls_and_replay", fail_replay)
    monkeypatch.setattr(ablate_module, "send_request", fail_send)

    delete_cluster = _make_cluster(
        [_make_flow(method="DELETE", path="/api/v2/orders/ord_1")]
    )
    put_cluster = _make_cluster([_make_flow(method="PUT", path="/api/v2/orders/ord_1")])
    patch_cluster = _make_cluster(
        [_make_flow(method="PATCH", path="/api/v2/orders/ord_1")]
    )
    transfer_cluster = _make_cluster(
        [
            _make_flow(
                method="POST",
                path="/api/v2/wallet/transfer",
                body_bytes=b'{"to_account":"acct_1","amount_cents":100}',
            )
        ]
    )
    gql_mutation_flow = _make_flow(
        method="POST",
        path="/api/v2/graphql",
        body_bytes=(
            b'{"query":"mutation CreateIssueComment($id: ID!) { x }",'
            b'"operationName":"CreateIssueComment","variables":{"id":"1"}}'
        ),
    )
    gql_mutation_cluster = _make_cluster(
        [gql_mutation_flow],
        protocol="graphql",
        graphql_operation="CreateIssueComment",
        graphql_op_type="mutation",
    )
    skip_note = (
        "Skipped live replay for mutating endpoint "
        "(pass allow_mutations=True / --allow-mutations to test live)"
    )
    for cluster in (
        delete_cluster,
        put_cluster,
        patch_cluster,
        transfer_cluster,
        gql_mutation_cluster,
    ):
        report = ablate_cluster(cluster, live=True)
        assert report.probe_count == 0
        assert report.ran_live is False
        assert skip_note in report.notes


def test_read_only_post_rpc_and_graphql_query_are_not_blocked(server: ServerPorts) -> None:
    flows = load_flows(FIXTURES / "dirty_session.mitm")
    clusters = cluster_flows(flows)
    base_url = f"https://127.0.0.1:{server.h2_port}"
    rpc_cluster = next(
        cluster
        for cluster in clusters
        if cluster.normalized_path == "/api/v2/rpc/telemetry.v1.QueryMetrics"
    )
    rpc_report = ablate_cluster(
        rpc_cluster,
        live=True,
        base_url_override=base_url,
        verify_ssl=False,
    )
    assert rpc_report.ran_live is True
    assert rpc_report.replay_verified is True
    assert rpc_report.probe_count > 0

    gql_query_cluster = next(
        cluster
        for cluster in clusters
        if cluster.normalized_path == "/api/v2/graphql"
        and cluster.graphql_operation == "GetProjectIssues"
    )
    gql_report = ablate_cluster(
        gql_query_cluster,
        live=True,
        base_url_override=base_url,
        verify_ssl=False,
    )
    assert gql_report.ran_live is True
    assert gql_report.replay_verified is True


def test_auth_downgrade_is_not_masked_as_volatile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_body = b'{"user":"alice","role":"admin","balance":900}'
    live_body = b'{"user":"anonymous","role":"guest","balance":0}'
    captured = decode_body(captured_body, "application/json", is_request=False)
    live1 = decode_body(live_body, "application/json", is_request=False)
    live2 = decode_body(live_body, "application/json", is_request=False)
    volatile = discover_volatile_paths(live1, live2)
    assert volatile == ()
    assert responses_equivalent(200, captured, 200, live1, volatile) is False

    flow = _make_flow(
        path="/api/v2/account",
        headers=(("authorization", "Bearer w2m_live_secret"),),
        response_body=captured_body,
    )
    cluster = _make_cluster([flow])
    monkeypatch.setattr(
        ablate_module,
        "diagnose_tls_and_replay",
        lambda *args, **kwargs: (_replay_result(200, live_body), _tls_ok(200)),
    )
    calls: list[Any] = []

    def fake_send(*args: Any, **kwargs: Any) -> ReplayResult:
        calls.append((args, kwargs))
        return _replay_result(200, live_body)

    monkeypatch.setattr(ablate_module, "send_request", fake_send)
    report = ablate_cluster(cluster, live=True)
    assert report.replay_verified is False
    assert report.volatile_response_paths == ()
    assert "authorization" in report.kept_atoms
    assert report.probe_count == 2
    assert len(calls) == 1
    assert any("captured baseline not reproduced" in note for note in report.notes)


def test_recursive_protobuf_volatile_paths() -> None:
    def make_body(child_value: bytes, sibling: int) -> BodyPayload:
        child_payload = encode_protobuf(
            [
                WireField(field_number=1, wire_type=2, raw_value=child_value),
                WireField(field_number=2, wire_type=0, raw_value=sibling),
            ]
        )
        outer = encode_protobuf(
            [
                WireField(field_number=5, wire_type=2, raw_value=child_payload),
                WireField(field_number=6, wire_type=2, raw_value=b"fixed"),
            ]
        )
        return BodyPayload(protocol="protobuf", protobuf_fields=decode_protobuf(outer))

    left = make_body(b"same", 1)
    right = make_body(b"diff", 1)
    assert discover_volatile_paths(left, right) == ("pb.5.1",)
    assert responses_equivalent(200, left, 200, right, ("pb.5.1",)) is True
    assert responses_equivalent(200, left, 200, right, ()) is False

    sibling_changed = make_body(b"diff", 2)
    assert responses_equivalent(200, left, 200, sibling_changed, ("pb.5.1",)) is False


def test_expired_bearer_is_auth_rejected_not_dynamic_signature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flow = _make_flow(
        path="/api/v2/account",
        headers=(("authorization", "Bearer w2m_expired_token"),),
        response_body=b'{"user":"alice"}',
    )
    cluster = _make_cluster([flow])

    def fail_send(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("no ablation request should be sent after baseline 401")

    monkeypatch.setattr(
        ablate_module,
        "diagnose_tls_and_replay",
        lambda *args, **kwargs: (
            _replay_result(401, b'{"error":"session token expired"}'),
            _tls_ok(401),
        ),
    )
    monkeypatch.setattr(ablate_module, "send_request", fail_send)
    report = ablate_cluster(cluster, live=True)
    assert report.signature.is_dynamic_signature is False
    assert report.signature.reason == "AUTH_REJECTED"
    assert report.signature.baseline_status == 200
    assert report.signature.replay_status == 401
    assert report.probe_count == 1
    assert report.replay_verified is False
    assert any(
        "likely expired credential, not dynamic signature" in note
        for note in report.notes
    )
    assert any("ablation_probes=0; total_live_requests=1" in note for note in report.notes)


def test_query_signature_candidates_detect_http_400(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flow = _make_flow(
        path="/api/v2/signed",
        query=(("sign", "abc"), ("ts", "1700000000")),
        response_body=b'{"ok":true}',
    )
    cluster = _make_cluster([flow])
    monkeypatch.setattr(
        ablate_module,
        "diagnose_tls_and_replay",
        lambda *args, **kwargs: (_replay_result(200, b'{"ok":true}'), _tls_ok(200)),
    )
    calls: list[Any] = []

    def fake_send(*args: Any, **kwargs: Any) -> ReplayResult:
        calls.append((args, kwargs))
        return _replay_result(400, b'{"error":"signature mismatch"}')

    monkeypatch.setattr(ablate_module, "send_request", fake_send)
    report = ablate_cluster(cluster, live=True)
    assert report.signature.is_dynamic_signature is True
    assert report.signature.baseline_status == 200
    assert report.signature.replay_status == 400
    assert {"sign", "ts"} <= set(report.signature.candidate_query_params)
    assert report.probe_count == 2
    assert len(calls) == 1
    assert any("ablation_probes=0; total_live_requests=2" in note for note in report.notes)

    params = {
        param.name: param
        for param in classify_cluster_params(cluster, report)
    }
    assert params["sign"].location == "query"
    assert params["sign"].kind == "dynamic_signature"
    assert params["ts"].kind == "dynamic_signature"


def test_header_and_body_signature_candidates_trigger_4xx(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    header_flow = _make_flow(
        path="/api/v2/signed",
        query=(("q", "1"),),
        headers=(
            ("x-signature", "deadbeef"),
            ("x-timestamp", "1700000000"),
            ("x-nonce", "n1"),
        ),
    )
    header_cluster = _make_cluster([header_flow])
    monkeypatch.setattr(
        ablate_module,
        "diagnose_tls_and_replay",
        lambda *args, **kwargs: (_replay_result(200, b'{"ok":true}'), _tls_ok(200)),
    )
    monkeypatch.setattr(
        ablate_module,
        "send_request",
        lambda *args, **kwargs: _replay_result(403, b'{"error":"bad signature"}'),
    )
    header_report = ablate_cluster(header_cluster, live=True)
    assert header_report.signature.is_dynamic_signature is True
    assert header_report.signature.replay_status == 403
    assert {"x-signature", "x-timestamp", "x-nonce"} <= set(
        header_report.signature.candidate_headers
    )
    assert header_report.probe_count == 2

    body_flow = _make_flow(
        method="POST",
        path="/api/v2/signed",
        body_bytes=b'{"sign":"abc","timestamp":"1","payload":"x"}',
    )
    body_cluster = _make_cluster([body_flow])
    monkeypatch.setattr(
        ablate_module,
        "diagnose_tls_and_replay",
        lambda *args, **kwargs: (_replay_result(200, b'{"ok":true}'), _tls_ok(200)),
    )
    monkeypatch.setattr(
        ablate_module,
        "send_request",
        lambda *args, **kwargs: _replay_result(400, b'{"error":"bad nonce"}'),
    )
    body_report = ablate_cluster(body_cluster, live=True, allow_mutations=True)
    assert body_report.signature.is_dynamic_signature is True
    assert body_report.signature.replay_status == 400
    assert {"sign", "timestamp"} <= set(body_report.signature.candidate_body_fields)
    assert body_report.probe_count == 2


def test_sample_two_only_header_and_cookie_preserved(server: ServerPorts) -> None:
    flows = load_flows(FIXTURES / "dirty_session.mitm")
    order_flow = next(
        flow for flow in flows if flow.request.path == "/api/v2/orders/ord_9001"
    )
    second_flow = replace(
        order_flow,
        flow_id="orders-sample-2",
        request=replace(
            order_flow.request,
            headers=order_flow.request.headers
            + (("x-second-sample-required", "yes"),),
            cookies=order_flow.request.cookies
            + (("second_only_cookie", "present"),),
        ),
    )
    clusters = cluster_flows([order_flow, second_flow])
    assert len(clusters) == 1
    report = ablate_cluster(
        clusters[0],
        live=True,
        base_url_override=f"https://127.0.0.1:{server.h2_port}",
        verify_ssl=False,
    )
    assert "x-second-sample-required" in report.kept_atoms
    assert "second_only_cookie" in report.kept_atoms
    assert "x-second-sample-required" not in report.dropped_atoms
    assert "second_only_cookie" not in report.dropped_atoms
    assert any("never ablated" in note for note in report.notes)


def test_randomized_unknown_noise_headers_and_cookies_are_minimized(
    server: ServerPorts,
) -> None:
    flows = load_flows(FIXTURES / "dirty_session.mitm")
    order_flow = next(
        flow for flow in flows if flow.request.path == "/api/v2/orders/ord_9001"
    )
    rnd = random.Random(20261225)
    noise_headers = tuple(
        (f"x-rnd-{rnd.randrange(16**6):06x}-{index}", f"nv{index}")
        for index in range(40)
    )
    noise_cookies = tuple(
        (f"ck_rnd_{rnd.randrange(16**6):06x}_{index}", f"cv{index}")
        for index in range(30)
    )
    required_headers = (
        ("x-app-client-id", "w2m-web-prod-77"),
        ("x-tenant-zone", "ap-east-2"),
    )
    required_cookies = (("w2m_sess", "tok_9f8e7d6c5b4a3210fedcba9876543210"),)
    noisy_flow = replace(
        order_flow,
        flow_id="orders-random-noise",
        request=replace(
            order_flow.request,
            headers=required_headers + noise_headers,
            cookies=required_cookies + noise_cookies,
        ),
    )
    clusters = cluster_flows([noisy_flow])
    assert len(clusters) == 1
    report = ablate_cluster(
        clusters[0],
        live=True,
        base_url_override=f"https://127.0.0.1:{server.h2_port}",
        verify_ssl=False,
    )
    kept = set(report.kept_atoms)
    noise_names = {name for name, _ in noise_headers} | {
        name for name, _ in noise_cookies
    }
    assert {"x-app-client-id", "x-tenant-zone", "w2m_sess"} <= kept
    assert noise_names.isdisjoint(kept)
    assert noise_names <= set(report.dropped_atoms)
    assert report.replay_verified is True
    assert report.probe_count < len(noise_names)
    assert report.probe_count < report.total_candidates * 3 // 4


def test_mutation_probe_404_on_non_signature_id_is_not_dynamic_signature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flow = _make_flow(
        path="/api/v2/orders",
        query=(("order_id", "42"), ("ts", "123")),
        response_body=b'{"ok":true}',
    )
    cluster = _make_cluster([flow])
    monkeypatch.setattr(
        ablate_module,
        "diagnose_tls_and_replay",
        lambda *args, **kwargs: (_replay_result(200, b'{"ok":true}'), _tls_ok(200)),
    )

    def fake_send(*args: Any, **kwargs: Any) -> ReplayResult:
        url = args[1] if len(args) > 1 else kwargs.get("url", "")
        if "order_id=43" in str(url):
            return _replay_result(
                404,
                b'{"timestamp":"2026-12-25T00:00:00Z","status":404,"error":"Not Found"}',
            )
        return _replay_result(200, b'{"ok":true}')

    monkeypatch.setattr(ablate_module, "send_request", fake_send)
    report = ablate_cluster(cluster, live=True)
    assert report.signature.is_dynamic_signature is False
    assert report.signature.reason != "DYNAMIC_SIGNATURE_REQUIRED"
    assert report.signature.reason != "INVALID_SIGNATURE"
    params = {
        param.name: param
        for param in classify_cluster_params(cluster, report)
    }
    assert params["order_id"].kind != "dynamic_signature"
    assert params.get("ts") is None or params["ts"].kind != "dynamic_signature"


@pytest.mark.parametrize("status", [400, 404, 500])
def test_spring_timestamp_error_body_is_not_dynamic_signature(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    flow = _make_flow(
        path="/api/v2/orders",
        query=(("order_id", "42"), ("ts", "123")),
        response_body=b'{"ok":true}',
    )
    cluster = _make_cluster([flow])
    body = (
        f'{{"timestamp":"2026-12-25T00:00:00.000+00:00","status":{status},'
        '"error":"Not Found"}}'
    ).encode()
    monkeypatch.setattr(
        ablate_module,
        "diagnose_tls_and_replay",
        lambda *args, **kwargs: (_replay_result(status, body), _tls_ok(status)),
    )

    def fail_send(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("non-2xx baseline must not trigger mutation probes")

    monkeypatch.setattr(ablate_module, "send_request", fail_send)
    report = ablate_cluster(cluster, live=True)
    assert report.signature.is_dynamic_signature is False
    assert report.signature.reason is None


def test_expired_bearer_with_ts_param_is_auth_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flow = _make_flow(
        path="/api/v2/account",
        query=(("ts", "123"),),
        headers=(("authorization", "Bearer w2m_expired_token"),),
        response_body=b'{"user":"alice"}',
    )
    cluster = _make_cluster([flow])
    monkeypatch.setattr(
        ablate_module,
        "diagnose_tls_and_replay",
        lambda *args, **kwargs: (
            _replay_result(401, b'{"error":"session token expired"}'),
            _tls_ok(401),
        ),
    )

    def fail_send(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("auth rejection must not trigger mutation probes")

    monkeypatch.setattr(ablate_module, "send_request", fail_send)
    report = ablate_cluster(cluster, live=True)
    assert report.signature.is_dynamic_signature is False
    assert report.signature.reason == "AUTH_REJECTED"
    assert report.signature.baseline_status == 200
    assert report.signature.replay_status == 401
    assert "ts" in report.signature.candidate_query_params
    assert report.probe_count == 1


def test_invalid_signature_403_with_custom_x_header_is_dynamic_signature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flow = _make_flow(
        method="POST",
        path="/api/v2/signed",
        headers=(("x-s", "abc123"),),
        body_bytes=b'{"payload":"x"}',
        response_body=b'{"ok":true}',
    )
    cluster = _make_cluster([flow])
    monkeypatch.setattr(
        ablate_module,
        "diagnose_tls_and_replay",
        lambda *args, **kwargs: (
            _replay_result(403, b'{"error":"invalid signature"}'),
            _tls_ok(403),
        ),
    )

    def fail_send(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("baseline signature rejection must stop before probes")

    monkeypatch.setattr(ablate_module, "send_request", fail_send)
    report = ablate_cluster(cluster, live=True, allow_mutations=True)
    assert report.signature.is_dynamic_signature is True
    assert report.signature.reason == "INVALID_SIGNATURE"
    assert "x-s" in report.signature.candidate_headers
    params = {
        param.name: param
        for param in classify_cluster_params(cluster, report)
    }
    assert params["x-s"].kind == "dynamic_signature"


def test_protobuf_repeated_field_preserves_all_occurrences() -> None:
    raw = encode_protobuf(
        (
            WireField(field_number=1, wire_type=2, raw_value=b"order-x"),
            WireField(field_number=5, wire_type=2, raw_value=b"tag-a"),
            WireField(field_number=5, wire_type=2, raw_value=b"tag-b"),
            WireField(field_number=5, wire_type=2, raw_value=b"tag-c"),
        )
    )
    flow = _make_flow(
        method="POST",
        path="/api/v2/rpc/test",
        body_bytes=raw,
        body_content_type="application/x-protobuf",
    )
    cluster = _make_cluster([flow], protocol="protobuf")
    params = {
        param.name: param
        for param in classify_cluster_params(cluster, _empty_ablation())
    }
    repeated = params["field_5"]
    assert repeated.schema.kind == "array"
    assert repeated.schema.items is not None
    assert repeated.schema.items.kind == "string"
    assert repeated.default_value == ["tag-a", "tag-b", "tag-c"]
    assert repeated.example_values == (["tag-a", "tag-b", "tag-c"],)
    assert params["field_1"].schema.kind == "string"


def test_short_credential_names_classified_and_never_enum() -> None:
    query_flow = _make_flow(
        path="/api/v2/check",
        query=(
            ("pass", "query-pass-1"),
            ("pwd", "query-pwd-2"),
            ("pin", "query-pin-3"),
            ("page", "1"),
        ),
    )
    query_cluster = _make_cluster([query_flow])
    query_params = {
        param.name: param
        for param in classify_cluster_params(
            query_cluster,
            _empty_ablation(("pass", "pwd", "pin", "page")),
        )
    }
    for name in ("pass", "pwd", "pin"):
        assert query_params[name].kind == "credential"
        assert query_params[name].env_var == f"WIRE2MCP_{name.upper()}"
    assert query_params["page"].kind == "variable"

    body_flow = _make_flow(
        method="POST",
        path="/api/v2/login",
        body_bytes=(
            b'{"pass":"body-pass-1","pwd":"body-pwd-2","pin":"body-pin-3",'
            b'"username":"alice"}'
        ),
    )
    body_params = {
        param.name: param
        for param in classify_cluster_params(
            _make_cluster([body_flow]), _empty_ablation()
        )
    }
    for name in ("pass", "pwd", "pin"):
        assert body_params[name].kind == "credential"
    assert body_params["username"].kind == "variable"

    gql_flow = _make_flow(
        method="POST",
        path="/api/v2/graphql",
        body_bytes=json.dumps(
            {
                "query": (
                    'mutation Login { login(pass: "hunter2", pwd: "hunter3", '
                    'pin: "4321") { token } }'
                ),
                "operationName": "Login",
                "variables": {
                    "pass": "v1",
                    "pwd": "v2",
                    "pin": "v3",
                    "projectId": "p1",
                },
            }
        ).encode(),
    )
    gql_params = {
        param.name: param
        for param in classify_cluster_params(
            _make_cluster([gql_flow], protocol="graphql", graphql_operation="Login"),
            _empty_ablation(),
        )
    }
    for name in ("variables.pass", "variables.pwd", "variables.pin"):
        assert gql_params[name].kind == "credential"
    assert gql_params["variables.projectId"].kind == "variable"

    schema = infer_schema_from_values(
        [
            {
                "pass": "alpha",
                "pwd": "charlie",
                "pin": "echo",
                "password": "golf",
                "api_key": "india",
                "client_secret": "kilo",
                "mode": "fast",
            },
            {
                "pass": "bravo",
                "pwd": "delta",
                "pin": "foxtrot",
                "password": "hotel",
                "api_key": "juliet",
                "client_secret": "lima",
                "mode": "slow",
            },
        ]
    )
    assert schema.kind == "object"
    for name in ("pass", "pwd", "pin", "password", "api_key", "client_secret"):
        assert schema.properties[name].enum == (), name
    assert schema.properties["mode"].enum == ("fast", "slow")


def test_grpc_and_protobuf_mutation_detection_checks_method_prefix_only() -> None:
    from wire2mcp.analysis.ablate import is_mutating_request

    for path in (
        "/shop.PlaylistService/DeletePlaylist",
        "/bank.BudgetService/Transfer",
        "/ads.TargetService/DeleteTarget",
        "/shop.UserService/DeleteUser",
    ):
        assert is_mutating_request("POST", "grpc-web", path) is True, path
        assert is_mutating_request("POST", "protobuf", path) is True, path

    for path in (
        "/api/v2/rpc/telemetry.v1.QueryMetrics",
        "/telemetry.v1.TelemetryService/QueryMetrics",
        "/shop.UserService/GetUser",
        "/shop.PlaylistService/ListTracks",
    ):
        assert is_mutating_request("POST", "grpc-web", path) is False, path
        assert is_mutating_request("POST", "protobuf", path) is False, path


def test_url_encoded_high_entropy_cookie_is_classified_as_credential() -> None:
    flow = _make_flow(
        path="/api/yunQuoteCount.ajax",
        method="POST",
        headers=(("content-type", "application/json;charset=UTF-8"),),
        cookies=(
            ("_hqew_uen", "u%3D849201%26t%3D9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b"),
            ("Hm_lvt_9c14e7a660000edd280005fedf9fec5c", "1798178300"),
        ),
        body_bytes=b'{"keyword":"LM358"}',
        response_body=b'{"code":200,"data":true}',
    )
    cluster = _make_cluster([flow])
    report = ablate_cluster(cluster, live=False)
    assert "Hm_lvt_9c14e7a660000edd280005fedf9fec5c" in report.dropped_atoms
    params = {p.name: p for p in classify_cluster_params(cluster, report)}
    assert params["_hqew_uen"].kind == "credential"
    assert params["content-type"].kind == "constant"
