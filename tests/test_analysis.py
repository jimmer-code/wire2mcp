from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

from wire2mcp.analysis import (
    analyze_flows,
    cluster_flows,
    diagnose_tls_and_replay,
    infer_schema_from_values,
    is_noise_flow,
    normalize_path,
    project_response,
    send_request,
)
from wire2mcp.ingest import load_flows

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
    assert ablation.probe_count <= 22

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
    assert ablation.probe_count == 0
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
