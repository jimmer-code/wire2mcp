from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from textual.widgets import DataTable, TabbedContent

from wire2mcp.analysis import analyze_flows, send_request
from wire2mcp.codecs.protobuf import (
    decode_protobuf,
    encode_protobuf,
    mutate_wire_fields,
)
from wire2mcp.export import (
    export_bundle,
    extract_secret_bindings,
    scan_for_leaked_secrets,
)
from wire2mcp.ingest import load_flows
from wire2mcp.ir import EndpointSpec, ExportConfig
from wire2mcp.tui import Wire2McpApp
from wire2mcp.verify import ArtifactCheck, VerifyReport, verify_exported_bundle

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.fixtures.generate_fixtures import NOISE_COOKIES, NOISE_HEADERS  # noqa: E402
from tests.target_server.proto import telemetry_pb2  # noqa: E402
from tests.target_server.server import RPC_TOKEN  # noqa: E402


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
    raise TimeoutError(f"Target server health endpoint not ready on {http_port}")


@pytest.fixture(scope="module")
def server(tmp_path_factory: pytest.TempPathFactory) -> ServerPorts:
    http_port = _free_port()
    h2_port = _free_port()
    tls_gate_port = _free_port()
    tls_reset_port = _free_port()
    cert_dir = tmp_path_factory.mktemp("wire2mcp_acceptance_certs")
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


@dataclass
class BundleState:
    fixture_name: str
    flows: list[Any]
    specs: list[EndpointSpec]
    out_dir: Path
    report: VerifyReport
    file_hashes: dict[str, str]


def _hash_bundle(directory: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(directory.iterdir()):
        if path.is_file():
            hashes[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


@pytest.fixture(scope="module")
def bundles(
    server: ServerPorts, tmp_path_factory: pytest.TempPathFactory
) -> dict[str, BundleState]:
    base_url = f"https://127.0.0.1:{server.h2_port}"
    states: dict[str, BundleState] = {}
    for fixture_name in ("mitm", "har"):
        capture_path = FIXTURES / f"dirty_session.{fixture_name}"
        flows = load_flows(capture_path)
        specs = analyze_flows(
            flows,
            live_ablate=True,
            base_url_override=base_url,
            verify_ssl=False,
        )
        out_dir = tmp_path_factory.mktemp(f"bundle_{fixture_name}")
        config = ExportConfig(runtime="both", http_engine="auto", verify_ssl=False)
        export_bundle(specs, out_dir, config)
        hashes = _hash_bundle(out_dir)
        report = verify_exported_bundle(specs, out_dir, insecure=True, timeout=20.0)
        states[fixture_name] = BundleState(
            fixture_name=fixture_name,
            flows=flows,
            specs=specs,
            out_dir=out_dir,
            report=report,
            file_hashes=hashes,
        )
    return states


def _by_tool(specs: list[EndpointSpec]) -> dict[str, EndpointSpec]:
    return {spec.tool_name: spec for spec in specs}


def test_gate1_replay_equivalence_across_all_artifacts(
    bundles: dict[str, BundleState],
) -> None:
    expected_tools = {
        "get_api_v2_orders_by_order_id",
        "get_api_v2_catalog_items",
        "get_api_v2_events_stream",
        "graphql_get_project_issues",
        "graphql_create_issue_comment",
        "rpc_telemetry_v1_query_metrics",
        "grpc_telemetry_v1_telemetry_service_query_metrics",
        "grpc_telemetry_v1_telemetry_service_query_metrics_text",
    }
    dynamic_tool = "post_api_v2_wallet_transfer"
    expected_targets = {
        "client.py",
        "client.ts",
        "curl",
        "mcp_server.py",
        "mcp_server.ts",
    }
    for fixture_name, state in bundles.items():
        report = state.report
        assert isinstance(report, VerifyReport)
        assert report.passed, f"{fixture_name}: " + "\n".join(
            f"{check.target} {check.tool_name}: {check.detail}"
            for check in report.checks
            if not check.passed
        )
        assert all(isinstance(check, ArtifactCheck) for check in report.checks)
        spec_by_tool = _by_tool(state.specs)
        assert expected_tools <= set(spec_by_tool)
        protocols = {spec.tool_name: spec.protocol for spec in state.specs}
        assert protocols["get_api_v2_orders_by_order_id"] == "json"
        assert protocols["get_api_v2_catalog_items"] == "json"
        assert protocols["get_api_v2_events_stream"] == "sse"
        assert protocols["graphql_get_project_issues"] == "graphql"
        assert protocols["graphql_create_issue_comment"] == "graphql"
        assert protocols["rpc_telemetry_v1_query_metrics"] == "protobuf"
        assert (
            protocols["grpc_telemetry_v1_telemetry_service_query_metrics"]
            == "grpc-web"
        )
        assert (
            protocols["grpc_telemetry_v1_telemetry_service_query_metrics_text"]
            == "grpc-web-text"
        )

        pairs = {(check.target, check.tool_name): check for check in report.replay_checks}
        for tool_name in expected_tools:
            for target in expected_targets:
                check = pairs.get((target, tool_name))
                assert check is not None, f"{fixture_name}: missing {target} {tool_name}"
                assert check.passed, f"{fixture_name}: {target} {tool_name}: {check.detail}"
        assert all(check.tool_name != dynamic_tool for check in report.replay_checks)
        assert len(report.replay_checks) == len(expected_tools) * len(expected_targets)


def test_gate2_ablation_precision_and_dynamic_signature(
    bundles: dict[str, BundleState],
) -> None:
    for _fixture_name, state in bundles.items():
        specs = _by_tool(state.specs)
        orders = specs["get_api_v2_orders_by_order_id"]
        ablation = orders.ablation
        required = {"x-app-client-id", "x-tenant-zone", "w2m_sess"}
        kept = set(ablation.kept_atoms)
        dropped = set(ablation.dropped_atoms)
        noise = set(NOISE_HEADERS) | set(NOISE_COOKIES)
        assert len(NOISE_HEADERS) == 30
        assert len(NOISE_COOKIES) == 10

        # Required recall 100%
        assert required <= kept
        # Noise removal >= 90% (in practice 100%)
        removed_noise = noise & dropped
        assert len(removed_noise) / len(noise) >= 0.90
        assert len(noise & kept) == 0
        assert ablation.total_candidates == len(noise) + len(required)
        # Probe count significantly below N=43 and below naive 1-by-1 deletion.
        assert ablation.probe_count < ablation.total_candidates // 3
        assert ablation.probe_count <= 10
        assert ablation.replay_verified is True

        wallet = specs["post_api_v2_wallet_transfer"]
        wallet_ablation = wallet.ablation
        assert wallet_ablation.signature.is_dynamic_signature is True
        assert wallet_ablation.replay_verified is False
        assert wallet_ablation.probe_count == 0
        assert {
            "x-timestamp",
            "x-nonce",
            "x-signature",
        } <= set(wallet_ablation.signature.candidate_headers)
        wallet_params = {param.name: param for param in wallet.params}
        for name in ("x-timestamp", "x-nonce", "x-signature"):
            assert wallet_params[name].kind == "dynamic_signature"


def test_gate3_schemaless_protobuf_roundtrip_mutate_reencode_and_live_replay(
    server: ServerPorts,
) -> None:
    flows = load_flows(FIXTURES / "dirty_session.mitm")
    target_flow = next(
        flow
        for flow in flows
        if flow.request.path == "/api/v2/rpc/telemetry.v1.QueryMetrics"
    )
    raw = target_flow.request.body.raw
    assert target_flow.request.body.protocol == "protobuf"

    # Schema-less bit-level round-trip from the real captured flow.
    fields = decode_protobuf(raw)
    assert encode_protobuf(fields) == raw

    mutated_fields = mutate_wire_fields(fields, {1: "mutated-api", 3: 9})
    mutated_raw = encode_protobuf(mutated_fields)
    assert mutated_raw != raw

    # Verify mutation against the hidden schema descriptor.
    parsed_request = telemetry_pb2.QueryMetricsRequest()
    parsed_request.ParseFromString(mutated_raw)
    assert parsed_request.service_name == "mutated-api"
    assert parsed_request.limit == 9
    assert parsed_request.region == "us-west-1"
    assert parsed_request.filter.window.start_epoch_ms == 1735000000000
    assert parsed_request.filter.window.end_epoch_ms == 1735003600000
    assert parsed_request.opaque_cursor == b"\x80\xff\x00\xfe\xde\xad\xbe\xef"
    assert parsed_request.client_build_rev == 42077

    # Live replay the re-encoded protobuf to the adversarial target server.
    url = (
        f"https://127.0.0.1:{server.h2_port}"
        "/api/v2/rpc/telemetry.v1.QueryMetrics"
    )
    result = send_request(
        "POST",
        url,
        headers={
            "x-rpc-token": RPC_TOKEN,
            "content-type": "application/x-protobuf",
            "accept": "application/x-protobuf",
        },
        body=mutated_raw,
        http_version="HTTP/2.0",
        timeout=10.0,
        verify_ssl=False,
    )
    assert result.error is None, result.error
    assert result.status_code == 200
    parsed_response = telemetry_pb2.QueryMetricsResponse()
    parsed_response.ParseFromString(result.body_raw)
    assert parsed_response.service_name == "mutated-api"
    assert parsed_response.region == "us-west-1"
    assert parsed_response.returned_count == 5
    assert len(parsed_response.points) == 5
    assert parsed_response.points[0].unit == "ms"
    assert parsed_response.next_cursor == b"\x80\xff\x00\xfe\x12\x34"
    assert parsed_response.echoed_build_rev == 42077


def test_gate4_toolchains_and_real_mcp_client_session(
    bundles: dict[str, BundleState],
) -> None:
    for fixture_name, state in bundles.items():
        report = state.report
        toolchain = {check.target: check for check in report.toolchain_checks}
        assert set(toolchain) == {"ruff", "pyright", "tsc"}
        for target, check in toolchain.items():
            assert check.passed, f"{fixture_name} {target}: {check.detail}"
            assert check.detail == "clean"
        # Verifier must not modify generated artifacts (zero edits).
        assert _hash_bundle(state.out_dir) == state.file_hashes


@pytest.mark.parametrize("fixture_name", ["mitm", "har"])
@pytest.mark.parametrize("server_name", ["mcp_server.py", "mcp_server.ts"])
async def test_gate4_mcp_client_session_initialize_list_and_call(
    bundles: dict[str, BundleState], fixture_name: str, server_name: str
) -> None:
    state = bundles[fixture_name]
    bindings = extract_secret_bindings(state.specs)
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "WIRE2MCP_INSECURE": "1",
        "NODE_TLS_REJECT_UNAUTHORIZED": "0",
    }
    for binding in bindings:
        env[binding.env_var] = binding.sample_value
    path = state.out_dir / server_name
    if server_name.endswith(".py"):
        command = sys.executable
        args = [str(path)]
    else:
        command = shutil.which("node") or "node"
        args = [str(path)]
    parameters = StdioServerParameters(command=command, args=args, env=env)
    async with (
        stdio_client(parameters) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        init_result = await session.initialize()
        assert init_result.server_info.name == "wire2mcp-mcp-server"
        listed = await session.list_tools()
        tools = [tool.model_dump(by_alias=True) for tool in listed.tools]
        names = {tool["name"] for tool in tools}
        assert "get_api_v2_orders_by_order_id" in names
        assert "get_api_v2_events_stream" in names
        assert "post_api_v2_wallet_transfer" in names
        serialized_tools = json.dumps(tools)
        for binding in bindings:
            assert binding.sample_value not in serialized_tools

        order_result = await session.call_tool(
            "get_api_v2_orders_by_order_id", {"order_id": "ord_9001"}
        )
        assert order_result.is_error is False
        order_payload = json.loads(order_result.content[0].text)  # type: ignore[union-attr]
        assert order_payload["order_id"] == "ord_9001"
        assert order_payload["status"] == "SHIPPED"
        assert order_payload["meta"]["zone"] == "ap-east-2"

        sse_result = await session.call_tool(
            "get_api_v2_events_stream", {"topic": "deployments", "count": "3"}
        )
        assert sse_result.is_error is False
        sse_payload = json.loads(sse_result.content[0].text)  # type: ignore[union-attr]
        assert isinstance(sse_payload, list)
        assert len(sse_payload) == 3
        assert sse_payload[0]["event"] == "status"
        assert sse_payload[2]["event"] == "done"


def test_gate5_zero_credential_leak_across_files_and_live_mcp_schemas(
    bundles: dict[str, BundleState],
) -> None:
    for fixture_name, state in bundles.items():
        report = state.report
        assert report.leak_scan_passed is True
        bindings = extract_secret_bindings(state.specs)
        forbidden: list[str] = []
        for binding in bindings:
            forbidden.append(binding.sample_value)
            if binding.prefix:
                forbidden.append(f"{binding.prefix}{binding.sample_value}")
        assert any(binding.env_var == "WIRE2MCP_W2M_SESS" for binding in bindings)
        for path in sorted(state.out_dir.iterdir()):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for literal in forbidden:
                assert literal not in text, f"{fixture_name} {path.name} leaked a token"
            assert scan_for_leaked_secrets(text, forbidden) == []
        leak_checks = {
            check.target: check
            for check in report.checks
            if check.target.startswith("leak_scan")
        }
        assert leak_checks["leak_scan"].passed
        assert leak_checks["leak_scan:mcp_server.py"].passed
        assert leak_checks["leak_scan:mcp_server.ts"].passed


def _run_cli(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(REPO_ROOT / "src"), str(REPO_ROOT), env.get("PYTHONPATH", "")]
    )
    return subprocess.run(
        [sys.executable, "-m", "wire2mcp.cli", *args],
        cwd=str(cwd) if cwd is not None else str(REPO_ROOT),
        env=env,
        text=True,
        capture_output=True,
        timeout=180,
        check=False,
    )


def test_cli_end_to_end(
    server: ServerPorts, tmp_path: Path
) -> None:
    capture = FIXTURES / "dirty_session.mitm"
    base_url = f"https://127.0.0.1:{server.h2_port}"

    inspect_result = _run_cli(["inspect", str(capture), "--json"])
    assert inspect_result.returncode == 0, inspect_result.stdout + inspect_result.stderr
    inspect_json = json.loads(inspect_result.stdout)
    assert inspect_json["flow_count"] == 20
    assert inspect_json["endpoint_count"] == 9
    tool_names = {endpoint["tool_name"] for endpoint in inspect_json["endpoints"]}
    assert "get_api_v2_orders_by_order_id" in tool_names
    assert "post_api_v2_wallet_transfer" in tool_names

    inspect_human = _run_cli(["inspect", str(capture)])
    assert inspect_human.returncode == 0
    assert "get_api_v2_orders_by_order_id" in inspect_human.stdout

    ablate_result = _run_cli(
        [
            "ablate",
            str(capture),
            "--base-url",
            base_url,
            "--insecure",
            "--json",
        ]
    )
    assert ablate_result.returncode == 0, ablate_result.stdout + ablate_result.stderr
    ablate_json = json.loads(ablate_result.stdout)
    ablate_by_tool = {
        endpoint["tool_name"]: endpoint for endpoint in ablate_json["endpoints"]
    }
    assert ablate_by_tool["get_api_v2_orders_by_order_id"]["probe_count"] <= 10
    assert {
        "x-app-client-id",
        "x-tenant-zone",
        "w2m_sess",
    } <= set(ablate_by_tool["get_api_v2_orders_by_order_id"]["kept_atoms"])
    assert (
        ablate_by_tool["post_api_v2_wallet_transfer"]["signature"][
            "is_dynamic_signature"
        ]
        is True
    )
    assert ablate_by_tool["post_api_v2_wallet_transfer"]["probe_count"] == 0

    export_dir = tmp_path / "cli-export"
    export_result = _run_cli(
        [
            "export",
            str(capture),
            "-o",
            str(export_dir),
            "--runtime",
            "both",
            "--engine",
            "auto",
            "--base-url",
            base_url,
            "--insecure",
            "--verify",
        ]
    )
    assert export_result.returncode == 0, export_result.stdout + export_result.stderr
    assert "Verification PASSED" in export_result.stdout
    for name in (
        "client.py",
        "client.ts",
        "commands.sh",
        "mcp_server.py",
        "mcp_server.ts",
        ".env.example",
    ):
        assert (export_dir / name).exists()

    verify_result = _run_cli(
        [
            "verify",
            str(capture),
            str(export_dir),
            "--base-url",
            base_url,
            "--insecure",
            "--json",
        ]
    )
    assert verify_result.returncode == 0, verify_result.stdout + verify_result.stderr
    verify_json = json.loads(verify_result.stdout)
    assert verify_json["passed"] is True
    assert verify_json["leak_scan_passed"] is True
    assert any(
        check["target"] == "client.py" and check["passed"] is True
        for check in verify_json["replay_checks"]
    )

    cert_result = _run_cli(["capture", "--cert-info"])
    assert cert_result.returncode == 0
    assert "mitmproxy-ca-cert.pem" in cert_result.stdout
    assert "CA certificate" in cert_result.stdout

    missing_result = _run_cli(["inspect", str(tmp_path / "missing.mitm")])
    assert missing_result.returncode != 0


async def test_tui_end_to_end(
    bundles: dict[str, BundleState], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = bundles["mitm"]
    app = Wire2McpApp(
        state.specs,
        FIXTURES / "dirty_session.mitm",
        base_url=state.specs[0].base_url,
        insecure=True,
    )
    async with app.run_test(size=(140, 45)) as pilot:
        await pilot.pause()
        table = app.query_one("#endpoint-table", DataTable)
        assert table.row_count == len(state.specs)
        tabs = app.query_one("#detail-tabs", TabbedContent)
        assert tabs.active == "overview"

        await pilot.press("2")
        await pilot.pause()
        assert tabs.active == "params"
        await pilot.press("3")
        await pilot.pause()
        assert tabs.active == "code"
        await pilot.press("1")
        await pilot.pause()
        assert tabs.active == "overview"

        await pilot.press("e")
        await pilot.pause()
        await pilot.pause()
        export_dir = tmp_path / "wire2mcp-out"
        assert app.last_export_dir == Path("./wire2mcp-out")
        assert (export_dir / "client.py").exists()
        assert (export_dir / "mcp_server.ts").exists()
        await pilot.press("q")
        await pilot.pause()
