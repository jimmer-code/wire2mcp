from __future__ import annotations

import base64
import json
import os
import socket
import struct
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from tests.target_server.proto import telemetry_pb2  # noqa: E402
from tests.target_server.server import (  # noqa: E402
    GQL_BEARER,
    GQL_WORKSPACE,
    REQUIRED_CLIENT_ID,
    REQUIRED_SESSION_COOKIE,
    REQUIRED_TENANT_ZONE,
    RPC_TOKEN,
    SSE_BEARER,
    WALLET_BEARER,
    compute_wallet_signature,
)

# 30 realistic browser/telemetry noise headers
NOISE_HEADERS: dict[str, str] = {
    "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "accept": "application/json, text/plain, */*",
    "accept-language": "en-US,en;q=0.9,zh-CN;q=0.8",
    "accept-encoding": "gzip, deflate",
    "cache-control": "no-cache",
    "pragma": "no-cache",
    "dnt": "1",
    "priority": "u=1, i",
    "origin": "https://app.wire2mcp.local",
    "referer": "https://app.wire2mcp.local/dashboard/orders",
    "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"macOS"',
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
    "sec-fetch-dest": "empty",
    "upgrade-insecure-requests": "1",
    "x-request-id": "req_00112233445566778899",
    "x-b3-traceid": "463ac35c9f6413ad48485a3953bb6124",
    "x-b3-spanid": "0020000000000001",
    "x-datadog-trace-id": "741298562310492184",
    "x-forwarded-for": "198.51.100.42",
    "x-client-viewport": "1920x1080",
    "x-device-memory": "8",
    "x-dpr": "2",
    "x-screen-width": "1920",
    "x-timezone": "Asia/Shanghai",
    "x-lang-pref": "zh-CN",
    "x-ab-bucket": "checkout_v3_control",
    "x-ui-theme": "dark",
}

# 10 realistic browser noise cookie sub-keys
NOISE_COOKIES: dict[str, str] = {
    "_ga": "GA1.1.1847291042.1700000000",
    "_gid": "GA1.1.992817263.1700000100",
    "_fbp": "fb.1.1700000000123.881927361",
    "theme": "dark",
    "sidebar_collapsed": "0",
    "ab_exp_01": "variant_b",
    "utm_src": "organic_search",
    "last_visit": "2026-12-24T18:00:00Z",
    "consent_v2": "granted",
    "csrf_stale": "deadbeef12345678",
}


def build_cookie_header(extra: dict[str, str] | None = None) -> str:
    merged = dict(NOISE_COOKIES)
    if extra:
        merged.update(extra)
    return "; ".join(f"{k}={v}" for k, v in merged.items())


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise TimeoutError(f"Port {port} did not open within {timeout}s")


def make_pb_request(service: str, region: str, limit: int) -> bytes:
    req = telemetry_pb2.QueryMetricsRequest()
    req.service_name = service
    req.region = region
    req.limit = limit
    req.mode = telemetry_pb2.AGGREGATION_P95
    req.filter.window.start_epoch_ms = 1735000000000
    req.filter.window.end_epoch_ms = 1735003600000
    req.filter.window.include_boundary = True
    req.filter.timezone_offset_min = -480
    t1 = req.filter.tags.add()
    t1.key = "env"
    t1.value = "prod"
    t1.negated = False
    t2 = req.filter.tags.add()
    t2.key = "canary"
    t2.value = "true"
    t2.negated = True
    req.opaque_cursor = b"\x80\xff\x00\xfe\xde\xad\xbe\xef"
    req.bucket_ids.extend([10, 25, 50, 100, 250])
    req.sampling_rate = 0.25
    req.min_score = 0.875
    req.trace_seed = 0xCAFEBABE12345678
    req.shard_hash = 0xDEADBEEF
    req.labels["team"] = "core-net"
    req.labels["tier"] = "p0"
    req.internal_routing_blob = b"\x01\x02\x99\xaa\xbb\xff\x00\x7f"
    req.client_build_rev = 42077
    return req.SerializeToString()


def main() -> None:
    fixtures_dir = Path(__file__).resolve().parent
    mitm_path = fixtures_dir / "dirty_session.mitm"
    har_path = fixtures_dir / "dirty_session.har"
    for p in (mitm_path, har_path):
        if p.exists():
            p.unlink()

    http_port = free_port()
    h2_port = free_port()
    tls_gate_port = free_port()
    tls_reset_port = free_port()
    proxy_port = free_port()

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)

    server_proc = subprocess.Popen(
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
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )

    mitm_proc = subprocess.Popen(
        [
            "mitmdump",
            "-p",
            str(proxy_port),
            "--ssl-insecure",
            "-w",
            str(mitm_path),
            "--set",
            f"hardump={har_path}",
            "-q",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )

    try:
        wait_for_port(http_port)
        wait_for_port(h2_port)
        wait_for_port(proxy_port)

        base_http = f"http://127.0.0.1:{http_port}"
        base_h2 = f"https://127.0.0.1:{h2_port}"

        with httpx.Client(
            proxy=f"http://127.0.0.1:{proxy_port}",
            verify=False,
            http2=True,
            timeout=10.0,
        ) as client:
            summary: list[tuple[str, int, str]] = []

            # 0. Static assets & tracking beacons (noise)
            for path in ("/static/app.bundle.js", "/static/styles.css", "/static/logo.png"):
                r = client.get(f"{base_http}{path}", headers=NOISE_HEADERS)
                summary.append((f"GET {path}", r.status_code, r.http_version))
            for path in ("/analytics/collect", "/cdn-cgi/rum"):
                r = client.post(
                    f"{base_http}{path}",
                    headers=NOISE_HEADERS,
                    json={"event": "page_view", "ts": int(time.time())},
                )
                summary.append((f"POST {path}", r.status_code, r.http_version))

            # 1. Noisy auth order endpoint (2 samples over HTTP/2 HTTPS with 30 noise headers + 10 noise cookies)
            for oid in ("ord_9001", "ord_9002"):
                hdrs = {
                    **NOISE_HEADERS,
                    "x-app-client-id": REQUIRED_CLIENT_ID,
                    "x-tenant-zone": REQUIRED_TENANT_ZONE,
                    "cookie": build_cookie_header({"w2m_sess": REQUIRED_SESSION_COOKIE}),
                    "x-request-id": f"req_{uuid.uuid4().hex[:16]}",
                }
                r = client.get(f"{base_h2}/api/v2/orders/{oid}", headers=hdrs)
                assert r.status_code == 200, r.text
                summary.append((f"GET /api/v2/orders/{oid}", r.status_code, r.http_version))

            # 2. Multi-sample pagination & filtering (4 samples with noisy query params)
            catalog_queries = [
                {"category": "electronics", "page": "1", "page_size": "2", "sort": "price_asc", "_t": "1735000001", "utm_source": "nav"},
                {"category": "electronics", "page": "2", "page_size": "2", "sort": "price_asc", "in_stock": "true", "_t": "1735000002", "spm": "a1.b2"},
                {"category": "books", "page": "1", "page_size": "2", "sort": "newest", "_t": "1735000003", "ref_click_id": "clk_99"},
                {"category": "hardware", "page": "1", "page_size": "5", "tag": "metal", "_t": "1735000004"},
            ]
            for q in catalog_queries:
                hdrs = {
                    **NOISE_HEADERS,
                    "x-app-client-id": REQUIRED_CLIENT_ID,
                    "cookie": build_cookie_header(),
                    "x-request-id": f"req_{uuid.uuid4().hex[:16]}",
                }
                r = client.get(f"{base_h2}/api/v2/catalog/items", params=q, headers=hdrs)
                assert r.status_code == 200, r.text
                summary.append((f"GET /api/v2/catalog/items?category={q['category']}", r.status_code, r.http_version))

            # 3. Anti-replay dynamic signature endpoint (2 valid signed samples at capture time)
            for amt, dest in ((1500, "acct_dest_01"), (2900, "acct_dest_02")):
                raw_body = json.dumps(
                    {"to_account": dest, "amount_cents": amt, "currency": "USD"},
                    separators=(",", ":"),
                ).encode("utf-8")
                ts = int(time.time())
                nonce = uuid.uuid4().hex
                sig = compute_wallet_signature(ts, nonce, raw_body)
                hdrs = {
                    **NOISE_HEADERS,
                    "authorization": f"Bearer {WALLET_BEARER}",
                    "content-type": "application/json",
                    "x-timestamp": str(ts),
                    "x-nonce": nonce,
                    "x-signature": sig,
                    "cookie": build_cookie_header(),
                }
                r = client.post(f"{base_h2}/api/v2/wallet/transfer", content=raw_body, headers=hdrs)
                assert r.status_code == 200, r.text
                summary.append((f"POST /api/v2/wallet/transfer ({amt})", r.status_code, r.http_version))

            # 4a. SSE streaming endpoint
            hdrs = {
                **NOISE_HEADERS,
                "accept": "text/event-stream",
                "authorization": f"Bearer {SSE_BEARER}",
                "cookie": build_cookie_header(),
            }
            r = client.get(f"{base_http}/api/v2/events/stream", params={"topic": "deployments", "count": "3"}, headers=hdrs)
            assert r.status_code == 200 and "event: done" in r.text, r.text
            summary.append(("GET /api/v2/events/stream", r.status_code, r.http_version))

            # 4b. GraphQL POST (2 distinct operations on same URL)
            gql_hdrs = {
                **NOISE_HEADERS,
                "authorization": f"Bearer {GQL_BEARER}",
                "x-workspace-id": GQL_WORKSPACE,
                "content-type": "application/json",
                "cookie": build_cookie_header(),
            }
            gql_query_1 = {
                "operationName": "GetProjectIssues",
                "variables": {"projectId": "proj_42", "states": ["OPEN", "TRIAGE"], "limit": 5},
                "query": "query GetProjectIssues($projectId: ID!, $states: [IssueState!], $limit: Int) { projectIssues(projectId: $projectId, states: $states, limit: $limit) { id title state priority } }",
            }
            r = client.post(f"{base_h2}/api/v2/graphql", json=gql_query_1, headers=gql_hdrs)
            assert r.status_code == 200, r.text
            summary.append(("POST /api/v2/graphql (GetProjectIssues)", r.status_code, r.http_version))

            gql_mut = {
                "operationName": "CreateIssueComment",
                "variables": {"issueId": "iss_1", "body": "Verified HPACK table reset"},
                "query": "mutation CreateIssueComment($issueId: ID!, $body: String!) { createIssueComment(issueId: $issueId, body: $body) { id issueId body created } }",
            }
            r = client.post(f"{base_h2}/api/v2/graphql", json=gql_mut, headers=gql_hdrs)
            assert r.status_code == 200, r.text
            summary.append(("POST /api/v2/graphql (CreateIssueComment)", r.status_code, r.http_version))

            # 5. Protobuf-over-HTTP (2 samples)
            for svc, reg, lim in (("checkout-api", "us-west-1", 3), ("search-api", "eu-central-1", 2)):
                pb_bytes = make_pb_request(svc, reg, lim)
                pb_hdrs = {
                    **NOISE_HEADERS,
                    "x-rpc-token": RPC_TOKEN,
                    "content-type": "application/x-protobuf",
                    "accept": "application/x-protobuf",
                    "cookie": build_cookie_header(),
                }
                r = client.post(
                    f"{base_h2}/api/v2/rpc/telemetry.v1.QueryMetrics",
                    content=pb_bytes,
                    headers=pb_hdrs,
                )
                assert r.status_code == 200, r.text
                summary.append((f"POST /api/v2/rpc/telemetry.v1.QueryMetrics ({svc})", r.status_code, r.http_version))

            # 5b. gRPC-Web & gRPC-Web-Text (5-byte framed Protobuf over HTTP/2)
            grpc_pb = make_pb_request("payments-api", "ap-east-2", 2)
            grpc_framed = struct.pack("!BI", 0, len(grpc_pb)) + grpc_pb
            grpc_web_hdrs = {
                **NOISE_HEADERS,
                "x-rpc-token": RPC_TOKEN,
                "content-type": "application/grpc-web+proto",
                "accept": "application/grpc-web+proto",
                "x-grpc-web": "1",
                "cookie": build_cookie_header(),
            }
            r = client.post(
                f"{base_h2}/telemetry.v1.TelemetryService/QueryMetrics",
                content=grpc_framed,
                headers=grpc_web_hdrs,
            )
            assert r.status_code == 200, r.text
            summary.append(("POST /telemetry.v1.TelemetryService/QueryMetrics (grpc-web)", r.status_code, r.http_version))

            grpc_text_hdrs = {
                **NOISE_HEADERS,
                "x-rpc-token": RPC_TOKEN,
                "content-type": "application/grpc-web-text",
                "accept": "application/grpc-web-text",
                "x-grpc-web": "1",
                "cookie": build_cookie_header(),
            }
            r = client.post(
                f"{base_h2}/telemetry.v1.TelemetryService/QueryMetrics",
                content=base64.b64encode(grpc_framed),
                headers=grpc_text_hdrs,
            )
            assert r.status_code == 200, r.text
            summary.append(("POST /telemetry.v1.TelemetryService/QueryMetrics (grpc-web-text)", r.status_code, r.http_version))

        # Gracefully stop mitmdump so it flushes both .mitm and .har
        mitm_proc.terminate()
        mitm_proc.wait(timeout=5)
        server_proc.terminate()
        server_proc.wait(timeout=5)

        har_data = json.loads(har_path.read_text(encoding="utf-8"))
        entries = har_data["log"]["entries"]
        print(f"Captured {len(summary)} requests -> HAR entries={len(entries)}, har_bytes={har_path.stat().st_size}, mitm_bytes={mitm_path.stat().st_size}")
        for label, status, ver in summary:
            print(f"  {status} [{ver}] {label}")
    finally:
        for p in (mitm_proc, server_proc):
            if p.poll() is None:
                p.kill()


if __name__ == "__main__":
    main()
