from __future__ import annotations

import argparse
import asyncio
import base64
import gzip
import hashlib
import hmac
import json
import signal
import ssl
import struct
import time
import uuid
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import h2.config
import h2.connection
import h2.events
from hypercorn.asyncio import serve
from hypercorn.config import Config as HypercornConfig
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from tests.target_server.certs import ensure_localhost_cert
from tests.target_server.proto import telemetry_pb2
from tests.target_server.tls_ja3 import ClientHelloInfo, looks_like_browser_tls, parse_client_hello

# Shared adversarial test secrets (test-only fixtures, never production credentials)
REQUIRED_CLIENT_ID = "w2m-web-prod-77"
REQUIRED_TENANT_ZONE = "ap-east-2"
REQUIRED_SESSION_COOKIE = "tok_9f8e7d6c5b4a3210fedcba9876543210"
WALLET_BEARER = "w2m_wallet_bearer_a1b2c3d4e5f60718"
WALLET_HMAC_SECRET = b"w2m_test_hmac_signing_key_99887766"
SSE_BEARER = "w2m_sse_live_secret_88421a9c"
GQL_BEARER = "w2m_gql_token_771029ff"
GQL_WORKSPACE = "ws_alpha"
RPC_TOKEN = "rpc_sec_5544332211aabbcc"

# Tiny 1x1 transparent PNG
TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)

CATALOG_DB: list[dict[str, Any]] = [
    {
        "sku": "EL-1001",
        "title": "USB-C Logic Analyzer 16ch",
        "category": "electronics",
        "price_cents": 18900,
        "status": "ACTIVE",
        "in_stock": True,
        "tags": ["debug", "hardware", "usb"],
        "discount_pct": 10,
        "warranty": {"months": 24, "provider": "LabCare"},
        "seller": {"id": "sel_01", "name": "SignalWorks", "verified": True, "badges": ["top", "fast"]},
    },
    {
        "sku": "EL-1002",
        "title": "Benchtop Programmable PSU",
        "category": "electronics",
        "price_cents": 24500,
        "status": "BACKORDER",
        "in_stock": False,
        "tags": ["power", "bench"],
        "seller": {"id": "sel_02", "name": "VoltSupply", "verified": True, "badges": ["pro"]},
    },
    {
        "sku": "EL-1003",
        "title": "RF Spectrum Handheld Probe",
        "category": "electronics",
        "price_cents": 41200,
        "status": "ACTIVE",
        "in_stock": True,
        "tags": ["rf", "debug"],
        "discount_pct": 5,
        "seller": {"id": "sel_01", "name": "SignalWorks", "verified": True, "badges": ["top"]},
    },
    {
        "sku": "BK-2001",
        "title": "Network Protocol Reverse Engineering",
        "category": "books",
        "price_cents": 5900,
        "status": "ACTIVE",
        "in_stock": True,
        "tags": ["networking", "security"],
        "seller": {"id": "sel_03", "name": "TechPress", "verified": False, "badges": []},
    },
    {
        "sku": "BK-2002",
        "title": "Compilers & Wire Formats",
        "category": "books",
        "price_cents": 6400,
        "status": "DISCONTINUED",
        "in_stock": False,
        "tags": ["compilers"],
        "warranty": None,
        "seller": {"id": "sel_03", "name": "TechPress", "verified": False, "badges": []},
    },
    {
        "sku": "HW-3001",
        "title": "CNC Aluminum Enclosure",
        "category": "hardware",
        "price_cents": 7800,
        "status": "ACTIVE",
        "in_stock": True,
        "tags": ["enclosure", "metal"],
        "discount_pct": 15,
        "warranty": {"months": 12, "provider": "MechGuard"},
        "seller": {"id": "sel_04", "name": "PrecisionFab", "verified": True, "badges": ["iso9001"]},
    },
]

ORDERS_DB: dict[str, dict[str, Any]] = {
    "ord_9001": {
        "order_id": "ord_9001",
        "customer_tier": "PRO",
        "status": "SHIPPED",
        "currency": "USD",
        "total_cents": 37800,
        "items": [
            {"sku": "EL-1001", "qty": 2, "unit_price_cents": 18900},
        ],
    },
    "ord_9002": {
        "order_id": "ord_9002",
        "customer_tier": "STANDARD",
        "status": "PENDING",
        "currency": "USD",
        "total_cents": 5900,
        "items": [
            {"sku": "BK-2001", "qty": 1, "unit_price_cents": 5900},
        ],
    },
}

ISSUES_DB: list[dict[str, Any]] = [
    {"id": "iss_1", "projectId": "proj_42", "title": "Fix HTTP/2 HPACK table", "state": "OPEN", "priority": 1},
    {"id": "iss_2", "projectId": "proj_42", "title": "Handle packed varint decode", "state": "TRIAGE", "priority": 2},
    {"id": "iss_3", "projectId": "proj_42", "title": "Close stale SSE stream", "state": "CLOSED", "priority": 3},
    {"id": "iss_4", "projectId": "proj_99", "title": "Other project issue", "state": "OPEN", "priority": 1},
]

_SEEN_NONCES: dict[str, float] = {}


def _now_meta() -> dict[str, Any]:
    now_ms = int(time.time() * 1000)
    return {
        "trace_id": f"tr_{uuid.uuid4().hex}",
        "server_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ms / 1000)),
        "server_time_ms": now_ms,
        "request_nonce": uuid.uuid4().hex[:12],
    }


def _parse_cookies(cookie_header: str) -> dict[str, str]:
    c = SimpleCookie()
    c.load(cookie_header)
    return {k: v.value for k, v in c.items()}


def _maybe_gzip_json(request: Request, payload: dict[str, Any], status_code: int = 200) -> Response:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ae = request.headers.get("accept-encoding", "")
    if "gzip" in ae and request.query_params.get("raw") != "1":
        compressed = gzip.compress(raw)
        return Response(
            content=compressed,
            status_code=status_code,
            media_type="application/json",
            headers={"Content-Encoding": "gzip", "Vary": "Accept-Encoding"},
        )
    return Response(content=raw, status_code=status_code, media_type="application/json")


def compute_wallet_signature(timestamp: int, nonce: str, raw_body: bytes) -> str:
    msg = f"{timestamp}.{nonce}.".encode("utf-8") + raw_body
    return hmac.new(WALLET_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


async def handle_health(request: Request) -> Response:
    return JSONResponse({"ok": True, "server_time_ms": int(time.time() * 1000)})


async def handle_order(request: Request) -> Response:
    """Endpoint 1: requires 2 custom headers + 1 specific cookie sub-key among heavy noise."""
    if request.headers.get("x-app-client-id") != REQUIRED_CLIENT_ID:
        return JSONResponse({"error": "MISSING_OR_INVALID_CLIENT_ID"}, status_code=401)
    if request.headers.get("x-tenant-zone") != REQUIRED_TENANT_ZONE:
        return JSONResponse({"error": "MISSING_OR_INVALID_TENANT_ZONE"}, status_code=403)
    cookies = _parse_cookies(request.headers.get("cookie", ""))
    if cookies.get("w2m_sess") != REQUIRED_SESSION_COOKIE:
        return JSONResponse({"error": "INVALID_SESSION_COOKIE"}, status_code=401)

    order_id = request.path_params["order_id"]
    order = ORDERS_DB.get(order_id)
    if order is None:
        return JSONResponse({"error": "ORDER_NOT_FOUND", "order_id": order_id}, status_code=404)

    meta = _now_meta()
    payload = {
        **order,
        "trace_id": meta["trace_id"],
        "server_time": meta["server_time"],
        "meta": {"request_nonce": meta["request_nonce"], "zone": REQUIRED_TENANT_ZONE},
    }
    return _maybe_gzip_json(request, payload)


async def handle_catalog(request: Request) -> Response:
    """Endpoint 2: multi-sample pagination & filtering with optional/nested/enum fields."""
    if request.headers.get("x-app-client-id") != REQUIRED_CLIENT_ID:
        return JSONResponse({"error": "MISSING_OR_INVALID_CLIENT_ID"}, status_code=401)

    category = request.query_params.get("category")
    if category not in {"electronics", "books", "hardware"}:
        return JSONResponse(
            {"error": "INVALID_CATEGORY", "allowed": ["electronics", "books", "hardware"]},
            status_code=400,
        )

    page = max(1, int(request.query_params.get("page", "1")))
    page_size = max(1, min(20, int(request.query_params.get("page_size", "2"))))
    sort = request.query_params.get("sort", "newest")
    in_stock = request.query_params.get("in_stock")
    tag = request.query_params.get("tag")

    filtered = [item for item in CATALOG_DB if item["category"] == category]
    if in_stock is not None:
        want_stock = in_stock.lower() == "true"
        filtered = [item for item in filtered if item["in_stock"] is want_stock]
    if tag:
        filtered = [item for item in filtered if tag in item["tags"]]

    if sort == "price_asc":
        filtered.sort(key=lambda x: x["price_cents"])
    elif sort == "price_desc":
        filtered.sort(key=lambda x: -x["price_cents"])

    total = len(filtered)
    start = (page - 1) * page_size
    page_items = filtered[start : start + page_size]
    total_pages = max(1, (total + page_size - 1) // page_size)
    meta = _now_meta()
    payload = {
        "category": category,
        "page": page,
        "page_size": page_size,
        "total_items": total,
        "total_pages": total_pages,
        "has_more": page < total_pages,
        "items": page_items,
        "trace_id": meta["trace_id"],
        "server_time": meta["server_time"],
    }
    return _maybe_gzip_json(request, payload)


async def handle_wallet_transfer(request: Request) -> Response:
    """Endpoint 3: anti-replay dynamic signature (timestamp + single-use nonce + HMAC(body))."""
    if request.headers.get("authorization") != f"Bearer {WALLET_BEARER}":
        return JSONResponse({"error": "UNAUTHORIZED"}, status_code=401)

    ts_raw = request.headers.get("x-timestamp", "")
    nonce = request.headers.get("x-nonce", "")
    sig = request.headers.get("x-signature", "")
    if not ts_raw or not nonce or not sig:
        return JSONResponse({"error": "MISSING_SIGNATURE_HEADERS"}, status_code=401)

    try:
        ts = int(ts_raw)
    except ValueError:
        return JSONResponse({"error": "INVALID_TIMESTAMP"}, status_code=400)

    now = time.time()
    # Prune old nonces
    expired = [k for k, v in _SEEN_NONCES.items() if now - v > 30]
    for k in expired:
        _SEEN_NONCES.pop(k, None)

    if abs(now - ts) > 5:
        return JSONResponse(
            {"error": "SIGNATURE_EXPIRED", "drift_seconds": round(now - ts, 2)},
            status_code=401,
        )

    raw_body = await request.body()
    expected = compute_wallet_signature(ts, nonce, raw_body)
    if not hmac.compare_digest(sig, expected):
        return JSONResponse({"error": "INVALID_SIGNATURE"}, status_code=401)

    if nonce in _SEEN_NONCES:
        return JSONResponse({"error": "REPLAY_DETECTED"}, status_code=401)
    _SEEN_NONCES[nonce] = now

    body = json.loads(raw_body.decode("utf-8"))
    meta = _now_meta()
    return JSONResponse(
        {
            "transfer_id": f"tx_{hashlib.sha256(nonce.encode()).hexdigest()[:10]}",
            "status": "ACCEPTED",
            "to_account": body.get("to_account"),
            "amount_cents": body.get("amount_cents"),
            "currency": body.get("currency", "USD"),
            "trace_id": meta["trace_id"],
            "server_time": meta["server_time"],
        }
    )


async def handle_events_stream(request: Request) -> Response:
    """Endpoint 4a: SSE streaming endpoint."""
    if request.headers.get("authorization") != f"Bearer {SSE_BEARER}":
        return JSONResponse({"error": "UNAUTHORIZED_SSE"}, status_code=401)

    topic = request.query_params.get("topic", "deployments")
    count = max(1, min(10, int(request.query_params.get("count", "3"))))

    async def event_gen():
        for idx in range(1, count + 1):
            meta = _now_meta()
            event_type = "done" if idx == count else ("status" if idx == 1 else "chunk")
            data = {
                "seq": idx,
                "topic": topic,
                "stage": event_type,
                "progress_pct": int(idx * 100 / count),
                "trace_id": meta["trace_id"],
                "server_time": meta["server_time"],
            }
            yield f"id: {idx}\nevent: {event_type}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"
            await asyncio.sleep(0.015)

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def handle_graphql(request: Request) -> Response:
    """Endpoint 4b: GraphQL POST endpoint supporting query & mutation on same path."""
    if request.headers.get("authorization") != f"Bearer {GQL_BEARER}":
        return JSONResponse({"errors": [{"message": "UNAUTHENTICATED"}]}, status_code=401)
    if request.headers.get("x-workspace-id") != GQL_WORKSPACE:
        return JSONResponse({"errors": [{"message": "INVALID_WORKSPACE"}]}, status_code=403)

    body = await request.json()
    op = body.get("operationName") or ""
    variables = body.get("variables") or {}
    query = body.get("query") or ""
    meta = _now_meta()

    if op == "GetProjectIssues" or "projectIssues" in query:
        project_id = variables.get("projectId", "proj_42")
        states = set(variables.get("states") or ["OPEN", "TRIAGE", "CLOSED"])
        limit = int(variables.get("limit", 10))
        matched = [
            i for i in ISSUES_DB if i["projectId"] == project_id and i["state"] in states
        ][:limit]
        return _maybe_gzip_json(
            request,
            {
                "data": {"projectIssues": matched},
                "extensions": {"trace_id": meta["trace_id"], "server_time": meta["server_time"]},
            },
        )

    if op == "CreateIssueComment" or "createIssueComment" in query:
        issue_id = variables.get("issueId", "iss_1")
        comment_body = variables.get("body", "")
        return JSONResponse(
            {
                "data": {
                    "createIssueComment": {
                        "id": f"cmt_{hashlib.sha1(f'{issue_id}:{comment_body}'.encode()).hexdigest()[:8]}",
                        "issueId": issue_id,
                        "body": comment_body,
                        "created": True,
                    }
                },
                "extensions": {"trace_id": meta["trace_id"], "server_time": meta["server_time"]},
            }
        )

    return JSONResponse({"errors": [{"message": f"Unknown operation: {op}"}]}, status_code=400)


async def handle_protobuf_rpc(request: Request) -> Response:
    """Endpoint 5: Protobuf-over-HTTP without exposing .proto at runtime."""
    if request.headers.get("x-rpc-token") != RPC_TOKEN:
        return Response(content=b"unauthorized", status_code=401)
    ct = request.headers.get("content-type", "")
    if "protobuf" not in ct and "octet-stream" not in ct:
        return Response(content=b"unsupported media type", status_code=415)

    raw = await request.body()
    req = telemetry_pb2.QueryMetricsRequest()
    req.ParseFromString(raw)
    if not req.service_name or req.limit <= 0:
        return Response(content=b"invalid request", status_code=400)

    resp = telemetry_pb2.QueryMetricsResponse()
    resp.service_name = req.service_name
    resp.region = req.region or "us-west-1"
    count = min(req.limit, 5)
    resp.returned_count = count
    base_ts = req.filter.window.start_epoch_ms or 1700000000000
    for i in range(count):
        pt = resp.points.add()
        pt.timestamp_ms = base_ts + i * 60_000
        pt.value = round(42.5 + i * 1.25 + (req.sampling_rate or 0.0), 4)
        pt.unit = "ms"
    resp.next_cursor = b"\x80\xff\x00\xfe\x12\x34"
    resp.trace_id = f"tr_{uuid.uuid4().hex}"
    resp.server_time_ms = int(time.time() * 1000)
    resp.echoed_build_rev = req.client_build_rev
    return Response(content=resp.SerializeToString(), media_type="application/x-protobuf")


def _encode_grpc_frame(payload: bytes, compressed: bool = False, flag_override: int | None = None) -> bytes:
    flag = flag_override if flag_override is not None else (1 if compressed else 0)
    data = gzip.compress(payload) if compressed and flag_override is None else payload
    return struct.pack("!BI", flag, len(data)) + data


def _decode_first_grpc_frame(raw: bytes) -> bytes:
    if len(raw) < 5:
        raise ValueError("Truncated gRPC frame")
    flag, length = struct.unpack("!BI", raw[:5])
    payload = raw[5 : 5 + length]
    if len(payload) != length:
        raise ValueError("Incomplete gRPC frame")
    if flag == 1:
        return gzip.decompress(payload)
    return payload


async def handle_grpc_query_metrics(request: Request) -> Response:
    """Endpoint 5b: gRPC / gRPC-Web / gRPC-Web-Text over HTTP/2 using 5-byte length-prefixed framing."""
    if request.headers.get("x-rpc-token") != RPC_TOKEN:
        return Response(
            content=b"",
            status_code=200,
            media_type="application/grpc-web+proto",
            headers={"grpc-status": "16", "grpc-message": "UNAUTHENTICATED"},
        )
    ct = request.headers.get("content-type", "").lower()
    raw = await request.body()
    is_web_text = "grpc-web-text" in ct
    is_web = "grpc-web" in ct
    if is_web_text:
        raw = base64.b64decode(raw)
    try:
        pb_bytes = _decode_first_grpc_frame(raw)
    except ValueError:
        return Response(content=b"invalid grpc frame", status_code=400)

    req = telemetry_pb2.QueryMetricsRequest()
    req.ParseFromString(pb_bytes)
    if not req.service_name or req.limit <= 0:
        return Response(
            content=b"",
            status_code=200,
            media_type=ct or "application/grpc-web+proto",
            headers={"grpc-status": "3", "grpc-message": "INVALID_ARGUMENT"},
        )

    resp = telemetry_pb2.QueryMetricsResponse()
    resp.service_name = req.service_name
    resp.region = req.region or "us-west-1"
    count = min(req.limit, 5)
    resp.returned_count = count
    base_ts = req.filter.window.start_epoch_ms or 1700000000000
    for i in range(count):
        pt = resp.points.add()
        pt.timestamp_ms = base_ts + i * 60_000
        pt.value = round(42.5 + i * 1.25 + (req.sampling_rate or 0.0), 4)
        pt.unit = "ms"
    resp.next_cursor = b"\x80\xff\x00\xfe\x12\x34"
    resp.trace_id = f"tr_{uuid.uuid4().hex}"
    resp.server_time_ms = int(time.time() * 1000)
    resp.echoed_build_rev = req.client_build_rev

    data_frame = _encode_grpc_frame(resp.SerializeToString())
    if is_web:
        trailer_frame = _encode_grpc_frame(b"grpc-status: 0\r\ngrpc-message: OK\r\n", flag_override=0x80)
        body = data_frame + trailer_frame
        if is_web_text:
            body = base64.b64encode(body)
        return Response(
            content=body,
            media_type="application/grpc-web-text" if is_web_text else "application/grpc-web+proto",
            headers={"grpc-status": "0"},
        )
    return Response(
        content=data_frame,
        media_type="application/grpc+proto",
        headers={"grpc-status": "0"},
    )


async def handle_static_js(request: Request) -> Response:
    js = b"/* bundle */ console.log('wire2mcp-demo-app');" * 20
    if "gzip" in request.headers.get("accept-encoding", ""):
        return Response(
            content=gzip.compress(js),
            media_type="application/javascript",
            headers={"Content-Encoding": "gzip"},
        )
    return Response(content=js, media_type="application/javascript")


async def handle_static_css(request: Request) -> Response:
    return Response(content=b"body{margin:0;font-family:monospace;}", media_type="text/css")


async def handle_static_png(request: Request) -> Response:
    return Response(content=TINY_PNG, media_type="image/png")


async def handle_beacon(request: Request) -> Response:
    await request.body()
    return Response(status_code=204)


def build_app() -> Starlette:
    return Starlette(
        routes=[
            Route("/health", handle_health, methods=["GET"]),
            Route("/api/v2/orders/{order_id}", handle_order, methods=["GET"]),
            Route("/api/v2/catalog/items", handle_catalog, methods=["GET"]),
            Route("/api/v2/wallet/transfer", handle_wallet_transfer, methods=["POST"]),
            Route("/api/v2/events/stream", handle_events_stream, methods=["GET"]),
            Route("/api/v2/graphql", handle_graphql, methods=["POST"]),
            Route("/api/v2/rpc/telemetry.v1.QueryMetrics", handle_protobuf_rpc, methods=["POST"]),
            Route("/telemetry.v1.TelemetryService/QueryMetrics", handle_grpc_query_metrics, methods=["POST"]),
            Route("/static/app.bundle.js", handle_static_js, methods=["GET"]),
            Route("/static/styles.css", handle_static_css, methods=["GET"]),
            Route("/static/logo.png", handle_static_png, methods=["GET"]),
            Route("/analytics/collect", handle_beacon, methods=["POST"]),
            Route("/cdn-cgi/rum", handle_beacon, methods=["POST"]),
        ]
    )


class TLSFingerprintGateServer:
    """Real TLS ClientHello JA3 gate using ssl.MemoryBIO supporting both HTTP/1.1 and HTTP/2."""

    def __init__(self, cert_path: Path, key_path: Path, reject_mode: str = "http403") -> None:
        self.reject_mode = reject_mode
        self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self.ssl_ctx.set_alpn_protocols(["h2", "http/1.1"])

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            first_chunk = await asyncio.wait_for(reader.read(4096), timeout=5.0)
            if not first_chunk:
                return
            ch_info = parse_client_hello(first_chunk)
            is_browser = looks_like_browser_tls(ch_info)

            if self.reject_mode == "tls_alert" and not is_browser:
                # TLS fatal alert: handshake_failure (40)
                writer.write(b"\x15\x03\x03\x00\x02\x02\x28")
                await writer.drain()
                return

            in_bio = ssl.MemoryBIO()
            out_bio = ssl.MemoryBIO()
            ssl_obj = self.ssl_ctx.wrap_bio(in_bio, out_bio, server_side=True)
            in_bio.write(first_chunk)

            # Complete TLS handshake over MemoryBIO
            while True:
                try:
                    ssl_obj.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    out = out_bio.read()
                    if out:
                        writer.write(out)
                        await writer.drain()
                    more = await asyncio.wait_for(reader.read(8192), timeout=5.0)
                    if not more:
                        return
                    in_bio.write(more)
                except ssl.SSLError:
                    out = out_bio.read()
                    if out:
                        writer.write(out)
                        await writer.drain()
                    return

            out = out_bio.read()
            if out:
                writer.write(out)
                await writer.drain()

            alpn = ssl_obj.selected_alpn_protocol() or "http/1.1"
            if alpn == "h2":
                await self._serve_h2(reader, writer, ssl_obj, in_bio, out_bio, ch_info, is_browser)
            else:
                await self._serve_h1(reader, writer, ssl_obj, in_bio, out_bio, ch_info, is_browser)
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _tls_read(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        ssl_obj: ssl.SSLObject,
        in_bio: ssl.MemoryBIO,
        out_bio: ssl.MemoryBIO,
    ) -> bytes:
        while True:
            try:
                data = ssl_obj.read(16384)
                out = out_bio.read()
                if out:
                    writer.write(out)
                    await writer.drain()
                return data
            except ssl.SSLWantReadError:
                out = out_bio.read()
                if out:
                    writer.write(out)
                    await writer.drain()
                more = await asyncio.wait_for(reader.read(16384), timeout=5.0)
                if not more:
                    return b""
                in_bio.write(more)

    async def _tls_write(
        self,
        writer: asyncio.StreamWriter,
        ssl_obj: ssl.SSLObject,
        out_bio: ssl.MemoryBIO,
        data: bytes,
    ) -> None:
        if not data:
            return
        ssl_obj.write(data)
        out = out_bio.read()
        if out:
            writer.write(out)
            await writer.drain()

    def _build_quote_response(
        self,
        method: str,
        target: str,
        headers: dict[str, str],
        ch_info: ClientHelloInfo | None,
        is_browser: bool,
        protocol: str,
    ) -> tuple[int, dict[str, str], bytes]:
        parts = urlsplit(target)
        qs = parse_qs(parts.query)
        meta = _now_meta()

        if parts.path == "/api/v2/protected/tls-info":
            body = json.dumps(
                {
                    "protocol": protocol,
                    "is_browser_tls": is_browser,
                    "has_grease": ch_info.has_grease if ch_info else False,
                    "ja3_hash": ch_info.ja3_hash if ch_info else None,
                    "alpn_offered": list(ch_info.alpn) if ch_info else [],
                    "trace_id": meta["trace_id"],
                }
            ).encode("utf-8")
            return 200, {"content-type": "application/json"}, body

        if parts.path == "/api/v2/protected/quote":
            if not is_browser:
                body = json.dumps(
                    {
                        "error": "TLS_FINGERPRINT_BLOCKED",
                        "ja3_hash": ch_info.ja3_hash if ch_info else None,
                        "has_grease": ch_info.has_grease if ch_info else False,
                        "detail": "Non-browser TLS ClientHello detected",
                    }
                ).encode("utf-8")
                return (
                    403,
                    {
                        "content-type": "application/json",
                        "cf-mitigated": "challenge",
                        "x-waf-reason": "ja3-mismatch",
                    },
                    body,
                )
            if headers.get("x-app-client-id") != REQUIRED_CLIENT_ID:
                return (
                    401,
                    {"content-type": "application/json"},
                    b'{"error":"MISSING_OR_INVALID_CLIENT_ID"}',
                )
            symbol = (qs.get("symbol") or ["AAPL"])[0]
            body = json.dumps(
                {
                    "symbol": symbol,
                    "bid": 224.15,
                    "ask": 224.20,
                    "currency": "USD",
                    "protocol": protocol,
                    "ja3_hash": ch_info.ja3_hash if ch_info else None,
                    "trace_id": meta["trace_id"],
                    "server_time": meta["server_time"],
                }
            ).encode("utf-8")
            return 200, {"content-type": "application/json"}, body

        return 404, {"content-type": "application/json"}, b'{"error":"NOT_FOUND"}'

    async def _serve_h1(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        ssl_obj: ssl.SSLObject,
        in_bio: ssl.MemoryBIO,
        out_bio: ssl.MemoryBIO,
        ch_info: ClientHelloInfo | None,
        is_browser: bool,
    ) -> None:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = await self._tls_read(reader, writer, ssl_obj, in_bio, out_bio)
            if not chunk:
                return
            buf += chunk
        head, _ = buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        method, target, _ = lines[0].split(" ", 2)
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        status, resp_headers, body = self._build_quote_response(
            method, target, headers, ch_info, is_browser, "HTTP/1.1"
        )
        reason = {200: "OK", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found"}.get(status, "OK")
        hdr_lines = [f"HTTP/1.1 {status} {reason}", f"Content-Length: {len(body)}", "Connection: close"]
        for k, v in resp_headers.items():
            hdr_lines.append(f"{k}: {v}")
        raw_resp = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1") + body
        await self._tls_write(writer, ssl_obj, out_bio, raw_resp)

    async def _serve_h2(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        ssl_obj: ssl.SSLObject,
        in_bio: ssl.MemoryBIO,
        out_bio: ssl.MemoryBIO,
        ch_info: ClientHelloInfo | None,
        is_browser: bool,
    ) -> None:
        conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        conn.initiate_connection()
        await self._tls_write(writer, ssl_obj, out_bio, conn.data_to_send())

        while True:
            data = await self._tls_read(reader, writer, ssl_obj, in_bio, out_bio)
            if not data:
                break
            events = conn.receive_data(data)
            for event in events:
                if isinstance(event, h2.events.RequestReceived):
                    hdrs = {k.lower(): v for k, v in event.headers}
                    method = hdrs.get(":method", "GET")
                    target = hdrs.get(":path", "/")
                    status, resp_headers, body = self._build_quote_response(
                        method, target, hdrs, ch_info, is_browser, "HTTP/2"
                    )
                    h2_headers = [(":status", str(status)), ("content-length", str(len(body)))]
                    h2_headers.extend((k.lower(), v) for k, v in resp_headers.items())
                    conn.send_headers(event.stream_id, h2_headers)
                    conn.send_data(event.stream_id, body, end_stream=True)
                elif isinstance(event, h2.events.ConnectionTerminated):
                    return
            out = conn.data_to_send()
            if out:
                await self._tls_write(writer, ssl_obj, out_bio, out)


async def run_all_servers(
    host: str,
    http_port: int,
    h2_port: int,
    tls_gate_port: int,
    tls_reset_port: int,
    cert_dir: Path,
) -> None:
    cert_path, key_path = ensure_localhost_cert(cert_dir)
    app = build_app()

    http_cfg = HypercornConfig()
    http_cfg.bind = [f"{host}:{http_port}"]
    http_cfg.loglevel = "WARNING"

    h2_cfg = HypercornConfig()
    h2_cfg.bind = [f"{host}:{h2_port}"]
    h2_cfg.certfile = str(cert_path)
    h2_cfg.keyfile = str(key_path)
    h2_cfg.loglevel = "WARNING"

    gate_403 = TLSFingerprintGateServer(cert_path, key_path, reject_mode="http403")
    gate_reset = TLSFingerprintGateServer(cert_path, key_path, reject_mode="tls_alert")

    srv_403 = await asyncio.start_server(gate_403.handle_client, host, tls_gate_port)
    srv_reset = await asyncio.start_server(gate_reset.handle_client, host, tls_reset_port)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    async def _shutdown_trigger() -> None:
        await stop_event.wait()

    async def _run_raw(srv: asyncio.AbstractServer) -> None:
        await stop_event.wait()
        srv.close()
        await srv.wait_closed()

    async with srv_403, srv_reset:
        await asyncio.gather(
            serve(app, http_cfg, shutdown_trigger=_shutdown_trigger),
            serve(app, h2_cfg, shutdown_trigger=_shutdown_trigger),
            _run_raw(srv_403),
            _run_raw(srv_reset),
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="wire2mcp Adversarial Target Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--http-port", type=int, default=18080)
    parser.add_argument("--h2-port", type=int, default=18443)
    parser.add_argument("--tls-gate-port", type=int, default=18444)
    parser.add_argument("--tls-reset-port", type=int, default=18445)
    parser.add_argument(
        "--cert-dir",
        type=Path,
        default=Path(__file__).resolve().parent / ".certs",
    )
    args = parser.parse_args()
    asyncio.run(
        run_all_servers(
            args.host,
            args.http_port,
            args.h2_port,
            args.tls_gate_port,
            args.tls_reset_port,
            args.cert_dir,
        )
    )


if __name__ == "__main__":
    main()
