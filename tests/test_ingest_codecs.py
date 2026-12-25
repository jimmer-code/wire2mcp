from __future__ import annotations

import base64
import gzip
import importlib.util
import json
import shlex
import struct
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

from wire2mcp.codecs import decode_body, parse_graphql_request, parse_sse
from wire2mcp.codecs.grpc import decode_grpc_body, encode_grpc_body
from wire2mcp.codecs.protobuf import (
    decode_protobuf,
    encode_protobuf,
    mutate_wire_fields,
    wire_fields_to_dict,
)
from wire2mcp.ingest import load_flows
from wire2mcp.ingest.capture import (
    CaptureConfig,
    get_ca_cert_info,
    load_jsonl_flows,
    start_capture_subprocess,
    write_addon_script,
)
from wire2mcp.ir import GrpcFrame

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.target_server.proto import telemetry_pb2  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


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


def test_load_flows_har_and_mitm() -> None:
    har_flows = load_flows(FIXTURES / "dirty_session.har")
    mitm_flows = load_flows(FIXTURES / "dirty_session.mitm")
    assert len(har_flows) == 20
    assert len(mitm_flows) == 20
    assert all(flow.source == "har" for flow in har_flows)
    assert all(flow.source == "mitm" for flow in mitm_flows)

    for flows in (har_flows, mitm_flows):
        flow = flows[5]
        assert flow.request.method == "GET"
        assert flow.request.http_version == "HTTP/2.0"
        assert flow.response is not None
        assert flow.response.http_version == "HTTP/2.0"
        assert flow.response.content_encoding == "gzip"
        assert flow.response.body.protocol == "json"
        assert flow.response.body.json_value["order_id"] == "ord_9001"
        assert flow.request.header_map()["x-tenant-zone"] == "ap-east-2"
        cookie_map = dict(flow.request.cookies)
        assert cookie_map["w2m_sess"] == "tok_9f8e7d6c5b4a3210fedcba9876543210"
        assert len(cookie_map) == 11

        sse_flow = flows[13]
        assert sse_flow.response is not None
        sse_body = sse_flow.response.body
        assert sse_body.protocol == "sse"
        assert [event.event for event in sse_body.sse_events] == ["status", "chunk", "done"]
        assert [event.id for event in sse_body.sse_events] == ["1", "2", "3"]
        assert all(isinstance(event.parsed_json, dict) for event in sse_body.sse_events)
        assert sse_body.sse_events[2].parsed_json["progress_pct"] == 100

        gql_query = flows[14].request.body
        assert gql_query.protocol == "graphql"
        assert gql_query.graphql is not None
        assert gql_query.graphql.operation_name == "GetProjectIssues"
        assert gql_query.graphql.operation_type == "query"
        assert gql_query.graphql.variables["projectId"] == "proj_42"

        gql_mutation = flows[15].request.body
        assert gql_mutation.protocol == "graphql"
        assert gql_mutation.graphql is not None
        assert gql_mutation.graphql.operation_name == "CreateIssueComment"
        assert gql_mutation.graphql.operation_type == "mutation"

        pb_request = flows[16].request.body
        assert pb_request.protocol == "protobuf"
        assert len(pb_request.protobuf_fields) >= 14
        parsed_request = telemetry_pb2.QueryMetricsRequest()
        parsed_request.ParseFromString(pb_request.raw)
        assert parsed_request.service_name == "checkout-api"
        assert parsed_request.limit == 3

        pb_response = flows[16].response.body
        assert pb_response.protocol == "protobuf"
        parsed_response = telemetry_pb2.QueryMetricsResponse()
        parsed_response.ParseFromString(pb_response.raw)
        assert parsed_response.service_name == "checkout-api"
        assert parsed_response.returned_count == 3

        for index, protocol in ((18, "grpc-web"), (19, "grpc-web-text")):
            grpc_flow = flows[index]
            assert grpc_flow.request.body.protocol == protocol
            assert grpc_flow.response is not None
            assert grpc_flow.response.body.protocol == protocol
            req_frames = grpc_flow.request.body.grpc_frames
            assert len(req_frames) == 1
            assert req_frames[0].flags == 0
            assert not req_frames[0].is_trailer
            assert len(req_frames[0].protobuf_fields) >= 14
            req_msg = telemetry_pb2.QueryMetricsRequest()
            req_msg.ParseFromString(req_frames[0].payload)
            assert req_msg.service_name == "payments-api"

            resp_frames = grpc_flow.response.body.grpc_frames
            assert len(resp_frames) == 2
            assert not resp_frames[0].is_trailer
            assert resp_frames[1].is_trailer
            assert resp_frames[1].flags & 0x80
            assert resp_frames[1].trailers == {"grpc-status": "0", "grpc-message": "OK"}
            resp_msg = telemetry_pb2.QueryMetricsResponse()
            resp_msg.ParseFromString(resp_frames[0].payload)
            assert resp_msg.service_name == "payments-api"

    for har_flow, mitm_flow in zip(har_flows, mitm_flows, strict=True):
        assert har_flow.request.url == mitm_flow.request.url
        assert har_flow.request.http_version == mitm_flow.request.http_version
        assert har_flow.request.body.raw == mitm_flow.request.body.raw
        assert har_flow.request.body.protocol == mitm_flow.request.body.protocol
        if har_flow.response is not None and mitm_flow.response is not None:
            assert har_flow.response.status_code == mitm_flow.response.status_code
            assert har_flow.response.content_encoding == mitm_flow.response.content_encoding
            assert har_flow.response.body.raw == mitm_flow.response.body.raw
            assert har_flow.response.body.protocol == mitm_flow.response.body.protocol

    assert mitm_flows[5].request.pseudo_headers == (
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "127.0.0.1:57557"),
        (":path", "/api/v2/orders/ord_9001"),
    )


def test_protobuf_bit_exact_roundtrip_and_mutation() -> None:
    raw = make_pb_request("checkout-api", "us-west-1", 3)
    fields = decode_protobuf(raw)
    assert encode_protobuf(fields) == raw

    mutated = mutate_wire_fields(fields, {1: "mutated-api", 3: 9})
    mutated_raw = encode_protobuf(mutated)
    assert mutated_raw != raw

    req = telemetry_pb2.QueryMetricsRequest()
    req.ParseFromString(mutated_raw)
    assert req.service_name == "mutated-api"
    assert req.region == "us-west-1"
    assert req.limit == 9
    assert req.mode == telemetry_pb2.AGGREGATION_P95
    assert req.filter.window.start_epoch_ms == 1735000000000
    assert req.filter.window.end_epoch_ms == 1735003600000
    assert req.filter.window.include_boundary is True
    assert req.filter.timezone_offset_min == -480
    assert [(tag.key, tag.value, tag.negated) for tag in req.filter.tags] == [
        ("env", "prod", False),
        ("canary", "true", True),
    ]
    assert req.opaque_cursor == b"\x80\xff\x00\xfe\xde\xad\xbe\xef"
    assert list(req.bucket_ids) == [10, 25, 50, 100, 250]
    assert req.sampling_rate == 0.25
    assert abs(req.min_score - 0.875) < 1e-6
    assert req.trace_seed == 0xCAFEBABE12345678
    assert req.shard_hash == 0xDEADBEEF
    assert dict(req.labels) == {"team": "core-net", "tier": "p0"}
    assert req.internal_routing_blob == b"\x01\x02\x99\xaa\xbb\xff\x00\x7f"
    assert req.client_build_rev == 42077

    view = wire_fields_to_dict(fields)
    json.dumps(view)
    assert view["1"]["value"] == "checkout-api"
    assert view["1"]["_ambiguity"]["string"] == "checkout-api"
    assert view["6"]["value"] == base64.b64encode(b"\x80\xff\x00\xfe\xde\xad\xbe\xef").decode()
    assert view["7"]["value"] == [10, 25, 50, 100, 250]
    assert view["8"]["value"] == 0.25
    assert view["9"]["value"] == 0.875
    assert view["10"]["value"] == 0xCAFEBABE12345678
    assert view["11"]["value"] == 0xDEADBEEF
    assert view["5"]["value"]["2"]["value"] == 959
    assert view["5"]["value"]["2"]["_ambiguity"]["sint64_zigzag"] == -480


def test_grpc_web_and_compressed_roundtrip() -> None:
    pb_bytes = make_pb_request("payments-api", "ap-east-2", 2)
    fields = decode_protobuf(pb_bytes)

    frames = decode_grpc_body(
        load_flows(FIXTURES / "dirty_session.mitm")[18].request.body.raw,
        "application/grpc-web+proto",
    )
    assert len(frames) == 1
    mutated_fields = mutate_wire_fields(frames[0].protobuf_fields, {1: "updated-api", 3: 7})
    mutated_frame = replace(
        frames[0],
        payload=b"",
        protobuf_fields=mutated_fields,
    )
    encoded = encode_grpc_body([mutated_frame], "application/grpc-web+proto")
    decoded = decode_grpc_body(encoded, "application/grpc-web+proto")
    assert len(decoded) == 1
    req = telemetry_pb2.QueryMetricsRequest()
    req.ParseFromString(decoded[0].payload)
    assert req.service_name == "updated-api"
    assert req.limit == 7
    assert req.opaque_cursor == b"\x80\xff\x00\xfe\xde\xad\xbe\xef"
    assert req.client_build_rev == 42077

    resp_frames = decode_grpc_body(
        load_flows(FIXTURES / "dirty_session.mitm")[18].response.body.raw,
        "application/grpc-web+proto",
    )
    assert len(resp_frames) == 2
    data_frame = replace(
        resp_frames[0],
        protobuf_fields=mutate_wire_fields(resp_frames[0].protobuf_fields, {1: "updated-resp"}),
    )
    reencoded = encode_grpc_body([data_frame, resp_frames[1]], "application/grpc-web+proto")
    redecoded = decode_grpc_body(reencoded, "application/grpc-web+proto")
    assert len(redecoded) == 2
    assert redecoded[1].is_trailer
    assert redecoded[1].trailers == {"grpc-status": "0", "grpc-message": "OK"}
    resp = telemetry_pb2.QueryMetricsResponse()
    resp.ParseFromString(redecoded[0].payload)
    assert resp.service_name == "updated-resp"

    compressed_frame = GrpcFrame(
        flags=0,
        compressed=True,
        is_trailer=False,
        payload=b"",
        trailers={},
        protobuf_fields=fields,
    )
    compressed_bytes = encode_grpc_body([compressed_frame], "application/grpc")
    assert compressed_bytes[0] == 1
    compressed_decoded = decode_grpc_body(compressed_bytes, "application/grpc")
    assert len(compressed_decoded) == 1
    assert compressed_decoded[0].compressed is True
    assert compressed_decoded[0].payload == pb_bytes
    assert encode_protobuf(compressed_decoded[0].protobuf_fields) == pb_bytes

    text_bytes = encode_grpc_body([data_frame, resp_frames[1]], "application/grpc-web-text")
    base64.b64decode(text_bytes)
    text_decoded = decode_grpc_body(text_bytes, "application/grpc-web-text")
    assert len(text_decoded) == 2
    assert text_decoded[1].trailers == {"grpc-status": "0", "grpc-message": "OK"}
    assert text_decoded[0].payload == redecoded[0].payload


def test_graphql_sse_and_body_detection() -> None:
    assert parse_graphql_request({"data": {}}) is None
    op = parse_graphql_request(
        {
            "query": "  # comment\n  mutation CreateIssueComment($id: ID!) { x }",
            "variables": {"id": "1"},
        }
    )
    assert op is not None
    assert op.operation_type == "mutation"
    assert op.operation_name == "CreateIssueComment"
    assert op.variables == {"id": "1"}

    raw_sse = (
        b": keepalive\r\n"
        b"id: 7\r\nevent: note\r\nretry: 500\r\n"
        b'data: {"a":\r\ndata: 1}\r\n\r\n'
        b"data: plain text\n\n"
    )
    events = parse_sse(raw_sse)
    assert len(events) == 2
    assert events[0].id == "7"
    assert events[0].event == "note"
    assert events[0].retry == 500
    assert events[0].parsed_json == {"a": 1}
    assert events[1].event == "message"
    assert events[1].parsed_json is None

    form = decode_body(b"a=1&b=hello+world&b=two", "application/x-www-form-urlencoded")
    assert form.protocol == "form"
    assert form.form_fields == (("a", "1"), ("b", "hello world"), ("b", "two"))

    empty = decode_body(b"", "application/json")
    assert empty.protocol == "empty"
    assert empty.raw == b""

    binary = decode_body(b"\x89PNG\r\n\x1a\n", "image/png")
    assert binary.protocol == "binary"
    assert binary.text is None


class _FakeHeaders:
    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = pairs

    def items(self, multi: bool = False) -> Any:
        if not multi:
            return iter(self._pairs)
        return iter(self._pairs)


class _FakeMessage:
    pass


class _FakeFlow:
    pass


def test_capture_addon_and_jsonl_roundtrip(tmp_path: Path) -> None:
    info = get_ca_cert_info()
    assert info["path"].endswith("mitmproxy-ca-cert.pem")
    assert "exists" in info
    assert "trust" in info["trust_instructions"].lower()

    jsonl_path = tmp_path / "captured.jsonl"
    addon_path = write_addon_script(tmp_path / "addon.py", jsonl_path)
    source = addon_path.read_text(encoding="utf-8")
    compile(source, str(addon_path), "exec")
    assert str(jsonl_path.resolve()) in source

    spec = importlib.util.spec_from_file_location("generated_wire2mcp_addon", addon_path)
    assert spec is not None and spec.loader is not None
    addon = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(addon)

    pb_bytes = make_pb_request("checkout-api", "us-west-1", 3)
    resp_json = b'{"ok":true}'
    req = _FakeMessage()
    req.method = "POST"
    req.pretty_url = "https://127.0.0.1:57557/api/v2/rpc/telemetry.v1.QueryMetrics?x=1"
    req.scheme = "https"
    req.host = "127.0.0.1"
    req.port = 57557
    req.path = "/api/v2/rpc/telemetry.v1.QueryMetrics?x=1"
    req.http_version = "HTTP/2.0"
    req.headers = _FakeHeaders(
        [
            ("content-type", "application/x-protobuf"),
            ("cookie", "a=1; b=2"),
        ]
    )
    req.query = _FakeHeaders([("x", "1")])
    req.content = pb_bytes
    req.raw_content = None
    req.timestamp_start = 100.0
    req.timestamp_end = 100.1

    resp = _FakeMessage()
    resp.status_code = 200
    resp.reason = ""
    resp.http_version = "HTTP/2.0"
    resp.headers = _FakeHeaders(
        [
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
        ]
    )
    resp.trailers = _FakeHeaders([("x-trailer", "ok")])
    resp.content = gzip.compress(resp_json)
    resp.raw_content = None
    resp.timestamp_end = 100.2

    flow = _FakeFlow()
    flow.id = "flow-1"
    flow.request = req
    flow.response = resp
    flow.timestamp_created = 100.0
    addon.response(flow)

    flows = load_jsonl_flows(jsonl_path)
    assert len(flows) == 1
    loaded = flows[0]
    assert loaded.flow_id == "flow-1"
    assert loaded.source == "jsonl"
    assert loaded.request.url == req.pretty_url
    assert loaded.request.http_version == "HTTP/2.0"
    assert loaded.request.query == (("x", "1"),)
    assert loaded.request.cookies == (("a", "1"), ("b", "2"))
    assert loaded.request.body.protocol == "protobuf"
    assert loaded.request.body.raw == pb_bytes
    assert loaded.request.pseudo_headers[0] == (":method", "POST")
    assert loaded.response is not None
    assert loaded.response.content_encoding == "gzip"
    assert loaded.response.body.protocol == "json"
    assert loaded.response.body.raw == resp_json
    assert loaded.response.body.json_value == {"ok": True}
    assert loaded.response.trailers == (("x-trailer", "ok"),)


def test_start_capture_subprocess_builds_command(tmp_path: Path) -> None:
    args_file = tmp_path / "args.txt"
    fake_bin = tmp_path / "fake-mitmdump"
    fake_bin.write_text(
        f"#!/bin/sh\nprintf '%s\\n' \"$@\" > {shlex.quote(str(args_file))}\n",
        encoding="utf-8",
    )
    fake_bin.chmod(0o755)
    output_jsonl = tmp_path / "flows.jsonl"
    mitm_file = tmp_path / "capture.mitm"
    config = CaptureConfig(
        host="127.0.0.1",
        port=18888,
        output_jsonl=output_jsonl,
        mitm_file=mitm_file,
        ssl_insecure=True,
        mitmdump_bin=str(fake_bin),
    )
    proc = start_capture_subprocess(config)
    assert proc.wait(timeout=5) == 0
    args = args_file.read_text(encoding="utf-8").splitlines()
    assert "-s" in args
    addon_arg = args[args.index("-s") + 1]
    assert Path(addon_arg).exists()
    assert addon_arg == str(output_jsonl.with_suffix(".addon.py"))
    assert "-w" in args
    assert args[args.index("-w") + 1] == str(mitm_file)
    assert "--ssl-insecure" in args
    assert "-p" in args
    assert args[args.index("-p") + 1] == "18888"


def test_grpc_non_gzip_compressed_frame_is_preserved() -> None:
    corrupt_payload = b"\xde\xad\xbe\xefnot-a-gzip-frame"
    corrupt_frame = struct.pack("!BI", 0x01, len(corrupt_payload)) + corrupt_payload
    frames = decode_grpc_body(corrupt_frame, "application/grpc")
    assert len(frames) == 1
    assert frames[0].compressed is True
    assert frames[0].payload == corrupt_payload
    assert frames[0].protobuf_fields == ()

    decoded_body = decode_body(corrupt_frame, "application/grpc")
    assert decoded_body.protocol == "grpc"
    assert len(decoded_body.grpc_frames) == 1
    assert decoded_body.grpc_frames[0].payload == corrupt_payload

    pb_bytes = make_pb_request("payments-api", "ap-east-2", 2)
    compressed = gzip.compress(pb_bytes)
    compressed_frame = struct.pack("!BI", 0x01, len(compressed)) + compressed
    unsupported = decode_grpc_body(
        compressed_frame,
        "application/grpc",
        grpc_encoding="deflate",
    )
    assert len(unsupported) == 1
    assert unsupported[0].compressed is True
    assert unsupported[0].payload == compressed
    assert unsupported[0].protobuf_fields == ()

    supported = decode_grpc_body(compressed_frame, "application/grpc", grpc_encoding="gzip")
    assert len(supported) == 1
    assert supported[0].compressed is True
    assert supported[0].payload == pb_bytes
    assert encode_protobuf(supported[0].protobuf_fields) == pb_bytes


def test_grpc_web_text_segmented_base64_preserves_trailers() -> None:
    data_payload = b"\x08\x07"
    data_frame = struct.pack("!BI", 0x00, len(data_payload)) + data_payload
    trailer_payload = b"grpc-status: 7\r\ngrpc-message: PERMISSION_DENIED\r\n"
    trailer_frame = (
        struct.pack("!BI", 0x80, len(trailer_payload)) + trailer_payload
    )
    data_b64 = base64.b64encode(data_frame)
    trailer_b64 = base64.b64encode(trailer_frame)
    assert data_b64.endswith(b"==")
    segmented = data_b64 + trailer_b64
    assert b"==" in segmented[:-2]

    frames = decode_grpc_body(segmented, "application/grpc-web-text")
    assert len(frames) == 2
    assert frames[0].is_trailer is False
    assert frames[0].payload == data_payload
    assert frames[1].is_trailer is True
    assert frames[1].trailers == {
        "grpc-status": "7",
        "grpc-message": "PERMISSION_DENIED",
    }

    decoded_body = decode_body(segmented, "application/grpc-web-text")
    assert decoded_body.protocol == "grpc-web-text"
    assert len(decoded_body.grpc_frames) == 2
    assert decoded_body.grpc_frames[1].trailers["grpc-status"] == "7"
