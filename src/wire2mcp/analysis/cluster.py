from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence

from wire2mcp.ir import CanonicalFlow, EndpointCluster, GraphqlOpType, ProtocolKind

_STATIC_EXTENSIONS = (
    ".js",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff2",
    ".woff",
    ".ttf",
    ".map",
)
_STATIC_MIMES = {
    "text/css",
    "application/javascript",
    "application/x-javascript",
    "text/javascript",
}
_NOISE_PATH_MARKERS = (
    "/analytics/",
    "/cdn-cgi/rum",
    "/collect",
    "/beacon",
    "/telemetry/ping",
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_NUMERIC_RE = re.compile(r"^\d+$")
_PREFIXED_ID_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]{1,7})[_-]([A-Za-z0-9]{2,})$")
_SECRET_PATH_SEGMENT_RE = re.compile(
    r"^(?:sk_live_|sk_test_|tok_|rpc_sec_|ghp_|gho_|github_pat_|xoxb-|xoxp-|AKIA|w2m_[A-Za-z0-9]*[0-9])"
)
_GENERIC_PREV = {
    "api",
    "rest",
    "by",
    "search",
    "list",
    "detail",
    "details",
    "new",
    "edit",
    "v1",
    "v2",
    "v3",
    "v4",
}
_PREFIX_PARAM_NAMES = {
    "ord": "order_id",
    "usr": "user_id",
    "user": "user_id",
    "proj": "project_id",
    "iss": "issue_id",
    "acct": "account_id",
    "acc": "account_id",
    "tx": "transaction_id",
    "txn": "transaction_id",
    "cmt": "comment_id",
    "msg": "message_id",
    "org": "org_id",
    "team": "team_id",
    "doc": "document_id",
    "file": "file_id",
    "evt": "event_id",
    "job": "job_id",
    "req": "request_id",
    "sku": "sku",
    "pay": "payment_id",
    "inv": "invoice_id",
    "repo": "repo_id",
    "pr": "pr_id",
    "env": "env_id",
    "cfg": "config_id",
    "ref": "ref_id",
    "sel": "seller_id",
    "tkt": "ticket_id",
    "sub": "subscription_id",
    "cust": "customer_id",
    "prod": "product_id",
    "id": "id",
}


def _base_mime(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower()


def is_noise_flow(flow: CanonicalFlow) -> bool:
    """Return True for static assets, CORS preflights, and tracking/RUM beacons."""

    request = flow.request
    method = request.method.upper()
    if method == "OPTIONS":
        return True

    path_lower = request.path.lower()
    if any(path_lower.endswith(ext) for ext in _STATIC_EXTENSIONS):
        return True
    if any(marker in path_lower for marker in _NOISE_PATH_MARKERS):
        return True

    response = flow.response
    if response is not None:
        mime = _base_mime(response.body.content_type or response.header_map().get("content-type", ""))
        if mime in _STATIC_MIMES or mime.startswith("image/") or mime.startswith("font/"):
            return True
        if response.status_code == 204 and not response.body.raw and method == "POST":
            return True
    return False


def _singular(word: str) -> str:
    lower = word.lower()
    if lower.endswith("ies") and len(lower) > 3:
        return lower[:-3] + "y"
    if lower.endswith("ses") and len(lower) > 3:
        return lower[:-2]
    if lower.endswith("s") and not lower.endswith("ss"):
        return lower[:-1]
    return lower


def _context_param_name(parts: list[str], index: int) -> str | None:
    if index <= 0:
        return None
    prev = parts[index - 1]
    if prev.startswith("{") and prev.endswith("}"):
        return None
    prev_lower = prev.lower()
    if prev_lower in _GENERIC_PREV or re.fullmatch(r"v\d+", prev_lower):
        return None
    if not re.fullmatch(r"[A-Za-z][A-Za-z-]*", prev):
        return None
    return f"{_singular(prev_lower)}_id"


def _classify_segment(segment: str, parts: list[str], index: int) -> str | None:
    if segment.startswith("{") and segment.endswith("}") and len(segment) > 2:
        return segment[1:-1]
    if _SECRET_PATH_SEGMENT_RE.match(segment):
        return _context_param_name(parts, index) or ""
    prefixed = _PREFIXED_ID_RE.match(segment)
    if prefixed is not None and any(ch.isdigit() for ch in prefixed.group(2)):
        prefix = prefixed.group(1).lower()
        return _PREFIX_PARAM_NAMES.get(prefix, f"{prefix}_id")
    if _UUID_RE.match(segment) or _NUMERIC_RE.match(segment) or _HEX_RE.match(segment):
        return _context_param_name(parts, index) or ""
    return None


def _split_path(path: str) -> list[str]:
    raw = path.split("?", 1)[0]
    stripped = raw.strip("/")
    return stripped.split("/") if stripped else []


def _peer_varies(parts: list[str], index: int, peer_paths: Sequence[str]) -> bool:
    if index <= 0:
        return False
    if _context_param_name(parts, index) is None and index == len(parts) - 1:
        return False
    values: set[str] = set()
    for peer in peer_paths:
        peer_parts = _split_path(peer)
        if len(peer_parts) != len(parts):
            continue
        if any(
            peer_parts[i] != parts[i] for i in range(len(parts)) if i != index
        ):
            continue
        values.add(peer_parts[index])
    values.discard(parts[index])
    return bool(values)


def normalize_path(
    path: str,
    peer_paths: Sequence[str] = (),
) -> tuple[str, tuple[str, ...]]:
    """Normalize dynamic path segments to `{param_name}` and return parameter names."""

    parts = _split_path(path)
    if not parts:
        return "/", ()

    normalized: list[str] = []
    names: list[str] = []
    seen_names: set[str] = set()
    dynamic_counter = 0

    for index, segment in enumerate(parts):
        raw_name = _classify_segment(segment, parts, index)
        if raw_name is None and _peer_varies(parts, index, peer_paths):
            raw_name = _context_param_name(parts, index) or ""
        if raw_name is None:
            normalized.append(segment)
            continue

        dynamic_counter += 1
        name = raw_name
        if not name:
            name = f"id_{dynamic_counter}"
        if name in seen_names:
            suffix = 2
            while f"{name}_{suffix}" in seen_names:
                suffix += 1
            name = f"{name}_{suffix}"
        seen_names.add(name)
        names.append(name)
        normalized.append("{" + name + "}")

    return "/" + "/".join(normalized), tuple(names)


def _flow_protocol(flow: CanonicalFlow) -> ProtocolKind:
    req_body = flow.request.body
    if req_body.protocol == "graphql" or req_body.graphql is not None:
        return "graphql"
    if req_body.protocol in ("grpc", "grpc-web", "grpc-web-text"):
        return req_body.protocol
    if req_body.protocol == "protobuf":
        return "protobuf"
    if req_body.protocol == "form":
        return "form"
    if flow.response is not None:
        resp_protocol = flow.response.body.protocol
        if resp_protocol in ("sse", "protobuf", "grpc", "grpc-web", "grpc-web-text"):
            return resp_protocol
        if resp_protocol in ("json", "graphql"):
            return "json"
        if resp_protocol in ("text", "binary", "empty"):
            return resp_protocol
    if req_body.protocol == "json":
        return "json"
    if flow.response is not None:
        return flow.response.body.protocol
    return req_body.protocol


def _graphql_operation_key(flow: CanonicalFlow) -> tuple[str, str | None, GraphqlOpType | None]:
    op = flow.request.body.graphql
    if op is None:
        return "", None, None
    if op.operation_name:
        key = op.operation_name
    else:
        digest = hashlib.sha1(op.query.encode("utf-8")).hexdigest()[:8]
        key = f"anonymous_{digest}"
    return key, op.operation_name, op.operation_type


def cluster_flows(flows: Sequence[CanonicalFlow]) -> list[EndpointCluster]:
    """Filter noise and cluster flows into logical API endpoints."""

    usable = [flow for flow in flows if not is_noise_flow(flow)]
    path_peers: dict[int, list[str]] = {}
    for index, flow in enumerate(usable):
        req = flow.request
        peers = [
            other.request.path
            for other_index, other in enumerate(usable)
            if other_index != index
            and other.request.method.upper() == req.method.upper()
            and other.request.scheme == req.scheme
            and other.request.host == req.host
            and other.request.port == req.port
        ]
        path_peers[index] = peers

    grouped: dict[tuple[object, ...], list[CanonicalFlow]] = {}
    order: list[tuple[object, ...]] = []
    normalized_by_flow: dict[str, tuple[str, tuple[str, ...], ProtocolKind, str | None, GraphqlOpType | None]] = {}

    for index, flow in enumerate(usable):
        req = flow.request
        normalized_path, param_names = normalize_path(req.path, path_peers[index])
        protocol = _flow_protocol(flow)
        graphql_key, op_name, op_type = _graphql_operation_key(flow)
        grpc_variant = protocol if protocol.startswith("grpc") else ""
        key: tuple[object, ...] = (
            req.method.upper(),
            req.scheme,
            req.host,
            req.port,
            normalized_path,
            graphql_key if protocol == "graphql" else "",
            grpc_variant,
        )
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append(flow)
        normalized_by_flow[flow.flow_id] = (
            normalized_path,
            param_names,
            protocol,
            op_name if protocol == "graphql" else None,
            op_type,
        )

    clusters: list[EndpointCluster] = []
    for key in order:
        cluster_flows_list = grouped[key]
        rep = cluster_flows_list[0]
        normalized_path, param_names, protocol, op_name, op_type = normalized_by_flow[
            rep.flow_id
        ]
        cluster_id = hashlib.sha256(
            "|".join(str(part) for part in key).encode("utf-8")
        ).hexdigest()[:12]
        clusters.append(
            EndpointCluster(
                cluster_id=cluster_id,
                method=rep.request.method.upper(),
                scheme=rep.request.scheme,
                host=rep.request.host,
                port=rep.request.port,
                normalized_path=normalized_path,
                path_param_names=param_names,
                protocol=protocol,
                graphql_operation=op_name,
                graphql_op_type=op_type,
                flows=tuple(cluster_flows_list),
            )
        )
    return clusters


__all__ = ["cluster_flows", "is_noise_flow", "normalize_path"]
