from __future__ import annotations

import re
from collections.abc import Sequence

from wire2mcp.analysis.ablate import ablate_cluster
from wire2mcp.analysis.classify import classify_cluster_params, infer_tool_annotations
from wire2mcp.analysis.cluster import cluster_flows, is_noise_flow, normalize_path
from wire2mcp.analysis.equivalence import discover_volatile_paths, responses_equivalent
from wire2mcp.analysis.replay import ReplayResult, diagnose_tls_and_replay, send_request
from wire2mcp.analysis.schema import (
    infer_protobuf_schema,
    infer_schema_from_values,
    project_response,
)
from wire2mcp.ir import (
    CanonicalFlow,
    EndpointCluster,
    EndpointSpec,
    SchemaNode,
    WireField,
)


def _snake(text: str) -> str:
    working = text.replace("/", "_").replace(".", "_")
    step_one = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", working)
    step_two = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step_one)
    return re.sub(r"[^A-Za-z0-9]+", "_", step_two).strip("_").lower()


def _tool_name_base(cluster: EndpointCluster) -> str:
    if cluster.protocol == "graphql":
        operation = cluster.graphql_operation or cluster.graphql_op_type or "operation"
        return f"graphql_{_snake(operation)}"
    if cluster.protocol in ("grpc", "grpc-web", "grpc-web-text"):
        return f"grpc_{_snake(cluster.normalized_path.strip('/'))}"
    if cluster.protocol == "protobuf":
        path = cluster.normalized_path
        if "/rpc/" in path:
            tail = path.split("/rpc/", 1)[1]
            return f"rpc_{_snake(tail)}"
        return _snake(path)
    segments = cluster.normalized_path.strip("/").split("/") if cluster.normalized_path != "/" else []
    parts = [cluster.method.lower()]
    for segment in segments:
        if segment.startswith("{") and segment.endswith("}"):
            parts.append(f"by_{_snake(segment[1:-1])}")
        else:
            parts.append(_snake(segment))
    return "_".join(part for part in parts if part)


def _unique_tool_name(cluster: EndpointCluster, used: set[str]) -> str:
    base = _tool_name_base(cluster)
    if base not in used:
        return base
    suffix = "text" if cluster.protocol == "grpc-web-text" else "2"
    candidate = f"{base}_{suffix}"
    counter = 3
    while candidate in used:
        candidate = f"{base}_{suffix}_{counter}"
        counter += 1
    return candidate


def _base_url(cluster: EndpointCluster, base_url_override: str | None = None) -> str:
    if base_url_override:
        return base_url_override.rstrip("/")
    default_port = 443 if cluster.scheme == "https" else 80
    if cluster.port == default_port:
        return f"{cluster.scheme}://{cluster.host}"
    return f"{cluster.scheme}://{cluster.host}:{cluster.port}"


def _description(cluster: EndpointCluster) -> str:
    if cluster.protocol == "graphql" and cluster.graphql_operation:
        return (
            f"GraphQL {cluster.graphql_op_type or 'operation'} "
            f"{cluster.graphql_operation} via {cluster.method} "
            f"{cluster.normalized_path}"
        )
    return f"{cluster.method} {cluster.normalized_path} ({cluster.protocol})"


def _request_schema(cluster: EndpointCluster) -> SchemaNode | None:
    flows = cluster.flows
    protocol = cluster.protocol
    if protocol == "graphql":
        variables = [
            flow.request.body.graphql.variables
            for flow in flows
            if flow.request.body.graphql is not None
        ]
        if variables:
            return infer_schema_from_values(variables)
        return None
    if protocol == "protobuf":
        samples: list[tuple[WireField, ...]] = [
            tuple(flow.request.body.protobuf_fields)
            for flow in flows
            if flow.request.body.protobuf_fields
        ]
        if samples:
            return infer_protobuf_schema(samples)
        return None
    if protocol in ("grpc", "grpc-web", "grpc-web-text"):
        grpc_samples: list[tuple[WireField, ...]] = []
        for flow in flows:
            data_frames = [
                frame
                for frame in flow.request.body.grpc_frames
                if not frame.is_trailer and frame.protobuf_fields
            ]
            if data_frames:
                grpc_samples.append(tuple(data_frames[0].protobuf_fields))
        if grpc_samples:
            return infer_protobuf_schema(grpc_samples)
        return None
    if protocol == "form":
        form_values = [
            dict(flow.request.body.form_fields)
            for flow in flows
            if flow.request.body.form_fields
        ]
        if form_values:
            return infer_schema_from_values(form_values)
        return None
    json_values = [
        flow.request.body.json_value
        for flow in flows
        if flow.request.body.json_value is not None
    ]
    if json_values:
        return infer_schema_from_values(json_values)
    return None


def _response_schema(cluster: EndpointCluster) -> SchemaNode | None:
    flows = [flow for flow in cluster.flows if flow.response is not None]
    if not flows:
        return None
    protocol = cluster.protocol
    if protocol == "sse":
        event_values = [
            event.parsed_json
            for flow in flows
            if flow.response is not None
            for event in flow.response.body.sse_events
            if event.parsed_json is not None
        ]
        if event_values:
            return infer_schema_from_values(event_values)
        return None
    if protocol == "protobuf":
        samples: list[tuple[WireField, ...]] = [
            tuple(flow.response.body.protobuf_fields)
            for flow in flows
            if flow.response is not None and flow.response.body.protobuf_fields
        ]
        if samples:
            return infer_protobuf_schema(samples)
        return None
    if protocol in ("grpc", "grpc-web", "grpc-web-text"):
        grpc_samples: list[tuple[WireField, ...]] = []
        for flow in flows:
            if flow.response is None:
                continue
            data_frames = [
                frame
                for frame in flow.response.body.grpc_frames
                if not frame.is_trailer and frame.protobuf_fields
            ]
            if data_frames:
                grpc_samples.append(tuple(data_frames[0].protobuf_fields))
        if grpc_samples:
            return infer_protobuf_schema(grpc_samples)
        return None
    json_values = [
        flow.response.body.json_value
        for flow in flows
        if flow.response is not None and flow.response.body.json_value is not None
    ]
    if json_values:
        return infer_schema_from_values(json_values)
    if protocol == "binary":
        return SchemaNode(kind="bytes")
    if protocol == "text":
        return SchemaNode(kind="string")
    return None


def _grpc_compressed(cluster: EndpointCluster) -> bool:
    if cluster.protocol not in ("grpc", "grpc-web", "grpc-web-text"):
        return False
    for flow in cluster.flows:
        if flow.response is not None:
            for frame in flow.response.body.grpc_frames:
                if not frame.is_trailer and frame.compressed:
                    return True
        for frame in flow.request.body.grpc_frames:
            if not frame.is_trailer and frame.compressed:
                return True
    return False


def analyze_flows(
    flows: Sequence[CanonicalFlow],
    *,
    live_ablate: bool = True,
    allow_mutations: bool = False,
    base_url_override: str | None = None,
    verify_ssl: bool = True,
    response_projection: Sequence[str] = (),
) -> list[EndpointSpec]:
    """Cluster, ablate, classify, and schema-infer canonical flows into endpoint specs."""

    return analyze_clusters(
        cluster_flows(flows),
        live_ablate=live_ablate,
        allow_mutations=allow_mutations,
        base_url_override=base_url_override,
        verify_ssl=verify_ssl,
        response_projection=response_projection,
    )


def analyze_clusters(
    clusters: Sequence[EndpointCluster],
    *,
    live_ablate: bool,
    allow_mutations: bool = False,
    base_url_override: str | None = None,
    verify_ssl: bool = True,
    response_projection: Sequence[str] = (),
) -> list[EndpointSpec]:
    """Build one spec per cluster in capture order, preserving unique tool names."""
    specs: list[EndpointSpec] = []
    used_names: set[str] = set()
    projection = tuple(response_projection)

    for cluster in clusters:
        ablation = ablate_cluster(
            cluster,
            live=live_ablate,
            allow_mutations=allow_mutations,
            base_url_override=base_url_override,
            verify_ssl=verify_ssl,
        )
        params = classify_cluster_params(cluster, ablation)
        annotations = infer_tool_annotations(cluster)
        tool_name = _unique_tool_name(cluster, used_names)
        used_names.add(tool_name)
        rep = cluster.flows[0]
        request_content_type = (
            rep.request.body.content_type
            or rep.request.header_map().get("content-type", "")
        )
        response_content_type = ""
        if rep.response is not None:
            response_content_type = (
                rep.response.body.content_type
                or rep.response.header_map().get("content-type", "")
            )
        graphql_query = (
            rep.request.body.graphql.query if rep.request.body.graphql is not None else None
        )
        specs.append(
            EndpointSpec(
                endpoint_id=cluster.cluster_id,
                tool_name=tool_name,
                description=_description(cluster),
                method=cluster.method,
                base_url=_base_url(cluster, base_url_override),
                path_template=cluster.normalized_path,
                protocol=cluster.protocol,
                request_content_type=request_content_type,
                response_content_type=response_content_type,
                graphql_operation=cluster.graphql_operation,
                graphql_query=graphql_query,
                params=params,
                request_schema=_request_schema(cluster),
                response_schema=_response_schema(cluster),
                response_projection=projection,
                ablation=ablation,
                annotations=annotations,
                sample_request_body_raw=rep.request.body.raw,
                sample_response_status=rep.response.status_code if rep.response else 0,
                sample_response_body_raw=rep.response.body.raw if rep.response else b"",
                volatile_response_paths=ablation.volatile_response_paths,
                grpc_compressed=_grpc_compressed(cluster),
            )
        )
    return specs


__all__ = [
    "ReplayResult",
    "ablate_cluster",
    "analyze_clusters",
    "analyze_flows",
    "classify_cluster_params",
    "cluster_flows",
    "diagnose_tls_and_replay",
    "discover_volatile_paths",
    "infer_protobuf_schema",
    "infer_schema_from_values",
    "infer_tool_annotations",
    "is_noise_flow",
    "normalize_path",
    "project_response",
    "responses_equivalent",
    "send_request",
]
