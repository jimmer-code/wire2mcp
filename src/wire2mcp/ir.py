from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

ProtocolKind = Literal[
    "json",
    "form",
    "graphql",
    "sse",
    "protobuf",
    "grpc",
    "grpc-web",
    "grpc-web-text",
    "text",
    "binary",
    "empty",
]
ParamLocation = Literal["path", "query", "header", "cookie", "body"]
ParamKind = Literal["constant", "variable", "credential", "dynamic_signature"]
GraphqlOpType = Literal["query", "mutation", "subscription"]
SchemaKind = Literal[
    "object",
    "array",
    "string",
    "integer",
    "number",
    "boolean",
    "null",
    "bytes",
    "any",
    "union",
]
HttpEngineKind = Literal["httpx", "curl_cffi"]


@dataclass(frozen=True)
class WireField:
    """Lossless schema-less Protobuf wire field with ambiguity annotations."""

    field_number: int
    wire_type: int
    raw_value: int | bytes
    interpretations: dict[str, Any] = field(default_factory=dict)
    children: tuple[WireField, ...] | None = None
    ambiguous: bool = False


@dataclass(frozen=True)
class GrpcFrame:
    """Single 5-byte length-prefixed gRPC or gRPC-Web frame."""

    flags: int
    compressed: bool
    is_trailer: bool
    payload: bytes
    trailers: dict[str, str] = field(default_factory=dict)
    protobuf_fields: tuple[WireField, ...] = ()


@dataclass(frozen=True)
class SseEvent:
    """Single Server-Sent Event frame."""

    event: str
    data: str
    id: str | None = None
    retry: int | None = None
    parsed_json: Any = None


@dataclass(frozen=True)
class GraphqlOperation:
    """Decoded GraphQL POST envelope."""

    operation_name: str | None
    operation_type: GraphqlOpType
    query: str
    variables: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class BodyPayload:
    """Lossless HTTP body representation keeping raw bytes plus decoded protocol views."""

    raw: bytes = b""
    content_type: str = ""
    protocol: ProtocolKind = "empty"
    json_value: Any = None
    form_fields: tuple[tuple[str, str], ...] = ()
    graphql: GraphqlOperation | None = None
    sse_events: tuple[SseEvent, ...] = ()
    protobuf_fields: tuple[WireField, ...] = ()
    grpc_frames: tuple[GrpcFrame, ...] = ()
    text: str | None = None


@dataclass(frozen=True)
class CanonicalRequest:
    """Lossless HTTP/1.1 & HTTP/2 request IR."""

    method: str
    url: str
    scheme: str
    host: str
    port: int
    path: str
    query: tuple[tuple[str, str], ...]
    http_version: str
    pseudo_headers: tuple[tuple[str, str], ...]
    headers: tuple[tuple[str, str], ...]
    cookies: tuple[tuple[str, str], ...]
    body: BodyPayload

    def header_map(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in self.headers:
            out[k.lower()] = v
        return out


@dataclass(frozen=True)
class CanonicalResponse:
    """Lossless HTTP/1.1 & HTTP/2 response IR."""

    status_code: int
    reason: str
    http_version: str
    headers: tuple[tuple[str, str], ...]
    trailers: tuple[tuple[str, str], ...]
    body: BodyPayload
    content_encoding: str | None = None

    def header_map(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in self.headers:
            out[k.lower()] = v
        return out


@dataclass(frozen=True)
class CanonicalFlow:
    """Unified lossless flow unit decoupling upstream capture from downstream analysis."""

    flow_id: str
    source: str
    started_at: float
    duration_ms: float
    request: CanonicalRequest
    response: CanonicalResponse | None = None


@dataclass(frozen=True)
class EndpointCluster:
    """Grouped samples belonging to one logical API endpoint or GraphQL operation."""

    cluster_id: str
    method: str
    scheme: str
    host: str
    port: int
    normalized_path: str
    path_param_names: tuple[str, ...]
    protocol: ProtocolKind
    graphql_operation: str | None
    graphql_op_type: GraphqlOpType | None
    flows: tuple[CanonicalFlow, ...]


@dataclass(frozen=True)
class SchemaNode:
    """Inferred structural schema supporting JSON, Form, and schema-less Protobuf."""

    kind: SchemaKind
    properties: dict[str, SchemaNode] = field(default_factory=dict)
    required: tuple[str, ...] = ()
    items: SchemaNode | None = None
    enum: tuple[Any, ...] = ()
    nullable: bool = False
    examples: tuple[Any, ...] = ()
    wire_field_number: int | None = None
    wire_type: int | None = None
    ambiguity_notes: tuple[str, ...] = ()
    union_types: tuple[SchemaNode, ...] = ()

    def to_json_schema(self) -> dict[str, Any]:
        if self.kind == "union" and self.union_types:
            schema: dict[str, Any] = {
                "anyOf": [sub.to_json_schema() for sub in self.union_types]
            }
            if self.nullable:
                schema["anyOf"].append({"type": "null"})
            return schema

        json_type: str | list[str]
        if self.kind == "bytes":
            json_type = "string"
        elif self.kind == "any":
            json_type = ["string", "number", "boolean", "object", "array", "null"]
        else:
            json_type = self.kind

        if self.nullable and isinstance(json_type, str) and json_type != "null":
            json_type = [json_type, "null"]

        out: dict[str, Any] = {"type": json_type}
        if self.kind == "bytes":
            out["contentEncoding"] = "base64"
        if self.kind == "object":
            out["properties"] = {
                k: v.to_json_schema() for k, v in sorted(self.properties.items())
            }
            if self.required:
                out["required"] = list(self.required)
        elif self.kind == "array" and self.items is not None:
            out["items"] = self.items.to_json_schema()

        if self.enum:
            out["enum"] = list(self.enum)
        if self.ambiguity_notes:
            out["description"] = "; ".join(self.ambiguity_notes)
        return out


@dataclass(frozen=True)
class SignatureDiagnosis:
    """Empirical anti-replay / dynamic-signature diagnosis result."""

    is_dynamic_signature: bool = False
    reason: str | None = None
    baseline_status: int | None = None
    replay_status: int | None = None
    error_snippet: str | None = None
    candidate_headers: tuple[str, ...] = ()
    candidate_query_params: tuple[str, ...] = ()
    candidate_body_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class TlsDiagnosis:
    """Empirical TLS fingerprint diagnosis and engine recommendation."""

    requires_browser_tls: bool = False
    recommended_engine: HttpEngineKind = "httpx"
    reason: str = "OK"
    httpx_status: int | None = None
    httpx_error: str | None = None
    curl_cffi_status: int | None = None


@dataclass(frozen=True)
class AblationReport:
    """Full empirical ablation report for an endpoint cluster."""

    ran_live: bool
    total_candidates: int
    kept_atoms: tuple[str, ...]
    dropped_atoms: tuple[str, ...]
    probe_count: int
    volatile_response_paths: tuple[str, ...]
    signature: SignatureDiagnosis = field(default_factory=SignatureDiagnosis)
    tls: TlsDiagnosis = field(default_factory=TlsDiagnosis)
    replay_verified: bool = False
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParamSpec:
    """Classified endpoint parameter for code & MCP export."""

    name: str
    location: ParamLocation
    kind: ParamKind
    required: bool
    schema: SchemaNode
    default_value: Any = None
    env_var: str | None = None
    example_values: tuple[Any, ...] = ()
    note: str | None = None


@dataclass(frozen=True)
class ToolAnnotations:
    """MCP Tool annotations inferred from HTTP method / GraphQL op type."""

    read_only_hint: bool
    destructive_hint: bool
    idempotent_hint: bool
    open_world_hint: bool = True


@dataclass(frozen=True)
class SecretBinding:
    """Credential isolated out of generated source into environment variables."""

    env_var: str
    location: ParamLocation
    name: str
    prefix: str = ""
    sample_value: str = ""


@dataclass(frozen=True)
class EndpointSpec:
    """Complete analyzed endpoint specification ready for export and verification."""

    endpoint_id: str
    tool_name: str
    description: str
    method: str
    base_url: str
    path_template: str
    protocol: ProtocolKind
    request_content_type: str
    response_content_type: str
    graphql_operation: str | None
    graphql_query: str | None
    params: tuple[ParamSpec, ...]
    request_schema: SchemaNode | None
    response_schema: SchemaNode | None
    response_projection: tuple[str, ...]
    ablation: AblationReport
    annotations: ToolAnnotations
    sample_request_body_raw: bytes = b""
    sample_response_status: int = 200
    sample_response_body_raw: bytes = b""
    volatile_response_paths: tuple[str, ...] = ()
    grpc_compressed: bool = False


@dataclass(frozen=True)
class ExportConfig:
    """Configuration controlling code and MCP server export."""

    tool_prefix: str = ""
    runtime: Literal["python", "ts", "both"] = "python"
    http_engine: Literal["auto", "httpx", "curl_cffi"] = "auto"
    response_fields: tuple[str, ...] = ()
    signer_hook: bool = True
    verify_ssl: bool = True
