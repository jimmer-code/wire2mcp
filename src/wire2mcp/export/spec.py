"""Pro spec generator: OpenAPI 3.1, Postman v2.1, and pytest contract tests."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from wire2mcp.analysis import analyze_flows
from wire2mcp.export._common import (
    binding_lookup,
    build_credential_bindings,
    constant_value,
    effective_tool_name,
    is_dynamic_signature,
    py_identifier,
    sanitize_path_template,
    spec_secret_literals,
)
from wire2mcp.export.redact import (
    assert_no_leaks,
    is_secret_like_text,
    scrub_secret_text,
)
from wire2mcp.ingest import load_flows
from wire2mcp.ir import (
    AblationReport,
    BodyPayload,
    CanonicalFlow,
    CanonicalRequest,
    CanonicalResponse,
    EndpointSpec,
    ExportConfig,
    ParamLocation,
    ParamSpec,
    ProtocolKind,
    SchemaKind,
    SchemaNode,
    SecretBinding,
    SignatureDiagnosis,
    TlsDiagnosis,
    ToolAnnotations,
)

_SAFE_YAML_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")
_VALID_PROTOCOLS = frozenset(
    {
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
    }
)
_VALID_LOCATIONS = frozenset({"path", "query", "header", "cookie", "body"})
_VALID_KINDS = frozenset({"constant", "variable", "credential", "dynamic_signature"})
_VALID_SCHEMA_KINDS = frozenset(
    {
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
    }
)
_SKIP_HEADER_NAMES = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "accept-encoding",
        "cookie",
        "authorization",
    }
)
_OPENAPI_VERSION = "3.1.0"
_POSTMAN_SCHEMA = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"


def _schema_from_dict(data: Any) -> SchemaNode:
    if not isinstance(data, dict):
        return SchemaNode(kind="any")
    raw_kind = data.get("kind") or data.get("type") or "any"
    nullable = bool(data.get("nullable", False))
    if isinstance(raw_kind, list):
        nullable = "null" in raw_kind or nullable
        non_null = [str(item) for item in raw_kind if item != "null"]
        raw_kind = non_null[0] if non_null else "null"
    kind_str = str(raw_kind)
    if data.get("contentEncoding") == "base64" and kind_str == "string":
        kind_str = "bytes"
    kind: SchemaKind = kind_str if kind_str in _VALID_SCHEMA_KINDS else "any"  # type: ignore[assignment]

    props_raw = data.get("properties")
    properties: dict[str, SchemaNode] = {}
    if isinstance(props_raw, dict):
        for k, v in props_raw.items():
            properties[str(k)] = _schema_from_dict(v)

    req_raw = data.get("required")
    required = tuple(str(item) for item in req_raw) if isinstance(req_raw, list) else ()

    items = _schema_from_dict(data["items"]) if isinstance(data.get("items"), dict) else None
    enum_raw = data.get("enum")
    enum = tuple(enum_raw) if isinstance(enum_raw, list) else ()
    examples_raw = data.get("examples")
    examples = tuple(examples_raw) if isinstance(examples_raw, list) else ()
    union_raw = data.get("anyOf") or data.get("union_types")
    union_types = (
        tuple(_schema_from_dict(item) for item in union_raw)
        if isinstance(union_raw, list)
        else ()
    )
    if union_types and "kind" not in data and "type" not in data:
        kind = "union"

    return SchemaNode(
        kind=kind,
        properties=properties,
        required=required,
        items=items,
        enum=enum,
        nullable=nullable,
        examples=examples,
        wire_field_number=data.get("wire_field_number"),
        wire_type=data.get("wire_type"),
        ambiguity_notes=tuple(str(n) for n in data.get("ambiguity_notes", ())),
        union_types=union_types,
    )


def _pairs(raw: Any) -> tuple[tuple[str, str], ...]:
    if isinstance(raw, dict):
        return tuple((str(k), str(v)) for k, v in raw.items())
    if isinstance(raw, list):
        out: list[tuple[str, str]] = []
        for item in raw:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                out.append((str(item[0]), str(item[1])))
            elif isinstance(item, dict) and "name" in item and "value" in item:
                out.append((str(item["name"]), str(item["value"])))
        return tuple(out)
    return ()


def _flow_from_dict(data: dict[str, Any], index: int) -> CanonicalFlow:
    req_raw = data.get("request")
    if not isinstance(req_raw, dict):
        raise ValueError(f"IR flow #{index} missing 'request' object")
    url = str(req_raw.get("url", ""))
    parsed = urlsplit(url)
    scheme = str(req_raw.get("scheme") or parsed.scheme or "https")
    host = str(req_raw.get("host") or parsed.hostname or "localhost")
    default_port = 443 if scheme == "https" else 80
    port = int(req_raw.get("port") or parsed.port or default_port)
    path = str(req_raw.get("path") or parsed.path or "/")
    method = str(req_raw.get("method") or "GET").upper()
    req_body_raw = req_raw.get("body")
    req_body = _body_from_any(req_body_raw)
    request = CanonicalRequest(
        method=method,
        url=url or f"{scheme}://{host}:{port}{path}",
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        query=_pairs(req_raw.get("query")),
        http_version=str(req_raw.get("http_version") or "HTTP/1.1"),
        pseudo_headers=_pairs(req_raw.get("pseudo_headers")),
        headers=_pairs(req_raw.get("headers")),
        cookies=_pairs(req_raw.get("cookies")),
        body=req_body,
    )
    resp_raw = data.get("response")
    response: CanonicalResponse | None = None
    if isinstance(resp_raw, dict):
        response = CanonicalResponse(
            status_code=int(resp_raw.get("status_code") or resp_raw.get("status") or 200),
            reason=str(resp_raw.get("reason") or "OK"),
            http_version=str(resp_raw.get("http_version") or "HTTP/1.1"),
            headers=_pairs(resp_raw.get("headers")),
            trailers=_pairs(resp_raw.get("trailers")),
            body=_body_from_any(resp_raw.get("body")),
            content_encoding=resp_raw.get("content_encoding"),
        )
    return CanonicalFlow(
        flow_id=str(data.get("flow_id") or f"flow-{index}"),
        source=str(data.get("source") or "ir-json"),
        started_at=float(data.get("started_at") or 0.0),
        duration_ms=float(data.get("duration_ms") or 0.0),
        request=request,
        response=response,
    )


def _body_from_any(raw: Any) -> BodyPayload:
    if not isinstance(raw, dict):
        if raw is None:
            return BodyPayload()
        text = str(raw)
        return BodyPayload(raw=text.encode("utf-8"), protocol="text", text=text)
    proto_raw = str(raw.get("protocol") or "empty")
    protocol: ProtocolKind = proto_raw if proto_raw in _VALID_PROTOCOLS else "json"  # type: ignore[assignment]
    json_val = raw.get("json_value")
    raw_bytes = b""
    if isinstance(raw.get("text"), str):
        raw_bytes = raw["text"].encode("utf-8")
    elif json_val is not None:
        raw_bytes = json.dumps(json_val, ensure_ascii=False).encode("utf-8")
        if protocol == "empty":
            protocol = "json"
    return BodyPayload(
        raw=raw_bytes,
        content_type=str(raw.get("content_type") or ""),
        protocol=protocol,
        json_value=json_val,
        form_fields=_pairs(raw.get("form_fields")),
        text=raw.get("text") if isinstance(raw.get("text"), str) else None,
    )


def _spec_from_dict(data: dict[str, Any], index: int) -> EndpointSpec:
    method = str(data.get("method") or "GET").upper()
    path_template = str(data.get("path_template") or data.get("path") or "/")
    tool_name = str(
        data.get("tool_name")
        or f"{method.lower()}_{re.sub(r'[^A-Za-z0-9]+', '_', path_template).strip('_').lower() or 'root'}"
    )
    proto_raw = str(data.get("protocol") or "json")
    protocol: ProtocolKind = proto_raw if proto_raw in _VALID_PROTOCOLS else "json"  # type: ignore[assignment]
    params: list[ParamSpec] = []
    for p_raw in data.get("params", []):
        if not isinstance(p_raw, dict):
            continue
        loc_raw = str(p_raw.get("location") or "query")
        location: ParamLocation = loc_raw if loc_raw in _VALID_LOCATIONS else "query"  # type: ignore[assignment]
        kind_raw = str(p_raw.get("kind") or "variable")
        kind = kind_raw if kind_raw in _VALID_KINDS else "variable"
        schema = _schema_from_dict(p_raw.get("schema"))
        ex_raw = p_raw.get("example_values")
        if isinstance(ex_raw, list):
            examples = tuple(ex_raw)
        elif "example" in p_raw and p_raw["example"] is not None:
            examples = (p_raw["example"],)
        else:
            examples = ()
        params.append(
            ParamSpec(
                name=str(p_raw.get("name") or "param"),
                location=location,
                kind=kind,  # type: ignore[arg-type]
                required=bool(p_raw.get("required", True)),
                schema=schema,
                default_value=p_raw.get("default_value"),
                env_var=p_raw.get("env_var"),
                example_values=examples,
                note=p_raw.get("note"),
            )
        )
    ann_raw_val = data.get("annotations")
    ann_raw: dict[str, Any] = ann_raw_val if isinstance(ann_raw_val, dict) else {}
    read_only = bool(ann_raw.get("read_only_hint", method in {"GET", "HEAD", "OPTIONS"}))
    destructive = bool(ann_raw.get("destructive_hint", method == "DELETE"))
    idempotent = bool(ann_raw.get("idempotent_hint", method in {"GET", "HEAD", "PUT", "DELETE"}))
    sig_raw_val = data.get("signature")
    sig_raw: dict[str, Any] = sig_raw_val if isinstance(sig_raw_val, dict) else {}
    tls_raw_val = data.get("tls")
    tls_raw: dict[str, Any] = tls_raw_val if isinstance(tls_raw_val, dict) else {}
    ablation = AblationReport(
        ran_live=False,
        total_candidates=int(data.get("total_candidates") or len(params)),
        kept_atoms=tuple(str(a) for a in data.get("kept_atoms", ())),
        dropped_atoms=tuple(str(a) for a in data.get("dropped_atoms", ())),
        probe_count=int(data.get("probe_count") or 0),
        volatile_response_paths=tuple(str(p) for p in data.get("volatile_response_paths", ())),
        signature=SignatureDiagnosis(
            is_dynamic_signature=bool(sig_raw.get("is_dynamic_signature", False)),
            reason=sig_raw.get("reason"),
        ),
        tls=TlsDiagnosis(
            requires_browser_tls=bool(tls_raw.get("requires_browser_tls", False)),
            recommended_engine="curl_cffi" if tls_raw.get("requires_browser_tls") else "httpx",
            reason=str(tls_raw.get("reason") or "OK"),
        ),
        replay_verified=bool(data.get("replay_verified", False)),
    )
    req_schema = _schema_from_dict(data["request_schema"]) if data.get("request_schema") else None
    resp_schema = (
        _schema_from_dict(data["response_schema"]) if data.get("response_schema") else None
    )
    sample_resp_raw = b""
    if isinstance(data.get("sample_response_json"), (dict, list, str, int, float, bool)):
        sample_resp_raw = json.dumps(data["sample_response_json"], ensure_ascii=False).encode("utf-8")
    elif isinstance(data.get("sample_response_body"), str):
        sample_resp_raw = data["sample_response_body"].encode("utf-8")
    sample_req_raw = b""
    if isinstance(data.get("sample_request_json"), (dict, list, str, int, float, bool)):
        sample_req_raw = json.dumps(data["sample_request_json"], ensure_ascii=False).encode("utf-8")
    elif isinstance(data.get("sample_request_body"), str):
        sample_req_raw = data["sample_request_body"].encode("utf-8")

    return EndpointSpec(
        endpoint_id=str(data.get("endpoint_id") or f"ep-{index}"),
        tool_name=tool_name,
        description=str(data.get("description") or f"{method} {path_template} ({protocol})"),
        method=method,
        base_url=str(data.get("base_url") or "https://api.example.com").rstrip("/"),
        path_template=path_template,
        protocol=protocol,
        request_content_type=str(data.get("request_content_type") or "application/json"),
        response_content_type=str(data.get("response_content_type") or "application/json"),
        graphql_operation=data.get("graphql_operation"),
        graphql_query=data.get("graphql_query"),
        params=tuple(params),
        request_schema=req_schema,
        response_schema=resp_schema,
        response_projection=tuple(str(p) for p in data.get("response_projection", ())),
        ablation=ablation,
        annotations=ToolAnnotations(
            read_only_hint=read_only,
            destructive_hint=destructive,
            idempotent_hint=idempotent,
            open_world_hint=bool(ann_raw.get("open_world_hint", True)),
        ),
        sample_request_body_raw=sample_req_raw,
        sample_response_status=int(data.get("sample_response_status") or 200),
        sample_response_body_raw=sample_resp_raw,
    )


def load_endpoints_from_input(
    path: Path,
    *,
    live_ablate: bool = False,
    allow_mutations: bool = False,
    base_url_override: str | None = None,
    verify_ssl: bool = True,
) -> list[EndpointSpec]:
    """Load analyzed EndpointSpecs from .har, .mitm, .jsonl, or IR .json files."""
    target = Path(path)
    if target.suffix.lower() != ".json":
        flows = load_flows(target)
        return analyze_flows(
            flows,
            live_ablate=live_ablate,
            allow_mutations=allow_mutations,
            base_url_override=base_url_override,
            verify_ssl=verify_ssl,
        )

    raw_data = json.loads(target.read_text(encoding="utf-8"))
    if isinstance(raw_data, dict) and isinstance(raw_data.get("log"), dict):
        from wire2mcp.ingest.har import load_har

        flows = load_har(target)
        return analyze_flows(
            flows,
            live_ablate=live_ablate,
            allow_mutations=allow_mutations,
            base_url_override=base_url_override,
            verify_ssl=verify_ssl,
        )
    if isinstance(raw_data, dict) and isinstance(raw_data.get("endpoints"), list):
        specs = [
            _spec_from_dict(item, idx)
            for idx, item in enumerate(raw_data["endpoints"])
            if isinstance(item, dict)
        ]
        if base_url_override:
            override = base_url_override.rstrip("/")
            from dataclasses import replace

            specs = [replace(spec, base_url=override) for spec in specs]
        return specs
    if isinstance(raw_data, dict) and isinstance(raw_data.get("flows"), list):
        flows = [
            _flow_from_dict(item, idx)
            for idx, item in enumerate(raw_data["flows"])
            if isinstance(item, dict)
        ]
        return analyze_flows(
            flows,
            live_ablate=live_ablate,
            allow_mutations=allow_mutations,
            base_url_override=base_url_override,
            verify_ssl=verify_ssl,
        )
    if isinstance(raw_data, list):
        flows = [
            _flow_from_dict(item, idx)
            for idx, item in enumerate(raw_data)
            if isinstance(item, dict)
        ]
        return analyze_flows(
            flows,
            live_ablate=live_ablate,
            allow_mutations=allow_mutations,
            base_url_override=base_url_override,
            verify_ssl=verify_ssl,
        )
    raise ValueError(
        f"Unsupported JSON input {target}: expected HAR object, IR 'endpoints'/'flows', or flow array"
    )


def _security_scheme_name(binding: SecretBinding) -> str:
    lower_name = binding.name.lower()
    if binding.location == "header" and lower_name == "authorization":
        if binding.prefix.lower().startswith("bearer"):
            return "bearerAuth"
        if binding.prefix.lower().startswith("basic"):
            return "basicAuth"
    slug = re.sub(r"[^a-z0-9]+", "_", f"{binding.location}_{binding.name}".lower()).strip("_")
    return f"api_key_{slug}" if slug else "api_key_auth"


def _security_scheme_obj(binding: SecretBinding) -> dict[str, Any]:
    lower_name = binding.name.lower()
    if binding.location == "header" and lower_name == "authorization":
        if binding.prefix.lower().startswith("bearer"):
            return {
                "type": "http",
                "scheme": "bearer",
                "description": f"Supplied via ${{{binding.env_var}}}",
            }
        if binding.prefix.lower().startswith("basic"):
            return {
                "type": "http",
                "scheme": "basic",
                "description": f"Supplied via ${{{binding.env_var}}}",
            }
    loc = binding.location if binding.location in {"header", "query", "cookie"} else "header"
    return {
        "type": "apiKey",
        "in": loc,
        "name": binding.name,
        "description": f"Supplied via ${{{binding.env_var}}}",
    }


def _scrub_value(value: Any, secrets: Sequence[str]) -> Any:
    if isinstance(value, str):
        if is_secret_like_text(value) or any(s and len(s) >= 4 and s in value for s in secrets):
            return "<redacted>"
        return scrub_secret_text(value, secrets)
    if isinstance(value, list):
        return [_scrub_value(item, secrets) for item in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_s = str(key)
            if any(tok in key_s.lower() for tok in ("token", "secret", "password", "apikey", "api_key", "authorization")):
                out[key_s] = "<redacted>"
            else:
                out[key_s] = _scrub_value(item, secrets)
        return out
    return value


def _safe_json_example(raw: bytes, secrets: Sequence[str]) -> Any | None:
    if not raw:
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return _scrub_value(parsed, secrets)


def _content_media_type(raw_ct: str, fallback: str) -> str:
    cleaned = raw_ct.split(";", 1)[0].strip()
    return cleaned or fallback


def _safe_param_example(param: ParamSpec, secrets: Sequence[str]) -> Any | None:
    if param.kind == "credential":
        return None
    candidate = param.example_values[0] if param.example_values else param.default_value
    if candidate is None:
        return None
    scrubbed = _scrub_value(candidate, secrets)
    return scrubbed if scrubbed != "<redacted>" else None


def _request_body_schema(spec: EndpointSpec, secrets: Sequence[str]) -> dict[str, Any] | None:
    if spec.request_schema is not None:
        return _scrub_value(spec.request_schema.to_json_schema(), secrets)
    body_params = [p for p in spec.params if p.location == "body" and p.kind == "variable"]
    if not body_params:
        return None
    properties: dict[str, Any] = {}
    required: list[str] = []
    for param in body_params:
        properties[param.name] = _scrub_value(param.schema.to_json_schema(), secrets)
        if param.required:
            required.append(param.name)
    out: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        out["required"] = required
    return out


def _openapi_path_key(
    spec: EndpointSpec,
    base_path: str,
    method_key: str,
    paths: dict[str, dict[str, Any]],
    op_id: str,
) -> str:
    """Keep clean paths when unique; disambiguate shared GraphQL/gRPC POST paths."""
    existing = paths.get(base_path)
    if existing is None or method_key not in existing:
        return base_path
    suffix = spec.graphql_operation or spec.protocol or op_id
    candidate = f"{base_path}#{suffix}"
    if candidate not in paths or method_key not in paths[candidate]:
        return candidate
    return f"{base_path}#{op_id}"


def generate_openapi_spec(
    specs: Sequence[EndpointSpec],
    config: ExportConfig | None = None,
    *,
    title: str = "Captured API",
    preview_note: str | None = None,
) -> dict[str, Any]:
    """Generate an OpenAPI 3.1.0 document from analyzed EndpointSpecs with redacted auth."""
    cfg = config or ExportConfig()
    spec_list = list(specs)
    per_spec_bindings, all_bindings = build_credential_bindings(spec_list)

    servers: list[dict[str, str]] = []
    seen_servers: set[str] = set()
    for spec in spec_list:
        if spec.base_url and spec.base_url not in seen_servers:
            seen_servers.add(spec.base_url)
            servers.append({"url": spec.base_url})
    if not servers:
        servers.append({"url": "https://api.example.com"})

    security_schemes: dict[str, dict[str, Any]] = {}
    binding_to_scheme: dict[str, str] = {}
    used_scheme_names: dict[str, int] = {}
    for binding in all_bindings:
        base_name = _security_scheme_name(binding)
        count = used_scheme_names.get(base_name, 0) + 1
        used_scheme_names[base_name] = count
        scheme_name = base_name if count == 1 else f"{base_name}_{count}"
        binding_to_scheme[binding.env_var] = scheme_name
        security_schemes[scheme_name] = _security_scheme_obj(binding)

    paths: dict[str, dict[str, Any]] = {}
    for spec_idx, spec in enumerate(spec_list):
        secrets = spec_secret_literals(spec)
        path = sanitize_path_template(spec)
        if not path.startswith("/"):
            path = "/" + path
        method_key = spec.method.lower()
        op_id = effective_tool_name(spec, cfg)
        desc = scrub_secret_text(spec.description, secrets)
        if is_dynamic_signature(spec):
            desc = (
                f"{desc}\n\nNote: Endpoint requires a dynamic request signature "
                "(configure WIRE2MCP_SIGNER_CMD before live replay)."
            ).strip()

        parameters: list[dict[str, Any]] = []
        seen_params: set[tuple[str, str]] = set()
        for param in spec.params:
            if param.location not in {"path", "query", "header"}:
                continue
            if param.kind == "credential":
                continue
            if param.location == "header" and param.name.lower() in _SKIP_HEADER_NAMES:
                continue
            key = (param.location, param.name.lower() if param.location == "header" else param.name)
            if key in seen_params:
                continue
            seen_params.add(key)
            schema_obj = _scrub_value(param.schema.to_json_schema(), secrets)
            p_entry: dict[str, Any] = {
                "name": param.name,
                "in": param.location,
                "required": True if param.location == "path" else bool(param.required),
                "schema": schema_obj,
            }
            if param.note:
                p_entry["description"] = scrub_secret_text(param.note, secrets)
            example = _safe_param_example(param, secrets)
            if example is not None:
                p_entry["example"] = example
            parameters.append(p_entry)

        # Ensure every {var} in path template is declared.
        for path_var in _PATH_PARAM_RE.findall(path):
            if ("path", path_var) not in seen_params:
                parameters.append(
                    {
                        "name": path_var,
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                )

        operation: dict[str, Any] = {
            "operationId": op_id,
            "summary": f"{spec.method} {path}",
            "description": desc,
            "parameters": parameters,
            "x-wire-protocol": spec.protocol,
            "x-wire-requires-browser-tls": spec.ablation.tls.requires_browser_tls,
            "x-wire-dynamic-signature": is_dynamic_signature(spec),
        }

        spec_security: list[dict[str, list[str]]] = []
        seen_sec: set[str] = set()
        for binding in per_spec_bindings[spec_idx].values():
            s_name = binding_to_scheme.get(binding.env_var)
            if s_name and s_name not in seen_sec:
                seen_sec.add(s_name)
                spec_security.append({s_name: []})
        if spec_security:
            operation["security"] = spec_security

        body_schema = _request_body_schema(spec, secrets)
        if body_schema is not None and spec.method.upper() not in {"GET", "HEAD"}:
            media_type = _content_media_type(
                spec.request_content_type,
                "application/x-www-form-urlencoded"
                if spec.protocol == "form"
                else "application/json",
            )
            media_obj: dict[str, Any] = {"schema": body_schema}
            if not any(p.kind == "credential" and p.location == "body" for p in spec.params):
                req_example = _safe_json_example(spec.sample_request_body_raw, secrets)
                if req_example is not None:
                    media_obj["example"] = req_example
            operation["requestBody"] = {
                "required": True,
                "content": {media_type: media_obj},
            }

        status_code = str(spec.sample_response_status if spec.sample_response_status >= 100 else 200)
        resp_entry: dict[str, Any] = {"description": f"HTTP {status_code} response"}
        resp_media_type = _content_media_type(
            spec.response_content_type,
            "text/event-stream" if spec.protocol == "sse" else "application/json",
        )
        resp_content: dict[str, Any] = {}
        if spec.response_schema is not None:
            resp_content["schema"] = _scrub_value(spec.response_schema.to_json_schema(), secrets)
        if spec.protocol == "json":
            resp_example = _safe_json_example(spec.sample_response_body_raw, secrets)
            if resp_example is not None:
                resp_content["example"] = resp_example
        if resp_content:
            resp_entry["content"] = {resp_media_type: resp_content}
        operation["responses"] = {status_code: resp_entry}

        spec_path_key = _openapi_path_key(spec, path, method_key, paths, op_id)
        paths.setdefault(spec_path_key, {})[method_key] = operation

    description = "Generated by wire2mcp from captured traffic. Credentials are redacted to environment variable references."
    if preview_note:
        description = f"{description}\n\n{preview_note}"

    doc: dict[str, Any] = {
        "openapi": _OPENAPI_VERSION,
        "info": {
            "title": title,
            "version": "1.0.0",
            "description": description,
        },
        "servers": servers,
        "paths": paths,
    }
    if security_schemes:
        doc["components"] = {"securitySchemes": security_schemes}
    return doc


def dump_yaml(value: Any, indent: int = 0) -> str:
    """Minimal deterministic YAML serializer for OpenAPI 3.1 documents (zero deps)."""
    pad = "  " * indent
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        if "\n" in value:
            lines = value.splitlines() or [""]
            block = "\n".join(f"{'  ' * (indent + 1)}{line}" for line in lines)
            return f"|-\n{block}"
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        if not value:
            return "[]"
        lines: list[str] = []
        for item in value:
            if isinstance(item, (dict, list)) and item:
                rendered = dump_yaml(item, indent + 1)
                first, *rest = rendered.splitlines()
                lines.append(f"{pad}- {first.lstrip()}")
                lines.extend(rest)
            else:
                lines.append(f"{pad}- {dump_yaml(item, indent + 1)}")
        return "\n".join(lines)
    if isinstance(value, dict):
        if not value:
            return "{}"
        lines = []
        for key, item in value.items():
            key_str = str(key)
            key_out = key_str if _SAFE_YAML_KEY_RE.match(key_str) else json.dumps(key_str)
            if isinstance(item, (dict, list)) and item:
                lines.append(f"{pad}{key_out}:\n{dump_yaml(item, indent + 1)}")
            else:
                lines.append(f"{pad}{key_out}: {dump_yaml(item, indent + 1)}")
        return "\n".join(lines)
    return json.dumps(str(value), ensure_ascii=False)


def generate_postman_collection(
    specs: Sequence[EndpointSpec],
    config: ExportConfig | None = None,
    *,
    name: str = "wire2mcp Collection",
) -> dict[str, Any]:
    """Generate a Postman Collection v2.1 with credential env variables and test scripts."""
    cfg = config or ExportConfig()
    spec_list = list(specs)
    per_spec_bindings, all_bindings = build_credential_bindings(spec_list)

    base_urls: list[str] = []
    for spec in spec_list:
        if spec.base_url and spec.base_url not in base_urls:
            base_urls.append(spec.base_url)
    if not base_urls:
        base_urls.append("https://api.example.com")

    base_var_map: dict[str, str] = {}
    variables: list[dict[str, str]] = []
    for idx, url in enumerate(base_urls):
        var_name = "base_url" if idx == 0 else f"base_url_{idx + 1}"
        base_var_map[url] = var_name
        variables.append({"key": var_name, "value": url, "type": "string"})
    for binding in all_bindings:
        variables.append({"key": binding.env_var, "value": "", "type": "secret"})

    items: list[dict[str, Any]] = []
    for spec_idx, spec in enumerate(spec_list):
        secrets = spec_secret_literals(spec)
        path = sanitize_path_template(spec)
        if not path.startswith("/"):
            path = "/" + path
        postman_path = _PATH_PARAM_RE.sub(r":\1", path)
        path_segments = [seg for seg in postman_path.strip("/").split("/") if seg]
        base_var = base_var_map.get(spec.base_url, "base_url")

        headers: list[dict[str, str]] = []
        cookie_parts: list[str] = []
        query_items: list[dict[str, str]] = []
        path_variables: list[dict[str, str]] = []

        for param in spec.params:
            if param.location == "header":
                if param.kind == "credential":
                    binding = per_spec_bindings[spec_idx].get(
                        (param.location, param.name)
                    ) or binding_lookup(all_bindings, param)
                    headers.append(
                        {"key": param.name, "value": f"{binding.prefix}{{{{{binding.env_var}}}}}"}
                    )
                elif param.kind == "dynamic_signature":
                    headers.append({"key": param.name, "value": "{{WIRE2MCP_SIGNATURE}}"})
                elif param.name.lower() not in _SKIP_HEADER_NAMES:
                    val = constant_value(param, secrets)
                    if val is not None:
                        headers.append({"key": param.name, "value": str(val)})
            elif param.location == "cookie":
                if param.kind == "credential":
                    binding = per_spec_bindings[spec_idx].get(
                        (param.location, param.name)
                    ) or binding_lookup(all_bindings, param)
                    cookie_parts.append(f"{param.name}={{{{{binding.env_var}}}}}")
                elif param.kind == "constant":
                    val = constant_value(param, secrets)
                    if val is not None:
                        cookie_parts.append(f"{param.name}={val}")
            elif param.location == "query":
                if param.kind == "credential":
                    binding = per_spec_bindings[spec_idx].get(
                        (param.location, param.name)
                    ) or binding_lookup(all_bindings, param)
                    query_items.append(
                        {"key": param.name, "value": f"{{{{{binding.env_var}}}}}"}
                    )
                elif param.kind == "dynamic_signature":
                    query_items.append({"key": param.name, "value": "{{WIRE2MCP_SIGNATURE}}"})
                else:
                    ex = _safe_param_example(param, secrets)
                    query_items.append({"key": param.name, "value": "" if ex is None else str(ex)})
            elif param.location == "path":
                ex = _safe_param_example(param, secrets)
                path_variables.append(
                    {"key": param.name, "value": "" if ex is None else str(ex)}
                )

        if cookie_parts:
            headers.append({"key": "Cookie", "value": "; ".join(cookie_parts)})

        raw_query = "&".join(f"{item['key']}={item['value']}" for item in query_items)
        raw_url = f"{{{{{base_var}}}}}{postman_path}"
        if raw_query:
            raw_url = f"{raw_url}?{raw_query}"

        url_obj: dict[str, Any] = {
            "raw": raw_url,
            "host": [f"{{{{{base_var}}}}}"],
            "path": path_segments,
        }
        if query_items:
            url_obj["query"] = query_items
        if path_variables:
            url_obj["variable"] = path_variables

        request_obj: dict[str, Any] = {
            "method": spec.method.upper(),
            "header": headers,
            "url": url_obj,
            "description": scrub_secret_text(spec.description, secrets),
        }

        if spec.method.upper() not in {"GET", "HEAD"}:
            if spec.protocol == "form":
                urlencoded: list[dict[str, str]] = []
                for param in spec.params:
                    if param.location != "body":
                        continue
                    if param.kind == "credential":
                        binding = per_spec_bindings[spec_idx].get(
                            (param.location, param.name)
                        ) or binding_lookup(all_bindings, param)
                        urlencoded.append(
                            {"key": param.name, "value": f"{{{{{binding.env_var}}}}}"}
                        )
                    else:
                        ex = _safe_param_example(param, secrets)
                        urlencoded.append(
                            {"key": param.name, "value": "" if ex is None else str(ex)}
                        )
                request_obj["body"] = {"mode": "urlencoded", "urlencoded": urlencoded}
            elif spec.protocol in {"json", "graphql"} and not any(
                p.kind == "credential" and p.location == "body" for p in spec.params
            ):
                example = _safe_json_example(spec.sample_request_body_raw, secrets)
                if example is not None:
                    request_obj["body"] = {
                        "mode": "raw",
                        "raw": json.dumps(example, ensure_ascii=False, indent=2),
                        "options": {"raw": {"language": "json"}},
                    }

        expected_status = spec.sample_response_status if spec.sample_response_status >= 100 else 200
        test_lines = [
            f'pm.test("status is {expected_status}", function () {{',
            f"  pm.response.to.have.status({expected_status});",
            "});",
        ]
        if spec.protocol == "json":
            test_lines.extend(
                [
                    'pm.test("response is valid JSON", function () {',
                    "  pm.response.to.be.json;",
                    "});",
                ]
            )

        items.append(
            {
                "name": effective_tool_name(spec, cfg),
                "request": request_obj,
                "response": [],
                "event": [
                    {
                        "listen": "test",
                        "script": {"type": "text/javascript", "exec": test_lines},
                    }
                ],
            }
        )

    return {
        "info": {
            "name": name,
            "description": "Generated by wire2mcp. Set secret variables in your Postman environment.",
            "schema": _POSTMAN_SCHEMA,
        },
        "variable": variables,
        "item": items,
    }


def generate_contract_tests(
    specs: Sequence[EndpointSpec],
    config: ExportConfig | None = None,
    *,
    openapi_filename: str = "openapi.json",
) -> str:
    """Generate an executable pytest contract test suite validating status & JSON schema."""
    cfg = config or ExportConfig()
    spec_list = list(specs)
    per_spec_bindings, all_bindings = build_credential_bindings(spec_list)

    lines = [
        '"""Auto-generated pytest contract tests from wire2mcp export-spec.',
        "",
        "Offline spec checks always run:",
        "    pytest test_contract.py",
        "",
        "Live contract replay (reads credentials strictly from environment):",
        "    WIRE2MCP_CONTRACT_LIVE=1 pytest test_contract.py",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "import json",
        "import os",
        "from pathlib import Path",
        "from typing import Any",
        "from urllib.parse import quote",
        "",
        "import httpx",
        "import pytest",
        "",
        f'OPENAPI_PATH = Path(__file__).resolve().parent / {openapi_filename!r}',
        "",
        "",
        "def _matches_schema(value: Any, schema: dict[str, Any]) -> bool:",
        '    if "anyOf" in schema and isinstance(schema["anyOf"], list):',
        '        return any(_matches_schema(value, sub) for sub in schema["anyOf"] if isinstance(sub, dict))',
        '    if "enum" in schema and isinstance(schema["enum"], list):',
        '        if value not in schema["enum"]:',
        "            return False",
        '    expected = schema.get("type")',
        "    if expected is None:",
        "        return True",
        "    allowed = expected if isinstance(expected, list) else [expected]",
        "    for item in allowed:",
        '        if item == "null" and value is None:',
        "            return True",
        '        if item == "boolean" and isinstance(value, bool):',
        "            return True",
        '        if item == "integer" and isinstance(value, int) and not isinstance(value, bool):',
        "            return True",
        '        if item == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):',
        "            return True",
        '        if item == "string" and isinstance(value, str):',
        "            return True",
        '        if item == "array" and isinstance(value, list):',
        '            item_schema = schema.get("items")',
        "            if isinstance(item_schema, dict):",
        "                return all(_matches_schema(el, item_schema) for el in value)",
        "            return True",
        '        if item == "object" and isinstance(value, dict):',
        '            for req in schema.get("required", []):',
        "                if req not in value:",
        "                    return False",
        '            props = schema.get("properties", {})',
        "            if isinstance(props, dict):",
        "                for k, sub in props.items():",
        "                    if k in value and isinstance(sub, dict) and not _matches_schema(value[k], sub):",
        "                        return False",
        "            return True",
        "    return False",
        "",
        "",
        "def _require_env(name: str) -> str:",
        "    val = os.environ.get(name, '')",
        "    if not val:",
        '        pytest.skip(f"Missing environment variable: {name}")',
        "    return val",
        "",
        "",
        "def _load_openapi() -> dict[str, Any]:",
        '    return json.loads(OPENAPI_PATH.read_text(encoding="utf-8"))',
        "",
        "",
        "def _contract_live_enabled() -> bool:",
        '    return os.environ.get("WIRE2MCP_CONTRACT_LIVE") == "1"',
        "",
        "",
        "def test_openapi_document_is_valid() -> None:",
        "    doc = _load_openapi()",
        '    assert doc.get("openapi") == "3.1.0"',
        '    assert isinstance(doc.get("paths"), dict) and len(doc["paths"]) >= 1',
        '    assert isinstance(doc.get("servers"), list) and len(doc["servers"]) >= 1',
        "",
    ]

    used_fn: set[str] = set()
    assigned_paths: dict[str, dict[str, Any]] = {}
    for spec_idx, spec in enumerate(spec_list):
        secrets = spec_secret_literals(spec)
        tool_name = effective_tool_name(spec, cfg)
        fn_name = py_identifier(f"test_{tool_name}_contract", used_fn)
        path = sanitize_path_template(spec)
        if not path.startswith("/"):
            path = "/" + path
        expected_status = spec.sample_response_status if spec.sample_response_status >= 100 else 200
        method = spec.method.upper()
        spec_path_key = _openapi_path_key(spec, path, method.lower(), assigned_paths, tool_name)
        assigned_paths.setdefault(spec_path_key, {})[method.lower()] = True
        is_mutating = method not in {"GET", "HEAD", "OPTIONS"} or (
            spec.protocol == "graphql" and not spec.annotations.read_only_hint
        )
        dynamic = is_dynamic_signature(spec)

        lines.append(f"def {fn_name}() -> None:")
        lines.append('    if not _contract_live_enabled():')
        lines.append('        pytest.skip("Set WIRE2MCP_CONTRACT_LIVE=1 to run live contract checks")')
        if dynamic:
            lines.append('    pytest.skip("Endpoint requires a dynamic request signature hook")')
            lines.append("")
            continue
        if is_mutating:
            lines.append('    if os.environ.get("WIRE2MCP_CONTRACT_ALLOW_MUTATIONS") != "1":')
            lines.append('        pytest.skip("Set WIRE2MCP_CONTRACT_ALLOW_MUTATIONS=1 for mutating endpoints")')

        lines.append(f'    base_url = os.environ.get("WIRE2MCP_BASE_URL", {spec.base_url!r}).rstrip("/")')
        lines.append(f"    path = {path!r}")
        for param in spec.params:
            if param.location != "path":
                continue
            if param.kind == "credential":
                binding = per_spec_bindings[spec_idx].get(
                    (param.location, param.name)
                ) or binding_lookup(all_bindings, param)
                lines.append(
                    f'    path = path.replace("{{{param.name}}}", quote(_require_env({binding.env_var!r}), safe=""))'
                )
            else:
                ex = _safe_param_example(param, secrets)
                fallback = "sample" if ex is None else str(ex)
                lines.append(
                    f'    path = path.replace("{{{param.name}}}", quote({fallback!r}, safe=""))'
                )

        lines.append("    headers: dict[str, str] = {}")
        lines.append("    cookies: dict[str, str] = {}")
        lines.append("    params: dict[str, str] = {}")
        for param in spec.params:
            if param.location == "header":
                if param.kind == "credential":
                    binding = per_spec_bindings[spec_idx].get(
                        (param.location, param.name)
                    ) or binding_lookup(all_bindings, param)
                    lines.append(
                        f"    headers[{param.name!r}] = {binding.prefix!r} + _require_env({binding.env_var!r})"
                    )
                elif param.name.lower() not in _SKIP_HEADER_NAMES:
                    val = constant_value(param, secrets)
                    if val is not None:
                        lines.append(f"    headers[{param.name!r}] = {str(val)!r}")
            elif param.location == "cookie":
                if param.kind == "credential":
                    binding = per_spec_bindings[spec_idx].get(
                        (param.location, param.name)
                    ) or binding_lookup(all_bindings, param)
                    lines.append(
                        f"    cookies[{param.name!r}] = _require_env({binding.env_var!r})"
                    )
                elif param.kind == "constant":
                    val = constant_value(param, secrets)
                    if val is not None:
                        lines.append(f"    cookies[{param.name!r}] = {str(val)!r}")
            elif param.location == "query":
                if param.kind == "credential":
                    binding = per_spec_bindings[spec_idx].get(
                        (param.location, param.name)
                    ) or binding_lookup(all_bindings, param)
                    lines.append(
                        f"    params[{param.name!r}] = _require_env({binding.env_var!r})"
                    )
                else:
                    ex = _safe_param_example(param, secrets)
                    if ex is not None:
                        lines.append(f"    params[{param.name!r}] = {str(ex)!r}")

        req_kwargs = ['method=' + repr(method), 'url=base_url + path', 'headers=headers', 'cookies=cookies', 'params=params', 'timeout=15.0']
        if method not in {"GET", "HEAD"} and spec.protocol in {"json", "graphql"} and not any(
            p.kind == "credential" and p.location == "body" for p in spec.params
        ):
            req_ex = _safe_json_example(spec.sample_request_body_raw, secrets)
            if req_ex is not None:
                lines.append(f"    json_body = json.loads({json.dumps(req_ex, ensure_ascii=False)!r})")
                req_kwargs.append("json=json_body")

        lines.append('    verify_ssl = os.environ.get("WIRE2MCP_INSECURE") != "1"')
        lines.append("    with httpx.Client(http2=True, verify=verify_ssl, trust_env=False) as client:")
        lines.append(f"        response = client.request({', '.join(req_kwargs)})")
        lines.append(f"    assert response.status_code == {expected_status}")
        if spec.protocol == "json" and spec.response_schema is not None:
            lines.append("    doc = _load_openapi()")
            lines.append(
                f"    op = doc['paths'][{spec_path_key!r}][{method.lower()!r}]"
            )
            lines.append(
                f"    resp_spec = op['responses'][{str(expected_status)!r}]"
            )
            lines.append("    content = resp_spec.get('content', {})")
            lines.append("    if content:")
            lines.append("        media = next(iter(content.values()))")
            lines.append("        schema = media.get('schema')")
            lines.append("        if isinstance(schema, dict):")
            lines.append("            assert _matches_schema(response.json(), schema)")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def export_spec_bundle(
    specs: Sequence[EndpointSpec],
    out_dir: Path,
    config: ExportConfig | None = None,
    *,
    title: str = "Captured API",
    spec_format: str = "json",
    preview_note: str | None = None,
) -> dict[str, Path]:
    """Emit OpenAPI 3.1, Postman v2.1, and pytest contract tests after secret leak scanning."""
    cfg = config or ExportConfig()
    spec_list = list(specs)
    _, bindings = build_credential_bindings(spec_list)
    output_dir = Path(out_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    openapi_doc = generate_openapi_spec(
        spec_list, cfg, title=title, preview_note=preview_note
    )
    postman_doc = generate_postman_collection(spec_list, cfg, name=title)
    contract_py = generate_contract_tests(spec_list, cfg, openapi_filename="openapi.json")

    files: dict[str, str] = {}
    if spec_format in {"json", "both"}:
        files["openapi.json"] = json.dumps(openapi_doc, ensure_ascii=False, indent=2) + "\n"
    if spec_format in {"yaml", "both"}:
        files["openapi.yaml"] = dump_yaml(openapi_doc) + "\n"
    files["postman_collection.json"] = json.dumps(postman_doc, ensure_ascii=False, indent=2) + "\n"
    files["test_contract.py"] = contract_py

    assert_no_leaks(files, bindings)

    written: dict[str, Path] = {}
    for name, content in files.items():
        dest = output_dir / name
        dest.write_text(content, encoding="utf-8")
        written[name] = dest
    return written
