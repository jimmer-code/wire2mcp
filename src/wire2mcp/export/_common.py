from __future__ import annotations

import base64
import json
import re
import struct
from collections.abc import Sequence
from typing import Any

from wire2mcp.ir import (
    EndpointSpec,
    ExportConfig,
    ParamSpec,
    SchemaNode,
    SecretBinding,
    ToolAnnotations,
)

_ENV_FRAGMENT_RE = re.compile(r"[^A-Za-z0-9]+")
_COMMENT_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_PY_KEYWORDS = {
    "False",
    "None",
    "True",
    "and",
    "as",
    "assert",
    "async",
    "await",
    "break",
    "class",
    "continue",
    "def",
    "del",
    "elif",
    "else",
    "except",
    "finally",
    "for",
    "from",
    "global",
    "if",
    "import",
    "in",
    "is",
    "lambda",
    "nonlocal",
    "not",
    "or",
    "pass",
    "raise",
    "return",
    "try",
    "while",
    "with",
    "yield",
}
_TS_RESERVED = {
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "new",
    "null",
    "return",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "var",
    "void",
    "while",
    "with",
    "as",
    "implements",
    "interface",
    "let",
    "package",
    "private",
    "protected",
    "public",
    "static",
    "yield",
    "await",
}


def _sanitize_comment(text: str) -> str:
    """Keep interpolated metadata inert inside shell/Python/TypeScript comments."""
    cleaned = _COMMENT_CONTROL_RE.sub(" ", text)
    cleaned = cleaned.replace("*/", "")
    return cleaned.replace('"""', "")


def env_fragment(value: str) -> str:
    normalized = _ENV_FRAGMENT_RE.sub("_", value).strip("_").upper()
    return normalized or "VALUE"


def env_var_for_param(param: ParamSpec) -> str:
    if param.env_var:
        if param.env_var.startswith("WIRE2MCP_"):
            return param.env_var
        return f"WIRE2MCP_{env_fragment(param.env_var)}"
    return f"WIRE2MCP_{env_fragment(param.location)}_{env_fragment(param.name)}"


def _as_nonempty_str(value: Any) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def sample_value_for_param(param: ParamSpec) -> str | None:
    for value in param.example_values:
        found = _as_nonempty_str(value)
        if found is not None:
            return found
    return _as_nonempty_str(param.default_value)


def split_credential_prefix(raw_value: str) -> tuple[str, str]:
    lowered = raw_value.lower()
    if lowered.startswith("bearer "):
        return raw_value[:7], raw_value[7:]
    if lowered.startswith("basic "):
        return raw_value[:6], raw_value[6:]
    return "", raw_value


def binding_for_param(param: ParamSpec) -> SecretBinding:
    sample = sample_value_for_param(param) or ""
    prefix, token = split_credential_prefix(sample)
    return SecretBinding(
        env_var=env_var_for_param(param),
        location=param.location,
        name=param.name,
        prefix=prefix,
        sample_value=token,
    )


def credential_env_var(param: ParamSpec) -> str:
    return env_var_for_param(param)


def build_credential_bindings(
    specs: Sequence[EndpointSpec],
) -> tuple[list[dict[tuple[str, str], SecretBinding]], list[SecretBinding]]:
    per_spec: list[dict[tuple[str, str], SecretBinding]] = []
    bindings: list[SecretBinding] = []
    binding_by_env: dict[str, SecretBinding] = {}
    used_sigs: dict[str, tuple[str, str]] = {}
    for spec in specs:
        mapping: dict[tuple[str, str], SecretBinding] = {}
        for param in spec.params:
            if param.kind != "credential":
                continue
            candidate = binding_for_param(param)
            signature = (candidate.prefix, candidate.sample_value)
            base = candidate.env_var
            env = base
            if env in used_sigs and used_sigs[env] != signature:
                suffix = 2
                while True:
                    option = f"{base}_{suffix}"
                    if option not in used_sigs:
                        env = option
                        break
                    if used_sigs[option] == signature:
                        env = option
                        break
                    suffix += 1
            used_sigs[env] = signature
            existing = binding_by_env.get(env)
            if existing is None:
                binding = SecretBinding(
                    env_var=env,
                    location=candidate.location,
                    name=candidate.name,
                    prefix=candidate.prefix,
                    sample_value=candidate.sample_value,
                )
                binding_by_env[env] = binding
                bindings.append(binding)
            else:
                binding = existing
            mapping[(param.location, param.name)] = binding
        per_spec.append(mapping)
    return per_spec, bindings


def binding_lookup(
    bindings: Sequence[SecretBinding], param: ParamSpec
) -> SecretBinding:
    candidate = binding_for_param(param)
    for binding in bindings:
        if (
            binding.location == candidate.location
            and binding.name == candidate.name
            and binding.prefix == candidate.prefix
            and binding.sample_value == candidate.sample_value
        ):
            return binding
    for binding in bindings:
        if binding.location == candidate.location and binding.name == candidate.name:
            return binding
    return candidate


def _secret_helpers() -> tuple[Any, Any, Any]:
    from wire2mcp.export import redact

    return redact.is_sensitive_param_name, redact.is_secret_like_text, redact.scrub_secret_text


def spec_secret_literals(spec: EndpointSpec) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for param in spec.params:
        if param.kind != "credential":
            continue
        candidate = binding_for_param(param)
        for value in (candidate.sample_value, f"{candidate.prefix}{candidate.sample_value}"):
            if value and len(value) >= 4 and value not in seen:
                seen.add(value)
                out.append(value)
    return out


def _value_contains_secret(value: Any, secrets: Sequence[str] = ()) -> bool:
    is_secret_like_text = _secret_helpers()[1]
    if not isinstance(value, str):
        return False
    if secrets and any(secret and secret in value for secret in secrets):
        return True
    return bool(is_secret_like_text(value))


def constant_value(param: ParamSpec, secrets: Sequence[str] = ()) -> Any:
    is_sensitive_name, _, scrub = _secret_helpers()
    value: Any = None
    if param.default_value is not None:
        value = param.default_value
    elif param.example_values:
        value = param.example_values[0]
    if value is None:
        return None
    if is_sensitive_name(param.name):
        return None
    if isinstance(value, str):
        if _value_contains_secret(value, secrets):
            return None
        cleaned = scrub(value, secrets)
        if cleaned != value:
            return None
    return value


def default_value_for_param(param: ParamSpec, secrets: Sequence[str] = ()) -> Any:
    if param.default_value is None:
        return None
    is_sensitive_name, _, _ = _secret_helpers()
    if is_sensitive_name(param.name):
        return None
    if _value_contains_secret(param.default_value, secrets):
        return None
    return param.default_value


def effective_tool_name(spec: EndpointSpec, config: ExportConfig) -> str:
    return f"{config.tool_prefix}{spec.tool_name}"


def is_dynamic_signature(spec: EndpointSpec) -> bool:
    if spec.ablation.signature.is_dynamic_signature:
        return True
    return any(param.kind == "dynamic_signature" for param in spec.params)


def graphql_variable_name(name: str) -> str:
    prefix = "variables."
    if name.startswith(prefix):
        return name[len(prefix):]
    return name


def dynamic_signature_details(spec: EndpointSpec) -> str:
    diagnosis = spec.ablation.signature
    parts: list[str] = []
    if diagnosis.reason:
        parts.append(diagnosis.reason)
    if diagnosis.baseline_status is not None or diagnosis.replay_status is not None:
        parts.append(
            f"baseline_status={diagnosis.baseline_status}, replay_status={diagnosis.replay_status}"
        )
    if diagnosis.error_snippet:
        parts.append(f"error={diagnosis.error_snippet}")
    dynamic_headers = [
        param.name
        for param in spec.params
        if param.kind == "dynamic_signature" and param.location in {"header", "query"}
    ]
    if diagnosis.candidate_headers:
        dynamic_headers.extend(name for name in diagnosis.candidate_headers if name not in dynamic_headers)
    if diagnosis.candidate_query_params:
        parts.append("query_params=" + ", ".join(diagnosis.candidate_query_params))
    if dynamic_headers:
        parts.append("headers=" + ", ".join(dynamic_headers))
    if diagnosis.candidate_body_fields:
        parts.append("body_fields=" + ", ".join(diagnosis.candidate_body_fields))
    if not parts:
        return "endpoint rejected static replay; a fresh per-request signature is required"
    return "; ".join(parts)


def engine_for_spec(spec: EndpointSpec, config: ExportConfig) -> str:
    if config.http_engine == "httpx":
        return "httpx"
    if config.http_engine == "curl_cffi":
        return "curl_cffi"
    if spec.ablation.tls.requires_browser_tls:
        return "curl_cffi"
    return "httpx"


def uses_curl(specs: list[EndpointSpec], config: ExportConfig) -> bool:
    return any(engine_for_spec(spec, config) == "curl_cffi" for spec in specs)


def uses_httpx(specs: list[EndpointSpec], config: ExportConfig) -> bool:
    return any(engine_for_spec(spec, config) == "httpx" for spec in specs)


def response_fields_for_spec(spec: EndpointSpec, config: ExportConfig) -> tuple[str, ...]:
    if spec.response_projection:
        return spec.response_projection
    return config.response_fields


def protocol_body_content_type(protocol: str, fallback: str = "") -> str:
    if protocol == "graphql":
        return fallback or "application/json"
    if protocol == "json":
        return fallback or "application/json"
    if protocol == "form":
        return fallback or "application/x-www-form-urlencoded"
    if protocol == "protobuf":
        return fallback or "application/x-protobuf"
    if protocol == "grpc":
        return fallback or "application/grpc+proto"
    if protocol == "grpc-web":
        return fallback or "application/grpc-web+proto"
    if protocol == "grpc-web-text":
        return fallback or "application/grpc-web-text+proto"
    if protocol == "text":
        return fallback or "text/plain; charset=utf-8"
    return fallback


def proto_base_payload(spec: EndpointSpec) -> bytes:
    raw = spec.sample_request_body_raw
    if not raw:
        return b""
    if spec.protocol == "protobuf":
        return _sanitize_proto_payload(spec, raw)
    if spec.protocol in {"grpc", "grpc-web", "grpc-web-text"}:
        from wire2mcp.codecs.grpc import decode_grpc_body

        content_type = protocol_body_content_type(
            spec.protocol, spec.request_content_type
        )
        try:
            frames = decode_grpc_body(raw, content_type)
        except ValueError:
            return b""
        for frame in frames:
            if not frame.is_trailer:
                return _sanitize_proto_payload(spec, frame.payload)
    return b""


def safe_sample_request_body(spec: EndpointSpec) -> bytes:
    raw = spec.sample_request_body_raw
    if not raw:
        return b""
    if spec.protocol == "protobuf":
        return _sanitize_proto_payload(spec, raw)
    if spec.protocol in {"grpc", "grpc-web", "grpc-web-text"}:
        from wire2mcp.codecs.grpc import decode_grpc_body

        content_type = protocol_body_content_type(spec.protocol, spec.request_content_type)
        try:
            frames = decode_grpc_body(raw, content_type)
        except ValueError:
            return b""
        rebuilt = bytearray()
        changed = False
        for frame in frames:
            if frame.is_trailer:
                payload = frame.payload
                flags = frame.flags
            else:
                cleaned = _sanitize_proto_payload(spec, frame.payload)
                if cleaned != frame.payload:
                    changed = True
                payload = cleaned
                flags = frame.flags & ~0x01
            rebuilt.extend(struct.pack("!BI", flags, len(payload)))
            rebuilt.extend(payload)
        if not changed and not _contains_credential_bytes(spec, raw):
            return raw
        encoded = bytes(rebuilt)
        if spec.protocol == "grpc-web-text":
            return base64.b64encode(encoded)
        return encoded
    return _sanitize_non_proto_sample(spec, raw)


def _sanitize_non_proto_sample(spec: EndpointSpec, raw: bytes) -> bytes:
    from wire2mcp.export import redact

    if any(
        param.kind == "credential" and param.location == "body" for param in spec.params
    ):
        return b""
    secrets = spec_secret_literals(spec)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return b"" if secrets or any(param.kind == "credential" for param in spec.params) else raw
    cleaned = text
    for secret in secrets:
        if secret and secret in cleaned:
            cleaned = cleaned.replace(secret, "<redacted>")
    if redact.scan_for_leaked_secrets(cleaned, secrets):
        return b""
    unquoted = re.search(
        r"(?i)(?<![A-Za-z0-9_])(?:password|passwd|passcode|passphrase|pass|pwd|pin|"
        r"client_secret|api[_-]?key|apikey|secret|token|authorization)"
        r"\s*[:=]\s*([^\s&;,\"'`]+)",
        cleaned,
    )
    if unquoted is not None:
        value = unquoted.group(1)
        lowered = value.strip().lower()
        if not (
            lowered in {"replace_me", "redacted", "<redacted>", "<value>", "none", "null"}
            or lowered.startswith(("$", "{", "<", "%", "os.environ", "process.env", "wire2mcp_"))
        ):
            return b""
    return cleaned.encode("utf-8")


def sanitize_path_template(spec: EndpointSpec) -> str:
    _, _, scrub = _secret_helpers()
    return scrub(spec.path_template, spec_secret_literals(spec))


def sanitize_graphql_query(spec: EndpointSpec) -> str:
    _, _, scrub = _secret_helpers()
    return scrub(spec.graphql_query or "", spec_secret_literals(spec))


def has_request_body(spec: EndpointSpec) -> bool:
    if spec.protocol in {"graphql", "form", "protobuf", "grpc", "grpc-web", "grpc-web-text"}:
        return True
    if spec.method.upper() not in {"GET", "HEAD"}:
        return any(param.location == "body" for param in spec.params) or bool(
            spec.sample_request_body_raw
        )
    if any(param.location == "body" for param in spec.params):
        return True
    return bool(spec.sample_request_body_raw) and spec.method.upper() not in {"GET", "HEAD"}


def py_identifier(name: str, used: set[str] | None = None) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        cleaned = cleaned.lower()
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    if cleaned in _PY_KEYWORDS:
        cleaned = f"{cleaned}_"
    if used is not None:
        candidate = cleaned
        suffix = 2
        while candidate in used:
            candidate = f"{cleaned}_{suffix}"
            suffix += 1
        used.add(candidate)
        return candidate
    return cleaned


def ts_property_key(name: str) -> str:
    if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", name) and name not in _TS_RESERVED:
        return name
    return json.dumps(name)


def ts_identifier(name: str, used: set[str] | None = None) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_$]", "_", name)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", name):
        cleaned = cleaned.lower()
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    if cleaned in _TS_RESERVED:
        cleaned = f"{cleaned}_"
    if used is not None:
        candidate = cleaned
        suffix = 2
        while candidate in used:
            candidate = f"{cleaned}_{suffix}"
            suffix += 1
        used.add(candidate)
        return candidate
    return cleaned


def python_type_for_schema(schema: SchemaNode) -> str:
    kind = schema.kind
    if kind == "string":
        base = "str"
    elif kind == "integer":
        base = "int"
    elif kind == "number":
        base = "float"
    elif kind == "boolean":
        base = "bool"
    elif kind == "object":
        base = "dict[str, Any]"
    elif kind == "array":
        if schema.items is not None and schema.items.kind in {
            "string",
            "integer",
            "number",
            "boolean",
        }:
            base = f"list[{python_type_for_schema(schema.items)}]"
        else:
            base = "list[Any]"
    elif kind == "bytes":
        base = "str"
    elif kind == "null":
        base = "None"
    elif kind == "union":
        base = "Any"
    else:
        base = "Any"
    if schema.nullable and base != "Any":
        return f"{base} | None"
    return base


def ts_type_for_schema(schema: SchemaNode) -> str:
    kind = schema.kind
    if kind == "string":
        base = "string"
    elif kind == "integer":
        base = "number | string | bigint"
    elif kind == "number":
        base = "number"
    elif kind == "boolean":
        base = "boolean"
    elif kind == "object":
        base = "Record<string, unknown>"
    elif kind == "array":
        if schema.items is not None and schema.items.kind in {
            "string",
            "integer",
            "number",
            "boolean",
        }:
            base = f"Array<{ts_type_for_schema(schema.items)}>"
        else:
            base = "unknown[]"
    elif kind == "bytes":
        base = "string"
    elif kind == "null":
        base = "null"
    elif kind == "union":
        base = "unknown"
    else:
        base = "unknown"
    if schema.nullable and base != "unknown":
        return f"{base} | null"
    return base


def json_literal(value: Any) -> str:
    """Render a JSON-compatible Python literal (booleans/None lower-case not needed)."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def py_repr(value: Any) -> str:
    if isinstance(value, (bool, int, float, str)) or value is None:
        return repr(value)
    if isinstance(value, dict):
        return "{" + ", ".join(f"{py_repr(k)}: {py_repr(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(py_repr(v) for v in value) + "]"
    return repr(value)


def json_schema_defaults_safe(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        out_list = []
        for item in value:
            safe = json_schema_defaults_safe(item)
            if safe is None and item is not None:
                return None
            out_list.append(safe)
        return out_list
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                return None
            safe = json_schema_defaults_safe(item)
            if safe is None and item is not None:
                return None
            out[key] = safe
        return out
    return None


def build_input_schema(spec: EndpointSpec) -> dict[str, Any]:
    properties: dict[str, Any] = {}
    required: list[str] = []
    secret_values = spec_secret_literals(spec)
    for param in spec.params:
        if param.kind != "variable":
            continue
        schema = param.schema.to_json_schema()
        if param.note:
            existing = schema.get("description")
            schema["description"] = f"{param.note} ({existing})" if existing else param.note
        safe_default = default_value_for_param(param, secret_values)
        default_value = json_schema_defaults_safe(safe_default)
        if default_value is not None and "default" not in schema:
            schema["default"] = default_value
        properties[param.name] = schema
        if param.required:
            required.append(param.name)
    out: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }
    if required:
        out["required"] = required
    return out


def annotations_dict(annotations: ToolAnnotations) -> dict[str, Any]:
    return {
        "readOnlyHint": annotations.read_only_hint,
        "destructiveHint": annotations.destructive_hint,
        "idempotentHint": annotations.idempotent_hint,
        "openWorldHint": annotations.open_world_hint,
    }


def mcp_tool_description(spec: EndpointSpec) -> str:
    description = spec.description.strip()
    if is_dynamic_signature(spec):
        note = (
            "WARNING: this endpoint requires a dynamic request signature; "
            f"{dynamic_signature_details(spec)}. "
            "Configure WIRE2MCP_SIGNER_CMD or a server signer hook."
        )
        description = f"{description} {note}".strip()
    return description


def mcp_tools_list(specs: list[EndpointSpec], config: ExportConfig) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    for spec in specs:
        tools.append(
            {
                "name": effective_tool_name(spec, config),
                "description": mcp_tool_description(spec),
                "inputSchema": build_input_schema(spec),
                "annotations": annotations_dict(spec.annotations),
            }
        )
    return tools


def proto_field_descriptor(schema: SchemaNode | None) -> dict[str, Any] | None:
    if schema is None or schema.wire_field_number is None:
        return None
    desc: dict[str, Any] = {
        "field": schema.wire_field_number,
        "wire_type": schema.wire_type if schema.wire_type is not None else 2,
        "kind": schema.kind,
    }
    if schema.kind == "object" and schema.properties:
        nested: dict[str, Any] = {}
        for prop_name, prop_schema in sorted(schema.properties.items()):
            sub = proto_field_descriptor(prop_schema)
            if sub is not None:
                nested[prop_name] = sub
        desc["fields"] = nested
    if schema.kind == "array" and schema.items is not None:
        desc["item_kind"] = schema.items.kind
        if schema.items.kind == "object" and schema.items.properties:
            nested = {}
            for prop_name, prop_schema in sorted(schema.items.properties.items()):
                sub = proto_field_descriptor(prop_schema)
                if sub is not None:
                    nested[prop_name] = sub
            desc["fields"] = nested
    return desc


def proto_param_descriptors(spec: EndpointSpec) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for param in spec.params:
        if param.location != "body" or param.kind not in {"variable", "constant", "credential"}:
            continue
        desc = proto_field_descriptor(param.schema)
        if desc is not None:
            out[param.name] = desc
    return out


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")
    raise ValueError("truncated varint")


def strip_proto_fields(raw: bytes, skip_numbers: set[int]) -> bytes:
    if not raw or not skip_numbers:
        return raw
    out = bytearray()
    pos = 0
    try:
        while pos < len(raw):
            start = pos
            key, pos = _read_varint(raw, pos)
            field_number = key >> 3
            wire_type = key & 7
            if field_number == 0:
                return raw
            if wire_type == 0:
                _, pos = _read_varint(raw, pos)
            elif wire_type == 1:
                pos += 8
            elif wire_type == 2:
                length, pos = _read_varint(raw, pos)
                pos += length
            elif wire_type == 5:
                pos += 4
            else:
                return raw
            if pos > len(raw):
                return raw
            if field_number not in skip_numbers:
                out.extend(raw[start:pos])
        return bytes(out)
    except (ValueError, IndexError):
        return raw


def proto_credential_field_numbers(spec: EndpointSpec) -> set[int]:
    numbers: set[int] = set()
    for param in spec.params:
        if param.kind != "credential":
            continue
        if param.schema.wire_field_number is not None:
            numbers.add(param.schema.wire_field_number)
    return numbers


def _contains_credential_bytes(spec: EndpointSpec, raw: bytes) -> bool:
    if not raw:
        return False
    for secret in spec_secret_literals(spec):
        encoded = secret.encode("utf-8", errors="replace")
        if len(encoded) >= 4 and encoded in raw:
            return True
    return False


def _sanitize_proto_payload(spec: EndpointSpec, payload: bytes) -> bytes:
    if not payload:
        return b""
    unknown_body_credential = any(
        param.kind == "credential"
        and param.location == "body"
        and param.schema.wire_field_number is None
        for param in spec.params
    )
    if unknown_body_credential:
        return b""
    cleaned = strip_proto_fields(payload, proto_credential_field_numbers(spec))
    if _contains_credential_bytes(spec, cleaned):
        return b""
    try:
        text_view = cleaned.decode("utf-8", errors="ignore")
    except Exception:
        text_view = ""
    if text_view:
        from wire2mcp.export import redact

        if redact.scan_for_leaked_secrets(text_view):
            return b""
    return cleaned


def java_script_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)
