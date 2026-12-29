from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import replace
from typing import Any

from wire2mcp.analysis.schema import infer_schema_from_values
from wire2mcp.ir import (
    AblationReport,
    CanonicalFlow,
    EndpointCluster,
    ParamKind,
    ParamSpec,
    SchemaNode,
    ToolAnnotations,
    WireField,
)

_CREDENTIAL_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-rpc-token",
    "x-access-token",
    "x-session-token",
    "x-auth-token",
    "x-refresh-token",
}
_NON_SECRET_HEADER_NAMES = {
    "content-type",
    "accept",
    "accept-encoding",
    "accept-language",
    "content-encoding",
    "content-length",
    "host",
    "user-agent",
    "referer",
    "origin",
    "cache-control",
    "connection",
}
_TOKEN_PREFIXES = (
    "tok_",
    "bearer ",
    "basic ",
    "rpc_sec_",
    "w2m_",
    "sk_live_",
    "sk_test_",
    "sk_",
    "pk_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "akia",
    "eyj",
    "glpat-",
    "npm_",
)
_ENV_ZONE_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+){1,4}$")
_TOKEN_CHARS_RE = re.compile(r"^[A-Za-z0-9._~+=\-%/:]+$")
_SIGNATURE_TERMS = ("signature", "timestamp", "nonce", "hmac")
_SENSITIVE_NAME_TOKENS = {
    "token",
    "secret",
    "password",
    "passwd",
    "pass",
    "pwd",
    "pin",
    "passcode",
    "passphrase",
    "apikey",
    "auth",
    "authorization",
    "session",
    "sessionid",
    "credential",
    "credentials",
    "jwt",
    "bearer",
    "cookie",
    "sess",
    "sid",
}
_SENSITIVE_KEY_NAMES = {
    "x-app-key",
    "x-api-key",
    "api-key",
    "api_key",
    "apikey",
}
_NON_SECRET_KEY_QUALIFIERS = {
    "client",
    "idempotency",
    "public",
    "cache",
    "partition",
    "sort",
    "map",
    "primary",
    "foreign",
    "dedup",
    "dedupe",
    "routing",
    "group",
    "id",
}


def _unique_values(values: list[Any], limit: int = 5) -> tuple[Any, ...]:
    out: list[Any] = []
    for value in values:
        if value not in out:
            out.append(value)
        if len(out) >= limit:
            break
    return tuple(out)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def _name_tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [token for token in re.split(r"[^a-z0-9]+", spaced.lower()) if token]


def _is_key_like_name(name: str) -> bool:
    tokens = _name_tokens(name)
    if not tokens or tokens[-1] != "key":
        return False
    return not (set(tokens) & _NON_SECRET_KEY_QUALIFIERS)


def _is_sensitive_name(name: str) -> bool:
    lower = name.lower()
    tokens = _name_tokens(name)
    if not tokens:
        return False
    if lower in _SENSITIVE_KEY_NAMES:
        return True
    if lower in {"sessionid", "apikey", "passwd", "passphrase"}:
        return True
    if any(token in _SENSITIVE_NAME_TOKENS for token in tokens):
        return True
    return lower.endswith(("-api-key", "_api_key", "-apikey"))


def _looks_like_key_value(value: str) -> bool:
    stripped = value.strip()
    if len(stripped) < 6:
        return False
    if not _TOKEN_CHARS_RE.fullmatch(stripped):
        return False
    if _ENV_ZONE_RE.fullmatch(stripped.lower()):
        return False
    if not any(char.isalpha() for char in stripped):
        return False
    if not any(char.isdigit() for char in stripped):
        return False
    return _shannon_entropy(stripped) >= 2.5


def _looks_like_credential_value(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    lower = stripped.lower()
    if any(lower.startswith(prefix) for prefix in _TOKEN_PREFIXES):
        return True
    if len(stripped) < 16:
        return False
    if not _TOKEN_CHARS_RE.fullmatch(stripped):
        return False
    if _ENV_ZONE_RE.fullmatch(lower):
        return False
    return _shannon_entropy(stripped) >= 3.3


def _is_credential_param(name: str, values: list[Any]) -> bool:
    if _is_sensitive_name(name):
        return True
    string_values = [value for value in values if isinstance(value, str)]
    if any(_looks_like_credential_value(value) for value in string_values):
        return True
    if _is_key_like_name(name):
        return any(_looks_like_key_value(value) for value in string_values)
    return False


def _is_credential_header(name: str, values: list[str]) -> bool:
    lower = name.lower()
    if lower in _NON_SECRET_HEADER_NAMES:
        return False
    if lower in _CREDENTIAL_HEADER_NAMES:
        return True
    return _is_credential_param(lower, values)


def _is_credential_cookie(name: str, values: list[str]) -> bool:
    if _is_credential_param(name, values):
        return True
    for value in values:
        stripped = value.strip()
        if (
            len(stripped) >= 16
            and not _ENV_ZONE_RE.fullmatch(stripped.lower())
            and _shannon_entropy(stripped) >= 3.4
        ):
            return True
    return False


def _is_signature_name(name: str) -> bool:
    lower = name.lower()
    return any(term in lower for term in _SIGNATURE_TERMS) or lower in {
        "sign",
        "sig",
        "x-sign",
    }


def _env_var_name(name: str) -> str:
    sanitized = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper()
    return f"WIRE2MCP_{sanitized}"


def _header_values(flows: tuple[CanonicalFlow, ...], name: str) -> list[str]:
    target = name.lower()
    values: list[str] = []
    for flow in flows:
        for key, value in flow.request.headers:
            if key.lower() == target:
                values.append(value)
    return values


def _cookie_values(flows: tuple[CanonicalFlow, ...], name: str) -> list[str]:
    values: list[str] = []
    for flow in flows:
        for key, value in flow.request.cookies:
            if key == name:
                values.append(value)
    return values


def _query_values(flows: tuple[CanonicalFlow, ...], name: str) -> list[str]:
    values: list[str] = []
    for flow in flows:
        for key, value in flow.request.query:
            if key == name:
                values.append(value)
    return values


def _union_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _path_params(cluster: EndpointCluster) -> list[ParamSpec]:
    if not cluster.path_param_names:
        return []
    template_segments = cluster.normalized_path.strip("/").split("/")
    values_by_name: dict[str, list[str]] = {name: [] for name in cluster.path_param_names}
    for flow in cluster.flows:
        actual_segments = flow.request.path.strip("/").split("/")
        if len(actual_segments) != len(template_segments):
            continue
        for template, actual in zip(template_segments, actual_segments, strict=True):
            if template.startswith("{") and template.endswith("}"):
                name = template[1:-1]
                if name in values_by_name:
                    values_by_name[name].append(actual)
    params: list[ParamSpec] = []
    for name in cluster.path_param_names:
        values = values_by_name.get(name, [])
        kind: ParamKind = (
            "credential" if _is_credential_param(name, values) else "variable"
        )
        params.append(
            ParamSpec(
                name=name,
                location="path",
                kind=kind,
                required=True,
                schema=infer_schema_from_values(values),
                env_var=_env_var_name(name) if kind == "credential" else None,
                example_values=_unique_values(values),
            )
        )
    return params


def _query_params(
    cluster: EndpointCluster, ablation: AblationReport
) -> list[ParamSpec]:
    flows = cluster.flows
    kept = set(ablation.kept_atoms)
    keys = _union_preserve([key for flow in flows for key, _ in flow.request.query])
    signature_query = set(ablation.signature.candidate_query_params)
    params: list[ParamSpec] = []
    for key in keys:
        if key not in kept:
            continue
        values = _query_values(flows, key)
        present_all = all(any(k == key for k, _ in flow.request.query) for flow in flows)
        kind: ParamKind = "variable"
        if ablation.signature.is_dynamic_signature and key in signature_query:
            kind = "dynamic_signature"
        elif _is_credential_param(key, values):
            kind = "credential"
        params.append(
            ParamSpec(
                name=key,
                location="query",
                kind=kind,
                required=present_all,
                schema=infer_schema_from_values(values),
                env_var=_env_var_name(key) if kind == "credential" else None,
                example_values=_unique_values(values),
                note=(
                    f"dynamic signature input ({ablation.signature.reason})"
                    if kind == "dynamic_signature"
                    else None
                ),
            )
        )
    return params


def _header_params(
    cluster: EndpointCluster, ablation: AblationReport
) -> list[ParamSpec]:
    flows = cluster.flows
    kept = set(ablation.kept_atoms)
    names = _union_preserve(
        [
            key.lower()
            for flow in flows
            for key, _ in flow.request.headers
            if key.lower() != "cookie" and not key.startswith(":")
        ]
    )
    signature_headers = set(ablation.signature.candidate_headers)
    params: list[ParamSpec] = []
    for name in names:
        if name not in kept:
            continue
        values = _header_values(flows, name)
        kind: ParamKind
        if ablation.signature.is_dynamic_signature and (
            name in signature_headers or _is_signature_name(name)
        ):
            kind = "dynamic_signature"
        elif _is_credential_header(name, values):
            kind = "credential"
        elif len(set(values)) > 1:
            kind = "variable"
        else:
            kind = "constant"
        params.append(
            ParamSpec(
                name=name,
                location="header",
                kind=kind,
                required=True,
                schema=infer_schema_from_values(values),
                default_value=values[0] if kind == "constant" and values else None,
                env_var=_env_var_name(name) if kind == "credential" else None,
                example_values=_unique_values(values),
                note=(
                    f"dynamic signature input ({ablation.signature.reason})"
                    if kind == "dynamic_signature"
                    else None
                ),
            )
        )
    return params


def _cookie_params(
    cluster: EndpointCluster, ablation: AblationReport
) -> list[ParamSpec]:
    flows = cluster.flows
    kept = set(ablation.kept_atoms)
    from_curl = any(flow.source == "curl" for flow in flows)
    names = _union_preserve([key for flow in flows for key, _ in flow.request.cookies])
    params: list[ParamSpec] = []
    for name in names:
        if name not in kept:
            continue
        values = _cookie_values(flows, name)
        kind: ParamKind
        if ablation.signature.is_dynamic_signature and _is_signature_name(name):
            kind = "dynamic_signature"
        elif from_curl or _is_credential_cookie(name, values):
            kind = "credential"
        elif len(set(values)) > 1:
            kind = "variable"
        else:
            kind = "constant"
        params.append(
            ParamSpec(
                name=name,
                location="cookie",
                kind=kind,
                required=True,
                schema=infer_schema_from_values(values),
                default_value=values[0] if kind == "constant" and values else None,
                env_var=_env_var_name(name) if kind == "credential" else None,
                example_values=_unique_values(values),
            )
        )
    return params


def _json_body_params(
    cluster: EndpointCluster, ablation: AblationReport
) -> list[ParamSpec]:
    flows = [
        flow
        for flow in cluster.flows
        if flow.request.body.protocol == "json"
        and isinstance(flow.request.body.json_value, dict)
    ]
    if not flows:
        return []
    keys = _union_preserve(
        [str(key) for flow in flows for key in flow.request.body.json_value]
    )
    signature_fields = set(ablation.signature.candidate_body_fields)
    params: list[ParamSpec] = []
    for key in keys:
        values = [
            flow.request.body.json_value[key]
            for flow in flows
            if key in flow.request.body.json_value
        ]
        present_all = all(key in flow.request.body.json_value for flow in flows)
        kind: ParamKind = "variable"
        if ablation.signature.is_dynamic_signature and key in signature_fields:
            kind = "dynamic_signature"
        elif _is_credential_param(key, values):
            kind = "credential"
        params.append(
            ParamSpec(
                name=key,
                location="body",
                kind=kind,
                required=present_all,
                schema=infer_schema_from_values(values),
                env_var=_env_var_name(key) if kind == "credential" else None,
                example_values=_unique_values(values),
                note=(
                    f"dynamic signature input ({ablation.signature.reason})"
                    if kind == "dynamic_signature"
                    else None
                ),
            )
        )
    return params


def _form_body_params(
    cluster: EndpointCluster, ablation: AblationReport
) -> list[ParamSpec]:
    flows = [flow for flow in cluster.flows if flow.request.body.protocol == "form"]
    if not flows:
        return []
    dicts = [dict(flow.request.body.form_fields) for flow in flows]
    keys = _union_preserve([key for item in dicts for key in item])
    signature_fields = set(ablation.signature.candidate_body_fields)
    params: list[ParamSpec] = []
    for key in keys:
        values = [item[key] for item in dicts if key in item]
        present_all = all(key in item for item in dicts)
        kind: ParamKind = "variable"
        if ablation.signature.is_dynamic_signature and key in signature_fields:
            kind = "dynamic_signature"
        elif _is_credential_param(key, values):
            kind = "credential"
        params.append(
            ParamSpec(
                name=key,
                location="body",
                kind=kind,
                required=present_all,
                schema=infer_schema_from_values(values),
                env_var=_env_var_name(key) if kind == "credential" else None,
                example_values=_unique_values(values),
                note=(
                    f"dynamic signature input ({ablation.signature.reason})"
                    if kind == "dynamic_signature"
                    else None
                ),
            )
        )
    return params


def _graphql_body_params(
    cluster: EndpointCluster, ablation: AblationReport
) -> list[ParamSpec]:
    flows = [
        flow for flow in cluster.flows if flow.request.body.graphql is not None
    ]
    if not flows:
        return []
    keys = _union_preserve(
        [
            str(key)
            for flow in flows
            if flow.request.body.graphql is not None
            for key in flow.request.body.graphql.variables
        ]
    )
    signature_fields = set(ablation.signature.candidate_body_fields)
    params: list[ParamSpec] = []
    for key in keys:
        values = [
            flow.request.body.graphql.variables[key]
            for flow in flows
            if flow.request.body.graphql is not None
            and key in flow.request.body.graphql.variables
        ]
        present_all = all(
            flow.request.body.graphql is not None
            and key in flow.request.body.graphql.variables
            for flow in flows
        )
        full_name = f"variables.{key}"
        kind: ParamKind = "variable"
        if ablation.signature.is_dynamic_signature and full_name in signature_fields:
            kind = "dynamic_signature"
        elif _is_credential_param(key, values):
            kind = "credential"
        params.append(
            ParamSpec(
                name=full_name,
                location="body",
                kind=kind,
                required=present_all,
                schema=infer_schema_from_values(values),
                env_var=_env_var_name(full_name) if kind == "credential" else None,
                example_values=_unique_values(values),
                note=(
                    f"dynamic signature input ({ablation.signature.reason})"
                    if kind == "dynamic_signature"
                    else None
                ),
            )
        )
    return params


def _pb_is_scalar(field: WireField) -> bool:
    if field.wire_type in (0, 1, 5):
        return True
    if field.wire_type == 2:
        text = field.interpretations.get("string")
        return isinstance(text, str) and text.isprintable()
    return False


def _pb_scalar_value(field: WireField) -> Any:
    if field.wire_type == 0:
        return int(field.raw_value)
    if field.wire_type == 1:
        double_value = field.interpretations.get("double")
        if (
            isinstance(double_value, float)
            and math.isfinite(double_value)
            and (double_value == 0.0 or 1e-12 <= abs(double_value) < 1e12)
        ):
            return double_value
        return int(field.raw_value)
    if field.wire_type == 5:
        float_value = field.interpretations.get("float")
        if (
            isinstance(float_value, float)
            and math.isfinite(float_value)
            and (float_value == 0.0 or 1e-12 <= abs(float_value) < 1e12)
        ):
            return float_value
        return int(field.raw_value)
    if field.wire_type == 2:
        text = field.interpretations.get("string")
        if isinstance(text, str):
            return text
    return None


def _protobuf_body_params(
    cluster: EndpointCluster, ablation: AblationReport
) -> list[ParamSpec]:
    samples: list[tuple[WireField, ...]] = []
    for flow in cluster.flows:
        body = flow.request.body
        if body.protocol == "protobuf" and body.protobuf_fields:
            samples.append(tuple(body.protobuf_fields))
        elif body.protocol in ("grpc", "grpc-web", "grpc-web-text") and body.grpc_frames:
            data_frames = [frame for frame in body.grpc_frames if not frame.is_trailer]
            if data_frames and data_frames[0].protobuf_fields:
                samples.append(tuple(data_frames[0].protobuf_fields))
    if not samples:
        return []
    numbers = _union_preserve(
        [str(field.field_number) for sample in samples for field in sample]
    )
    params: list[ParamSpec] = []
    for number_text in numbers:
        number = int(number_text)
        per_sample = [
            [field for field in sample if field.field_number == number]
            for sample in samples
        ]
        all_occurrences = [field for occurrences in per_sample for field in occurrences]
        if not all_occurrences:
            continue
        if not all(_pb_is_scalar(field) for field in all_occurrences):
            continue
        repeated = any(len(occurrences) > 1 for occurrences in per_sample)
        first = all_occurrences[0]
        notes = tuple(sorted(str(key) for key in first.interpretations))
        present_all = all(bool(occurrences) for occurrences in per_sample)
        name = f"field_{number}"
        default_value: Any = None
        if repeated:
            values = [_pb_scalar_value(field) for field in all_occurrences]
            values = [value for value in values if value is not None]
            item_schema = infer_schema_from_values(values)
            schema = SchemaNode(
                kind="array",
                items=item_schema,
                wire_field_number=number,
                wire_type=first.wire_type,
                ambiguity_notes=notes + (("repeated",) if "repeated" not in notes else ()),
            )
            default_value = values
            example_values: tuple[Any, ...] = (values,)
        else:
            values = [
                _pb_scalar_value(occurrences[0])
                for occurrences in per_sample
                if occurrences
            ]
            values = [value for value in values if value is not None]
            schema = infer_schema_from_values(values)
            schema = replace(
                schema,
                wire_field_number=number,
                wire_type=first.wire_type,
                ambiguity_notes=notes,
            )
            example_values = _unique_values(values)
        kind: ParamKind = (
            "credential" if _is_credential_param(name, values) else "variable"
        )
        params.append(
            ParamSpec(
                name=name,
                location="body",
                kind=kind,
                required=present_all,
                schema=schema,
                default_value=default_value,
                env_var=_env_var_name(name) if kind == "credential" else None,
                example_values=example_values,
                note=f"protobuf wire field {number}",
            )
        )
    return params


def classify_cluster_params(
    cluster: EndpointCluster, ablation: AblationReport
) -> tuple[ParamSpec, ...]:
    """Classify all endpoint inputs into credential/constant/variable/dynamic_signature."""

    params: list[ParamSpec] = []
    params.extend(_path_params(cluster))
    params.extend(_query_params(cluster, ablation))
    params.extend(_header_params(cluster, ablation))
    params.extend(_cookie_params(cluster, ablation))

    protocol = cluster.protocol
    if protocol == "graphql":
        params.extend(_graphql_body_params(cluster, ablation))
    elif protocol == "form":
        params.extend(_form_body_params(cluster, ablation))
    elif protocol in ("protobuf", "grpc", "grpc-web", "grpc-web-text"):
        params.extend(_protobuf_body_params(cluster, ablation))
    else:
        params.extend(_json_body_params(cluster, ablation))
    return tuple(params)


def infer_tool_annotations(cluster: EndpointCluster) -> ToolAnnotations:
    """Infer MCP read-only/destructive/idempotent hints from HTTP method and GraphQL op."""

    method = cluster.method.upper()
    op_type = cluster.graphql_op_type if cluster.protocol == "graphql" else None

    if method in {"GET", "HEAD"} or op_type == "query":
        return ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
        )
    if method == "DELETE":
        return ToolAnnotations(
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=True,
        )
    if method == "PUT":
        return ToolAnnotations(
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=True,
        )
    haystack = f"{cluster.normalized_path} {cluster.graphql_operation or ''}".lower()
    destructive = any(
        token in haystack
        for token in ("transfer", "delete", "remove", "destroy", "cancel")
    )
    return ToolAnnotations(
        read_only_hint=False,
        destructive_hint=destructive,
        idempotent_hint=False,
    )


__all__ = ["classify_cluster_params", "infer_tool_annotations"]
