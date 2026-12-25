from __future__ import annotations

import json
import re
import shlex
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote

from wire2mcp.export._common import (
    _sanitize_comment,
    binding_lookup,
    build_credential_bindings,
    constant_value,
    dynamic_signature_details,
    effective_tool_name,
    env_fragment,
    graphql_variable_name,
    has_request_body,
    is_dynamic_signature,
    protocol_body_content_type,
    safe_sample_request_body,
    sanitize_graphql_query,
    sanitize_path_template,
    spec_secret_literals,
)
from wire2mcp.export.redact import (
    is_secret_like_text,
    is_sensitive_param_name,
    scrub_secret_text,
)
from wire2mcp.ir import EndpointSpec, ExportConfig, ParamSpec, SecretBinding

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_DEFAULT_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,64}$")
_PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")


def _first_value(param: ParamSpec) -> Any:
    if param.default_value is not None:
        return param.default_value
    if param.example_values:
        return param.example_values[0]
    return None


Segment = tuple[str, str]

_JSON_STR_HELPER = r'''_w2m_json_str() {
  local s="${1-}"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}'''


def _shell_segments(segments: Sequence[Segment]) -> str:
    """Build one shell word from literal chunks and ${ENV} expansion tokens.

    Literal chunks are always single-quoted so captured text can never execute
    command substitutions or split shell words. Explicit env tokens are
    rendered as double-quoted variable expansions.
    """

    rendered: list[str] = []
    literal_buffer: list[str] = []

    def flush() -> None:
        if literal_buffer:
            text = "".join(literal_buffer)
            literal_buffer.clear()
            if text:
                rendered.append(shlex.quote(text))

    for text, kind in segments:
        if kind in {"env", "json_env"}:
            flush()
            base_name = text.split(":", 1)[0]
            if not _ENV_NAME_RE.match(base_name):
                continue
            if kind == "json_env":
                rendered.append('"$(_w2m_json_str "${' + text + '}")"')
            else:
                rendered.append('"${' + text + '}"')
        else:
            literal_buffer.append(text)
    flush()
    return "".join(rendered) if rendered else "''"


def _literal(text: str) -> Segment:
    return (text, "literal")


def _env(name: str) -> Segment:
    return (name, "env")


def _json_env(name: str) -> Segment:
    return (name, "json_env")


def _constant_segments(
    param: ParamSpec,
    secrets: Sequence[str],
) -> list[Segment] | None:
    value = constant_value(param, secrets)
    if value is None:
        return None
    text = str(value)
    if is_sensitive_param_name(param.name) or is_secret_like_text(text):
        return [_literal("<value>")]
    return [_literal(text)]


def _variable_segments(
    param: ParamSpec,
    *,
    sample_values: bool,
    encode_url: bool,
) -> list[Segment] | None:
    value = _first_value(param)
    if sample_values:
        if value is None:
            return None
        text = str(value)
        return [_literal(quote(text, safe="") if encode_url else text)]
    if is_sensitive_param_name(param.name) or (
        value is not None and is_secret_like_text(str(value))
    ):
        return [_literal("<value>")]
    if value is not None:
        text = str(value)
        if _SAFE_DEFAULT_RE.match(text):
            default_text = quote(text, safe="") if encode_url else text
            env_name = "WIRE2MCP_ARG_" + env_fragment(param.name)
            return [_env(f"{env_name}:-{default_text}")]
        encoded = quote(text, safe="") if encode_url else text
        return [_literal(encoded)]
    return [_literal("<value>")]


def _value_segments(
    param: ParamSpec,
    bindings: Sequence[SecretBinding],
    secrets: Sequence[str],
    *,
    sample_values: bool,
    encode_url: bool = False,
) -> list[Segment] | None:
    if param.kind == "credential":
        env_var = binding_lookup(bindings, param).env_var
        return [_env(env_var)]
    if param.kind == "constant":
        return _constant_segments(param, secrets)
    if param.kind == "variable":
        return _variable_segments(param, sample_values=sample_values, encode_url=encode_url)
    return None


def _credential_header_arg(
    param: ParamSpec,
    bindings: Sequence[SecretBinding],
) -> str:
    binding = binding_lookup(bindings, param)
    prefix = binding.prefix if binding.prefix in {"Bearer ", "Basic "} else ""
    if not prefix:
        sample = _first_value(param)
        if isinstance(sample, str):
            lowered = sample.lower()
            if lowered.startswith("bearer "):
                prefix = "Bearer "
            elif lowered.startswith("basic "):
                prefix = "Basic "
    segments: list[Segment] = [_literal(f"{param.name}: {prefix}"), _env(binding.env_var)]
    return "-H " + _shell_segments(segments)


def _render_header(name: str, value_segments: Sequence[Segment]) -> str:
    segments: list[Segment] = [_literal(name + ": "), *value_segments]
    return "-H " + _shell_segments(segments)


def _set_nested_dict(target: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    cursor = target
    for part in parts[:-1]:
        existing = cursor.get(part)
        if not isinstance(existing, dict):
            existing = {}
            cursor[part] = existing
        cursor = existing
    cursor[parts[-1]] = value


def _request_body_mode(spec: EndpointSpec) -> str | None:
    protocol = spec.protocol
    content_type = (spec.request_content_type or "").lower()
    body_params = [
        param
        for param in spec.params
        if param.location == "body"
        and param.kind in {"constant", "variable", "credential"}
    ]
    if protocol == "graphql" or "graphql" in content_type:
        return "graphql"
    if protocol in {"protobuf", "grpc", "grpc-web", "grpc-web-text"}:
        return "proto"
    if "protobuf" in content_type or "grpc" in content_type:
        return "proto"
    if protocol == "form" or "x-www-form-urlencoded" in content_type:
        return "form"
    if protocol == "json" or "json" in content_type:
        return "json"
    if protocol == "sse":
        return "json" if body_params else None
    if protocol in {"text", "binary"} or content_type.startswith("text/"):
        return "raw"
    if body_params:
        return "json" if (not content_type or "json" in content_type) else "form"
    if spec.sample_request_body_raw:
        return "raw"
    return None


def _skip_optional_variable(param: ParamSpec, *, sample_values: bool) -> bool:
    if not sample_values and param.kind == "variable":
        return not param.required and param.default_value is None
    return False


def _json_body_template(
    spec: EndpointSpec,
    bindings: Sequence[SecretBinding],
    secrets: Sequence[str],
    *,
    sample_values: bool,
) -> list[Segment] | None:
    env_values: dict[str, str] = {}
    marker_index = 0

    def marker_for(value: Any, param: ParamSpec) -> Any:
        nonlocal marker_index
        if param.kind == "credential":
            env_var = binding_lookup(bindings, param).env_var
            marker = f"__WIRE2MCP_ENV_{marker_index}__"
            marker_index += 1
            env_values[marker] = env_var
            return marker
        if param.kind == "constant":
            constant = constant_value(param, secrets)
            return constant
        if param.kind == "variable":
            value = _first_value(param)
            if sample_values:
                return value
            if is_sensitive_param_name(param.name) or (
                value is not None and is_secret_like_text(str(value))
            ):
                return "<value>"
            if (
                isinstance(value, str)
                and _SAFE_DEFAULT_RE.match(value)
                and value
            ):
                marker = f"__WIRE2MCP_ENV_{marker_index}__"
                marker_index += 1
                env_name = "WIRE2MCP_ARG_" + env_fragment(param.name)
                env_values[marker] = f"{env_name}:-{value}"
                return marker
            if value is not None:
                return value
            return "<value>"
        return value

    payload: dict[str, Any]
    if spec.protocol == "graphql":
        variables: dict[str, Any] = {}
        for param in spec.params:
            if param.location != "body" or param.kind not in {"constant", "variable", "credential"}:
                continue
            if (
                param.kind == "variable"
                and not param.required
                and param.default_value is None
                and _first_value(param) is None
            ):
                continue
            if param.kind == "variable" and _skip_optional_variable(
                param, sample_values=sample_values
            ):
                continue
            if param.kind == "variable" and sample_values and _first_value(param) is None:
                continue
            value = marker_for(_first_value(param), param)
            if value is None and param.kind == "constant":
                continue
            name = graphql_variable_name(param.name)
            if "." in name:
                _set_nested_dict(variables, name, value)
            else:
                variables[name] = value
        operation_name = spec.graphql_operation
        payload = {
            "operationName": operation_name,
            "query": sanitize_graphql_query(spec),
            "variables": variables,
        }
    else:
        body: dict[str, Any] = {}
        for param in spec.params:
            if param.location != "body" or param.kind not in {"constant", "variable", "credential"}:
                continue
            if param.kind == "variable" and _skip_optional_variable(
                param, sample_values=sample_values
            ):
                continue
            value = marker_for(_first_value(param), param)
            if value is None and param.kind == "constant":
                continue
            if "." in param.name:
                _set_nested_dict(body, param.name, value)
            else:
                body[param.name] = value
        payload = body
    serialized = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    if not env_values:
        return [_literal(serialized)]
    pattern = re.compile("(" + "|".join(re.escape(marker) for marker in env_values) + ")")
    segments: list[Segment] = []
    for part in pattern.split(serialized):
        if not part:
            continue
        if part in env_values:
            segments.append(_json_env(env_values[part]))
        else:
            segments.append(_literal(part))
    return segments


def _form_body_parts(
    spec: EndpointSpec,
    bindings: Sequence[SecretBinding],
    secrets: Sequence[str],
    *,
    sample_values: bool,
) -> list[list[Segment]]:
    parts: list[list[Segment]] = []
    for param in spec.params:
        if param.location != "body" or param.kind not in {"constant", "variable", "credential"}:
            continue
        if _skip_optional_variable(param, sample_values=sample_values):
            continue
        value_segments = _value_segments(
            param,
            bindings,
            secrets,
            sample_values=sample_values,
        )
        if value_segments is None:
            continue
        parts.append([_literal(param.name + "="), *value_segments])
    return parts


def _header_has_content_type(header_names: set[str]) -> bool:
    return "content-type" in header_names


def generate_curl_command(
    spec: EndpointSpec,
    bindings: Sequence[SecretBinding],
    insecure: bool = False,
    *,
    sample_values: bool = True,
) -> str:
    secrets = spec_secret_literals(spec)
    path_template = sanitize_path_template(spec)
    for param in spec.params:
        if param.location == "path" and param.kind == "constant":
            placeholder = "{" + param.name + "}"
            value = constant_value(param, secrets)
            if value is not None:
                path_template = path_template.replace(
                    placeholder, quote(str(value), safe="")
                )
    if not path_template.startswith("/"):
        path_template = "/" + path_template

    path_segments: list[Segment] = []
    cursor = 0
    for match in _PLACEHOLDER_RE.finditer(path_template):
        if match.start() > cursor:
            path_segments.append(_literal(path_template[cursor : match.start()]))
        placeholder_name = match.group(1)
        param = next((p for p in spec.params if p.name == placeholder_name), None)
        if param is None:
            path_segments.append(_literal(match.group(0)))
        else:
            value_segments = _value_segments(
                param,
                bindings,
                secrets,
                sample_values=sample_values,
                encode_url=True,
            )
            if value_segments is None:
                path_segments.append(_literal("<value>"))
            else:
                path_segments.extend(value_segments)
        cursor = match.end()
    if cursor < len(path_template):
        path_segments.append(_literal(path_template[cursor:]))
    if not path_segments:
        path_segments = [_literal("/")]

    header_args: list[str] = []
    header_names: set[str] = set()
    cookie_parts: list[list[Segment]] = []
    query_parts: list[list[Segment]] = []
    query_credential_args: list[str] = []

    for param in spec.params:
        if param.location == "header":
            if param.kind == "constant":
                value_segments = _constant_segments(param, secrets)
                if value_segments is not None:
                    header_args.append(_render_header(param.name, value_segments))
                    header_names.add(param.name.lower())
            elif param.kind == "credential":
                header_args.append(_credential_header_arg(param, bindings))
                header_names.add(param.name.lower())
            elif param.kind == "variable":
                if _skip_optional_variable(param, sample_values=sample_values):
                    continue
                value_segments = _variable_segments(
                    param, sample_values=sample_values, encode_url=False
                )
                if value_segments is not None:
                    header_args.append(_render_header(param.name, value_segments))
                    header_names.add(param.name.lower())
        elif param.location == "cookie":
            if param.kind == "constant":
                value_segments = _constant_segments(param, secrets)
            elif param.kind == "variable":
                if _skip_optional_variable(param, sample_values=sample_values):
                    continue
                value_segments = _variable_segments(
                    param, sample_values=sample_values, encode_url=False
                )
            elif param.kind == "credential":
                env_var = binding_lookup(bindings, param).env_var
                value_segments = [_env(env_var)]
            else:
                value_segments = None
            if value_segments is not None:
                cookie_parts.append([_literal(param.name + "="), *value_segments])
        elif param.location == "query":
            if param.kind == "constant":
                constant = constant_value(param, secrets)
                if constant is None:
                    continue
                constant_text = str(constant)
                if is_sensitive_param_name(param.name) or is_secret_like_text(constant_text):
                    value_segments = [_literal("<value>")]
                else:
                    value_segments = [_literal(quote(constant_text, safe=""))]
            elif param.kind == "variable":
                if (
                    _first_value(param) is None
                    and not param.required
                    and param.default_value is None
                ):
                    continue
                if _skip_optional_variable(param, sample_values=sample_values):
                    continue
                value_segments = _variable_segments(
                    param, sample_values=sample_values, encode_url=True
                )
            elif param.kind == "credential":
                env_var = binding_lookup(bindings, param).env_var
                query_credential_args.append(
                    "--url-query "
                    + _shell_segments(
                        [_literal(param.name + "="), _env(env_var)]
                    )
                )
                continue
            else:
                value_segments = None
            if value_segments is None:
                continue
            query_parts.append([_literal(param.name + "="), *value_segments])

    if cookie_parts:
        cookie_segments: list[Segment] = []
        for index, part in enumerate(cookie_parts):
            if index:
                cookie_segments.append(_literal("; "))
            cookie_segments.extend(part)
        header_args.append(_render_header("Cookie", cookie_segments))
        header_names.add("cookie")

    url_segments: list[Segment] = [
        _literal(spec.base_url.rstrip("/")),
        *path_segments,
    ]
    if query_parts:
        url_segments.append(_literal("?"))
        for index, part in enumerate(query_parts):
            if index:
                url_segments.append(_literal("&"))
            url_segments.extend(part)
    url_word = _shell_segments(url_segments)

    parts = ["curl", "-sS", "--http2"]
    if insecure:
        parts.append("--insecure")
    parts.extend(["-X", shlex.quote(spec.method.upper()), url_word])
    parts.extend(header_args)
    parts.extend(query_credential_args)

    stdin_prefix = ""
    body_mode = _request_body_mode(spec) if has_request_body(spec) else None
    if body_mode in {"graphql", "json"}:
        body_segments = _json_body_template(
            spec, bindings, secrets, sample_values=sample_values
        )
        content_type = spec.request_content_type or "application/json"
        if not _header_has_content_type(header_names):
            parts.append(_render_header("Content-Type", [_literal(content_type)]))
        if body_segments is not None:
            parts.append("--data " + _shell_segments(body_segments))
    elif body_mode == "form":
        content_type = (
            spec.request_content_type
            or protocol_body_content_type(spec.protocol, spec.request_content_type)
            or "application/x-www-form-urlencoded"
        )
        if not _header_has_content_type(header_names):
            parts.append(_render_header("Content-Type", [_literal(content_type)]))
        for part in _form_body_parts(
            spec, bindings, secrets, sample_values=sample_values
        ):
            parts.append("--data-urlencode " + _shell_segments(part))
    elif body_mode in {"proto", "raw"}:
        content_type = (
            spec.request_content_type
            or protocol_body_content_type(spec.protocol, spec.request_content_type)
        )
        if content_type and not _header_has_content_type(header_names):
            parts.append(_render_header("Content-Type", [_literal(content_type)]))
        raw_body = safe_sample_request_body(spec)
        if raw_body:
            escaped = "".join(f"\\x{byte:02x}" for byte in raw_body)
            stdin_prefix = "printf '%b' " + shlex.quote(escaped) + " | "
            parts.append("--data-binary @-")

    command = " ".join(parts)
    return stdin_prefix + command if stdin_prefix else command


def generate_curl_commands(specs: Sequence[EndpointSpec], config: ExportConfig) -> str:
    spec_list = list(specs)
    per_spec_bindings, bindings = build_credential_bindings(spec_list)
    insecure = not config.verify_ssl
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        *_JSON_STR_HELPER.splitlines(),
        "",
        "# Generated by wire2mcp. Load credentials into the environment first:",
        "#   set -a; source .env.local; set +a",
    ]
    for binding in bindings:
        lines.append(
            f': "${{{binding.env_var}:?missing {binding.env_var}}}"'
        )
    lines.append('_wire2mcp_tool="${1:-}"')
    for spec_index, spec in enumerate(spec_list):
        tool_name = effective_tool_name(spec, config)
        lines.append("")
        lines.append(f"# tool: {_sanitize_comment(tool_name)}")
        safe_path = sanitize_path_template(spec)
        endpoint_comment = _sanitize_comment(
            f"{spec.method.upper()} {spec.base_url.rstrip('/')}{safe_path}"
        )
        lines.append(f"# endpoint: {endpoint_comment}")
        if is_dynamic_signature(spec):
            reason = _sanitize_comment(
                scrub_secret_text(
                    dynamic_signature_details(spec),
                    spec_secret_literals(spec),
                )
            )
            lines.append(
                f"# WARNING: {_sanitize_comment(tool_name)} requires a dynamic request signature: {reason}"
            )
            lines.append(
                "# Refresh the signature headers before running this command (WIRE2MCP_SIGNER_CMD)."
            )
        variable_names: list[str] = [
            param.name
            for param in spec.params
            if param.kind == "variable"
        ]
        missing = [
            name
            for name in variable_names
            if not any(
                param.name == name and param.kind == "variable" and _first_value(param) is not None
                for param in spec.params
            )
        ]
        if missing:
            sanitized_missing = ", ".join(_sanitize_comment(name) for name in missing)
            lines.append(
                "# variable parameters need values before replay: "
                + sanitized_missing
            )
        relevant = list(per_spec_bindings[spec_index].values())
        command = generate_curl_command(
            spec,
            relevant,
            insecure=insecure,
            sample_values=False,
        )
        quoted_tool = shlex.quote(tool_name)
        lines.append(
            f'if [[ -z "$_wire2mcp_tool" || "$_wire2mcp_tool" == {quoted_tool} ]]; then'
        )
        lines.append(
            "  printf '__WIRE2MCP_TOOL_BEGIN__:%s\\n' " + quoted_tool
        )
        lines.append(
            "  "
            + command
            + " --write-out '\\n__WIRE2MCP_STATUS__:%{http_code}\\n'"
        )
        lines.append(
            "  printf '__WIRE2MCP_TOOL_END__:%s\\n' " + quoted_tool
        )
        lines.append("fi")
    return "\n".join(lines) + "\n"
