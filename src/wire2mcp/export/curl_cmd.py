from __future__ import annotations

import json
import shlex
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote, urlencode

from wire2mcp.export._common import (
    binding_lookup,
    build_credential_bindings,
    dynamic_signature_details,
    effective_tool_name,
    graphql_variable_name,
    is_dynamic_signature,
    protocol_body_content_type,
)
from wire2mcp.ir import EndpointSpec, ExportConfig, ParamSpec, SecretBinding


def _first_value(param: ParamSpec) -> Any:
    if param.default_value is not None:
        return param.default_value
    if param.example_values:
        return param.example_values[0]
    return None


def _dq_escape(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    escaped = escaped.replace("`", "\\`")
    return escaped


def _env_expr(env_var: str) -> str:
    return "${" + env_var + "}"


def _header_arg(name: str, value: str) -> str:
    return f'-H {shlex.quote(name + ": " + value)}'


def _credential_header_arg(param: ParamSpec, env_var: str) -> str:
    sample = ""
    if param.example_values:
        sample = str(param.example_values[0])
    elif isinstance(param.default_value, str):
        sample = param.default_value
    prefix = ""
    lowered = sample.lower()
    if lowered.startswith("bearer "):
        prefix = "Bearer "
    elif lowered.startswith("basic "):
        prefix = "Basic "
    prefix_escaped = _dq_escape(prefix)
    name_escaped = _dq_escape(param.name)
    return (
        f'-H "{name_escaped}: {prefix_escaped}'
        f'{_env_expr(env_var)}"'
    )


def _body_json(spec: EndpointSpec) -> str | None:
    if spec.protocol == "graphql":
        variables: dict[str, Any] = {}
        for param in spec.params:
            if param.location != "body" or param.kind not in {"variable", "constant"}:
                continue
            if param.kind == "variable" and not param.required and param.default_value is None:
                continue
            value = _first_value(param)
            if value is not None:
                variables[graphql_variable_name(param.name)] = value
        payload: dict[str, Any] = {
            "operationName": spec.graphql_operation,
            "query": spec.graphql_query or "",
            "variables": variables,
        }
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    if spec.protocol == "json":
        payload = {}
        has_body = False
        for param in spec.params:
            if param.location != "body" or param.kind not in {"variable", "constant"}:
                continue
            value = _first_value(param)
            if value is not None:
                payload[param.name] = value
                has_body = True
        if not has_body:
            return None
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return None


def generate_curl_command(
    spec: EndpointSpec,
    bindings: Sequence[SecretBinding],
    insecure: bool = False,
) -> str:
    path = spec.path_template
    for param in spec.params:
        if param.location != "path":
            continue
        placeholder = "{" + param.name + "}"
        value = _first_value(param)
        if value is not None:
            path = path.replace(placeholder, quote(str(value), safe=""))
    if not path.startswith("/"):
        path = "/" + path
    query_pairs: list[tuple[str, str]] = []
    header_args: list[str] = []
    cookie_parts: list[str] = []
    for param in spec.params:
        if param.location == "query" and param.kind in {"constant", "variable"}:
            if param.kind == "variable" and not param.required and param.default_value is None:
                continue
            value = _first_value(param)
            if value is not None:
                query_pairs.append((param.name, str(value)))
        elif param.location == "header":
            if param.kind == "constant":
                value = _first_value(param)
                if value is not None:
                    header_args.append(_header_arg(param.name, str(value)))
            elif param.kind == "credential":
                env_var = binding_lookup(bindings, param).env_var
                header_args.append(_credential_header_arg(param, env_var))
        elif param.location == "cookie":
            if param.kind == "constant":
                value = _first_value(param)
                if value is not None:
                    cookie_parts.append(f"{param.name}={value}")
            elif param.kind == "credential":
                env_var = binding_lookup(bindings, param).env_var
                cookie_parts.append(f"{param.name}={_env_expr(env_var)}")
    url = spec.base_url.rstrip("/") + path
    if query_pairs:
        url = f"{url}?{urlencode(query_pairs)}"
    stdin_prefix = ""
    parts = ["curl", "-sS", "--http2"]
    if insecure:
        parts.append("--insecure")
    parts.extend(["-X", shlex.quote(spec.method.upper()), shlex.quote(url)])
    parts.extend(header_args)
    if cookie_parts:
        cookie_header = "; ".join(cookie_parts)
        if "${" in cookie_header:
            # Keep environment expansion active inside a double-quoted shell argument.
            escaped = cookie_header.replace("\\", "\\\\").replace('"', '\\"')
            parts.append(f'-H "Cookie: {escaped}"')
        else:
            parts.append(_header_arg("Cookie", cookie_header))
    body_json = _body_json(spec)
    if body_json is not None:
        content_type = protocol_body_content_type(spec.protocol, spec.request_content_type)
        if not any("content-type" in arg.lower() for arg in header_args):
            parts.append(_header_arg("Content-Type", content_type))
        parts.append("--data " + shlex.quote(body_json))
    elif spec.protocol in {"protobuf", "grpc", "grpc-web", "grpc-web-text"}:
        content_type = protocol_body_content_type(spec.protocol, spec.request_content_type)
        if not any("content-type" in arg.lower() for arg in header_args):
            parts.append(_header_arg("Content-Type", content_type))
        raw_body = spec.sample_request_body_raw
        if raw_body:
            escaped = "".join(f"\\x{byte:02x}" for byte in raw_body)
            stdin_prefix = "printf '%b' " + shlex.quote(escaped) + " | "
            parts.append("--data-binary @-")
    elif spec.protocol == "form":
        content_type = protocol_body_content_type(spec.protocol, spec.request_content_type)
        if not any("content-type" in arg.lower() for arg in header_args):
            parts.append(_header_arg("Content-Type", content_type))
        for param in spec.params:
            if param.location != "body" or param.kind not in {"variable", "constant"}:
                continue
            value = _first_value(param)
            if value is not None:
                parts.append(
                    "--data-urlencode " + shlex.quote(f"{param.name}={value}")
                )
    command = " ".join(parts)
    return stdin_prefix + command if stdin_prefix else command


def generate_curl_commands(specs: Sequence[EndpointSpec], config: ExportConfig) -> str:
    spec_list = list(specs)
    per_spec_bindings, bindings = build_credential_bindings(spec_list)
    insecure = not config.verify_ssl
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        "# Generated by wire2mcp. Load credentials into the environment first:",
        "#   set -a; source .env.local; set +a",
    ]
    for binding in bindings:
        lines.append(
            f': "${{{binding.env_var}:?missing {binding.env_var}}}"'
        )
    for spec_index, spec in enumerate(spec_list):
        tool_name = effective_tool_name(spec, config)
        lines.append("")
        lines.append(f"# tool: {tool_name}")
        lines.append(f"# endpoint: {spec.method.upper()} {spec.base_url.rstrip('/')}{spec.path_template}")
        if is_dynamic_signature(spec):
            reason = dynamic_signature_details(spec).replace("\n", " ").replace("\r", " ")
            lines.append(
                f"# WARNING: {tool_name} requires a dynamic request signature: {reason}"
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
            lines.append("# variable parameters need values before replay: " + ", ".join(missing))
        relevant = list(per_spec_bindings[spec_index].values())
        lines.append(generate_curl_command(spec, relevant, insecure=insecure))
    return "\n".join(lines) + "\n"
