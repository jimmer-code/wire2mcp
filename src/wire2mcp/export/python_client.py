from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Literal

from wire2mcp.export._common import (
    _sanitize_comment,
    build_credential_bindings,
    constant_value,
    credential_env_var,
    default_value_for_param,
    dynamic_signature_details,
    effective_tool_name,
    engine_for_spec,
    graphql_variable_name,
    has_request_body,
    is_dynamic_signature,
    mcp_tools_list,
    proto_base_payload,
    proto_param_descriptors,
    protocol_body_content_type,
    py_identifier,
    py_repr,
    python_type_for_schema,
    response_fields_for_spec,
    safe_sample_request_body,
    sanitize_graphql_query,
    sanitize_path_template,
    spec_secret_literals,
)
from wire2mcp.ir import (
    EndpointSpec,
    ExportConfig,
    ParamSpec,
    SecretBinding,
)

_CLIENT_HELPER_NAMES = {
    "_base_url",
    "_to_query_value",
    "_send",
    "_check_status",
    "_decode_json_or_text",
    "_parse_sse",
    "_decode_proto",
    "_decode_grpc_frames",
    "_project_response",
    "_apply_signer",
    "_encode_proto_fields",
    "_encode_proto_scalar",
    "_encode_varint",
    "_strip_pb_fields",
    "_merge_proto_fields",
    "_set_nested",
    "_path",
    "_query",
    "_headers",
    "_cookies",
    "_url",
    "_encoded",
    "_body",
    "_variables",
    "_payload",
    "_signed",
    "_status",
    "_response_headers",
    "_response_body",
    "_result",
    "_text",
    "_form",
    "_fields",
    "_frame",
    "_frame_data",
    "_decoded",
    "_method",
    "_trailers",
    "_raw",
    "_attempt",
    "_reload_env_file",
    "_should_refresh_auth",
    "_run_auth_refresh",
    "signer",
}


def _binding_env(
    spec_bindings: dict[tuple[str, str], SecretBinding], param: ParamSpec
) -> str:
    binding = spec_bindings.get((param.location, param.name))
    if binding is not None:
        return binding.env_var
    return credential_env_var(param)


def _py_bytes_literal(data: bytes) -> str:
    if not data:
        return 'b""'
    return "bytes((" + ", ".join(f"0x{byte:02x}" for byte in data) + ",))"


def _py_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _py_tuple(values: Sequence[str]) -> str:
    return repr(tuple(values))


def _iso_response_body_literal(data: bytes) -> str:
    return _py_bytes_literal(data)


def _param_py_names(spec: EndpointSpec) -> dict[str, str]:
    used = set(_CLIENT_HELPER_NAMES)
    if is_dynamic_signature(spec):
        used.add("signer")
    mapping: dict[str, str] = {}
    for param in spec.params:
        if param.kind != "variable":
            continue
        mapping[param.name] = py_identifier(param.name, used)
    return mapping


def _dynamic_signer_active(config: ExportConfig) -> bool:
    return bool(config.signer_hook)


def _render_imports(
    specs: Sequence[EndpointSpec],
    config: ExportConfig,
    mode: Literal["client", "mcp"],
    features: dict[str, bool],
) -> list[str]:
    lines: list[str] = ["from __future__ import annotations", ""]
    straight: list[str] = ["json", "os", "sys"]
    if mode == "client":
        straight.append("argparse")
    if features["base64"]:
        straight.append("base64")
    if features["gzip"]:
        straight.append("gzip")
    if features["auth_refresh"]:
        straight.append("re")
    if features["signer"] or features["auth_refresh"]:
        straight.extend(["shlex", "subprocess"])
    if features["struct"]:
        straight.append("struct")
    for module in sorted(straight):
        lines.append(f"import {module}")
    from_imports: list[str] = []
    abc_names = ["Callable", "Mapping"]
    if features["projection"]:
        abc_names.append("Sequence")
    from_imports.append(f"from collections.abc import {', '.join(sorted(abc_names))}")
    if features["signer"]:
        from_imports.append("from dataclasses import dataclass")
    from_imports.append("from typing import Any")
    url_names: list[str] = []
    if features["quote"]:
        url_names.append("quote")
    if features["urlencode"]:
        url_names.append("urlencode")
    if url_names:
        from_imports.append(f"from urllib.parse import {', '.join(sorted(url_names))}")
    lines.extend(from_imports)
    third_party: list[str] = []
    if features["httpx"]:
        third_party.append("import httpx")
    if features["curl"]:
        third_party.append("from curl_cffi import requests as curl_requests")
    if third_party:
        lines.append("")
        lines.extend(third_party)
    return lines


def _render_docstring(
    bindings: Sequence[SecretBinding],
    mode: Literal["client", "mcp"],
) -> list[str]:
    title = "client" if mode == "client" else "MCP stdio server"
    lines = [
        '"""Generated wire2mcp Python ' + title + ".",
        "",
        "Credentials are read from environment variables only:",
    ]
    for binding in bindings:
        prefix_note = ""
        if binding.prefix:
            prefix_note = (
                f", client adds prefix {_sanitize_comment(binding.prefix.strip())}"
            )
        lines.append(
            f"  - {_sanitize_comment(binding.env_var)} "
            f"({_sanitize_comment(binding.location)} "
            f"{_sanitize_comment(binding.name)}{prefix_note})"
        )
    if not bindings:
        lines.append("  (no credential environment variables required)")
    lines.append('"""')
    return lines

def _render_preamble(
    specs: Sequence[EndpointSpec],
    config: ExportConfig,
    mode: Literal["client", "mcp"],
    features: dict[str, bool],
    bindings: Sequence[SecretBinding],
) -> list[str]:
    dependencies: list[str] = []
    if features["httpx"]:
        if mode == "mcp":
            dependencies.append('"httpx[http2,socks]>=0.28.0"')
        else:
            dependencies.append('"httpx[http2]>=0.28.0"')
    if features["curl"]:
        dependencies.append('"curl-cffi>=0.10.0"')
    lines = ["#!/usr/bin/env -S uv run --script", "# /// script", '# requires-python = ">=3.12"']
    if dependencies:
        lines.append("# dependencies = [")
        for dep in dependencies:
            lines.append(f"#     {dep},")
        lines.append("# ]")
    else:
        lines.append("# dependencies = []")
    lines.append("# ///")
    lines.extend(_render_docstring(bindings, mode))
    lines.append("")
    lines.extend(_render_imports(specs, config, mode, features))
    lines.append("")
    warning_lines: list[str] = []
    for spec in specs:
        if is_dynamic_signature(spec):
            tool_name = effective_tool_name(spec, config)
            reason = _sanitize_comment(dynamic_signature_details(spec))
            warning_lines.append(
                f"# WARNING: {_sanitize_comment(tool_name)} requires a dynamic request signature; {reason}."
            )
            warning_lines.append(
                "# Configure a SignerHook or the WIRE2MCP_SIGNER_CMD external signer command."
            )
    if warning_lines:
        lines.extend(warning_lines)
        lines.append("")
    default_verify = "True" if config.verify_ssl else "False"
    if mode == "mcp":
        if config.verify_ssl:
            lines.append(
                '_VERIFY_SSL = True and os.environ.get("WIRE2MCP_INSECURE") != "1"'
            )
        else:
            lines.append("_VERIFY_SSL = False")
    else:
        lines.append(f"_VERIFY_SSL = {default_verify}")
    lines.append("")
    lines.extend(_render_common_helpers(features))
    return lines


def _render_common_helpers(features: dict[str, bool]) -> list[str]:
    lines: list[str] = []
    lines.extend(
        [
            "def _base_url(fallback: str) -> str:",
            '    override = os.environ.get("WIRE2MCP_BASE_URL")',
            "    value = override if override else fallback",
            '    return value.rstrip("/")',
            "",
            "def _to_query_value(value: Any) -> str:",
            "    if isinstance(value, bool):",
            '        return "true" if value else "false"',
            "    if isinstance(value, (dict, list)):",
            '        return json.dumps(value, separators=(",", ":"), ensure_ascii=False)',
            "    return str(value)",
            "",
        ]
    )
    if features["auth_refresh"]:
        lines.extend(
            [
                '_ENV_FILE_STATE: dict[str, Any] = {"path": "", "mtime_ns": -1}',
                "",
                "def _parse_env_line(raw_line: str) -> tuple[str, str] | None:",
                "    line = raw_line.strip()",
                '    if not line or line.startswith("#"):',
                "        return None",
                '    if line.startswith("export "):',
                "        line = line[7:].strip()",
                '    if "=" not in line:',
                "        return None",
                '    key, value = line.split("=", 1)',
                "    key = key.strip()",
                "    value = value.strip()",
                "    if not key:",
                "        return None",
                "    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'\"', \"'\"}:",
                "        quote_char = value[0]",
                "        inner = value[1:-1]",
                "        if quote_char == '\"':",
                '            inner = inner.replace("\\\\n", "\\n").replace("\\\\r", "\\r").replace(\'\\\\"\', \'"\').replace("\\\\\\\\", "\\\\")',
                "        else:",
                "            inner = inner.replace(\"'\\\\''\", \"'\")",
                "        value = inner",
                "    return key, value",
                "",
                "def _reload_env_file(force: bool = False) -> None:",
                '    env_path = os.environ.get("WIRE2MCP_ENV_FILE", "").strip()',
                "    if not env_path or not os.path.isfile(env_path):",
                "        return",
                "    try:",
                "        mtime_ns = os.stat(env_path).st_mtime_ns",
                "    except OSError:",
                "        return",
                "    if (",
                "        not force",
                '        and _ENV_FILE_STATE["path"] == env_path',
                '        and _ENV_FILE_STATE["mtime_ns"] == mtime_ns',
                "    ):",
                "        return",
                '    with open(env_path, encoding="utf-8") as handle:',
                "        for raw_line in handle:",
                "            parsed = _parse_env_line(raw_line)",
                "            if parsed is not None:",
                "                os.environ[parsed[0]] = parsed[1]",
                '    _ENV_FILE_STATE["path"] = env_path',
                '    _ENV_FILE_STATE["mtime_ns"] = mtime_ns',
                "",
                "def _should_refresh_auth(",
                "    status: int, headers: dict[str, str], body: bytes = b\"\"",
                ") -> bool:",
                "    if status in (401, 403):",
                "        return True",
                "    if 300 <= status < 400:",
                '        location = headers.get("location", "").lower()',
                '        if any(tok in location for tok in ("login", "passport", "signin", "auth")):',
                "            return True",
                '    pattern = os.environ.get("WIRE2MCP_AUTH_FAILURE_REGEX", "").strip()',
                "    if pattern and body:",
                "        try:",
                '            return re.search(pattern, body.decode("utf-8", errors="replace")) is not None',
                "        except re.error:",
                "            return False",
                "    return False",
                "",
                "def _run_auth_refresh(",
                "    tool_name: str,",
                "    status: int,",
                "    url: str,",
                "    headers: dict[str, str],",
                ") -> bool:",
                '    command = os.environ.get("WIRE2MCP_AUTH_REFRESH_CMD", "").strip()',
                "    if not command:",
                "        return False",
                "    parts = shlex.split(command)",
                "    if not parts:",
                "        return False",
                "    payload = {",
                '        "tool": tool_name,',
                '        "status": status,',
                '        "url": url,',
                '        "location": headers.get("location", ""),',
                '        "env_file": os.environ.get("WIRE2MCP_ENV_FILE", ""),',
                "    }",
                "    completed = subprocess.run(",
                "        parts,",
                "        input=json.dumps(payload),",
                "        capture_output=True,",
                "        text=True,",
                "        check=False,",
                "    )",
                "    if completed.returncode != 0:",
                "        return False",
                "    stdout = (completed.stdout or \"\").strip()",
                "    if stdout:",
                "        try:",
                "            result = json.loads(stdout)",
                "        except ValueError:",
                "            result = None",
                '        if isinstance(result, dict) and isinstance(result.get("env"), dict):',
                '            for key, value in result["env"].items():',
                "                os.environ[str(key)] = str(value)",
                "    _reload_env_file(force=True)",
                "    return True",
                "",
            ]
        )
    if features["set_nested"]:
        lines.extend(
            [
                "def _set_nested(target: dict[str, Any], path: str, value: Any) -> None:",
                '    parts = path.split(".")',
                "    cursor = target",
                "    for part in parts[:-1]:",
                "        existing = cursor.get(part)",
                "        if not isinstance(existing, dict):",
                "            existing = {}",
                "            cursor[part] = existing",
                "        cursor = existing",
                "    cursor[parts[-1]] = value",
                "",
            ]
        )
    if features["httpx"] and features["curl"]:
        lines.extend(
            [
                "def _send_httpx(",
                "    method: Any,",
                "    url: str,",
                "    headers: dict[str, str],",
                "    body: bytes,",
                "    verify_ssl: bool,",
                ") -> tuple[int, dict[str, str], bytes]:",
                "    with httpx.Client(http2=True, verify=verify_ssl, timeout=60.0) as client:",
                "        request = client.build_request(method, url, headers=headers, content=body or None)",
                "        response = client.send(request)",
                "        return (",
                "            int(response.status_code),",
                "            {str(key).lower(): str(value) for key, value in response.headers.items()},",
                "            response.content,",
                "        )",
                "",
                "def _send_curl(",
                "    method: Any,",
                "    url: str,",
                "    headers: dict[str, str],",
                "    body: bytes,",
                "    verify_ssl: bool,",
                ") -> tuple[int, dict[str, str], bytes]:",
                '    session = curl_requests.Session(impersonate="chrome", verify=verify_ssl)',
                "    try:",
                "        response = session.request(",
                "            method,",
                "            url,",
                "            headers=headers,",
                "            data=body if body else None,",
                "            timeout=60.0,",
                "        )",
                "    finally:",
                "        session.close()",
                "    return (",
                "        int(response.status_code),",
                "        {str(key).lower(): str(value) for key, value in response.headers.items()},",
                "        response.content,",
                "    )",
                "",
                "def _send(",
                '    engine: str,',
                "    method: Any,",
                "    url: str,",
                "    headers: dict[str, str],",
                "    body: bytes,",
                "    verify_ssl: bool,",
                ") -> tuple[int, dict[str, str], bytes]:",
                '    if engine == "curl_cffi":',
                "        return _send_curl(method, url, headers, body, verify_ssl)",
                "    return _send_httpx(method, url, headers, body, verify_ssl)",
                "",
            ]
        )
    elif features["curl"]:
        lines.extend(
            [
                "def _send(",
                "    method: Any,",
                "    url: str,",
                "    headers: dict[str, str],",
                "    body: bytes,",
                "    verify_ssl: bool,",
                ") -> tuple[int, dict[str, str], bytes]:",
                '    session = curl_requests.Session(impersonate="chrome", verify=verify_ssl)',
                "    try:",
                "        response = session.request(",
                "            method,",
                "            url,",
                "            headers=headers,",
                "            data=body if body else None,",
                "            timeout=60.0,",
                "        )",
                "    finally:",
                "        session.close()",
                "    return (",
                "        int(response.status_code),",
                "        {str(key).lower(): str(value) for key, value in response.headers.items()},",
                "        response.content,",
                "    )",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "def _send(",
                "    method: Any,",
                "    url: str,",
                "    headers: dict[str, str],",
                "    body: bytes,",
                "    verify_ssl: bool,",
                ") -> tuple[int, dict[str, str], bytes]:",
                "    with httpx.Client(http2=True, verify=verify_ssl, timeout=60.0) as client:",
                "        request = client.build_request(method, url, headers=headers, content=body or None)",
                "        response = client.send(request)",
                "        return (",
                "            int(response.status_code),",
                "            {str(key).lower(): str(value) for key, value in response.headers.items()},",
                "            response.content,",
                "        )",
                "",
            ]
        )
    lines.extend(
        [
            "def _check_status(status: int, body: bytes) -> None:",
            "    if status >= 400:",
            '        text = body.decode("utf-8", errors="replace")',
            '        raise RuntimeError(f"HTTP {status}: {text[:500]}")',
            "",
            "def _decode_json_or_text(body: bytes) -> Any:",
            '    text = body.decode("utf-8", errors="replace")',
            "    if not text:",
            "        return None",
            "    try:",
            "        return json.loads(text)",
            "    except json.JSONDecodeError:",
            "        return text",
            "",
        ]
    )
    if features["sse"]:
        lines.extend(
            [
                "def _parse_sse(text: str) -> list[dict[str, Any]]:",
                "    events: list[dict[str, Any]] = []",
                "    event_type: str | None = None",
                "    data_lines: list[str] = []",
                "    event_id: str | None = None",
                "    retry: int | None = None",
                "",
                "    def flush() -> None:",
                "        nonlocal event_type, data_lines, event_id, retry",
                "        if not data_lines and event_type is None and event_id is None and retry is None:",
                "            return",
                '        raw_data = "\\n".join(data_lines)',
                "        parsed: Any = raw_data",
                "        if raw_data:",
                "            try:",
                "                parsed = json.loads(raw_data)",
                "            except json.JSONDecodeError:",
                "                parsed = raw_data",
                '        item: dict[str, Any] = {"event": event_type or "message", "data": parsed}',
                "        if event_id is not None:",
                '            item["id"] = event_id',
                "        if retry is not None:",
                '            item["retry"] = retry',
                "        events.append(item)",
                "        event_type = None",
                "        data_lines = []",
                "        event_id = None",
                "        retry = None",
                "",
                '    for raw_line in text.replace("\\r\\n", "\\n").replace("\\r", "\\n").split("\\n"):',
                '        if raw_line == "":',
                "            flush()",
                "            continue",
                '        if raw_line.startswith(":"):',
                "            continue",
                '        field, sep, value = raw_line.partition(":")',
                '        if sep and value.startswith(" "):',
                "            value = value[1:]",
                '        if field == "event":',
                "            event_type = value",
                '        elif field == "data":',
                "            data_lines.append(value)",
                '        elif field == "id":',
                "            event_id = value",
                '        elif field == "retry":',
                "            try:",
                "                retry = int(value)",
                "            except ValueError:",
                "                retry = None",
                "    flush()",
                "    return events",
                "",
            ]
        )
    if features["proto"]:
        lines.extend(
            [
                "def _encode_varint(value: int) -> bytes:",
                "    if value < 0:",
                "        value &= (1 << 64) - 1",
                "    out = bytearray()",
                "    while True:",
                "        byte = value & 0x7F",
                "        value >>= 7",
                "        if value:",
                "            out.append(byte | 0x80)",
                "        else:",
                "            out.append(byte)",
                "            return bytes(out)",
                "",
                "def _encode_proto_scalar(",
                "    field_number: int,",
                "    wire_type: int,",
                "    kind: str,",
                "    spec: Mapping[str, Any],",
                "    value: Any,",
                ") -> bytes:",
                "    out = bytearray()",
                '    if kind == "object" and isinstance(value, dict):',
                '        nested_fields = spec.get("fields")',
                "        if not isinstance(nested_fields, Mapping):",
                "            nested_fields = {}",
                "        payload = _encode_proto_fields(value, nested_fields)",
                "        out.extend(_encode_varint((field_number << 3) | 2))",
                "        out.extend(_encode_varint(len(payload)))",
                "        out.extend(payload)",
                "        return bytes(out)",
                "    if wire_type == 0:",
                "        out.extend(_encode_varint(field_number << 3))",
                '        if kind == "boolean":',
                "            out.extend(_encode_varint(1 if value else 0))",
                "        else:",
                "            out.extend(_encode_varint(int(value)))",
                "    elif wire_type == 1:",
                "        out.extend(_encode_varint((field_number << 3) | 1))",
                '        if kind == "number":',
                '            out.extend(struct.pack("<d", float(value)))',
                "        else:",
                '            out.extend(struct.pack("<Q", int(value) & 0xFFFFFFFFFFFFFFFF))',
                "    elif wire_type == 5:",
                "        out.extend(_encode_varint((field_number << 3) | 5))",
                '        if kind == "number":',
                '            out.extend(struct.pack("<f", float(value)))',
                "        else:",
                '            out.extend(struct.pack("<I", int(value) & 0xFFFFFFFF))',
                "    else:",
                "        if isinstance(value, bytes):",
                "            payload = value",
                '        elif kind == "bytes" and isinstance(value, str):',
                "            payload = base64.b64decode(value)",
                "        elif isinstance(value, str):",
                '            payload = value.encode("utf-8")',
                "        else:",
                '            payload = json.dumps(value, separators=(",", ":")).encode("utf-8")',
                "        out.extend(_encode_varint((field_number << 3) | 2))",
                "        out.extend(_encode_varint(len(payload)))",
                "        out.extend(payload)",
                "    return bytes(out)",
                "",
                "def _encode_proto_fields(",
                "    values: Mapping[str, Any],",
                "    fields: Mapping[str, Any],",
                ") -> bytes:",
                "    out = bytearray()",
                "    for name, value in values.items():",
                "        if value is None:",
                "            continue",
                "        spec = fields.get(name)",
                "        if not isinstance(spec, Mapping):",
                "            continue",
                '        field_number = int(spec.get("field", 0))',
                '        wire_type = int(spec.get("wire_type", 2))',
                '        kind = str(spec.get("kind", "any"))',
                '        if kind == "array":',
                "            items = value if isinstance(value, list) else [value]",
                '            item_kind = str(spec.get("item_kind", "any"))',
                '            if wire_type == 2 and item_kind in {"integer", "number", "boolean"}:',
                "                packed = bytearray()",
                "                for item in items:",
                '                    if item_kind == "boolean":',
                "                        packed.extend(_encode_varint(1 if item else 0))",
                '                    elif item_kind == "integer":',
                "                        packed.extend(_encode_varint(int(item)))",
                "                    else:",
                '                        packed.extend(struct.pack("<d", float(item)))',
                "                out.extend(_encode_varint((field_number << 3) | 2))",
                "                out.extend(_encode_varint(len(packed)))",
                "                out.extend(packed)",
                "            else:",
                "                for item in items:",
                "                    out.extend(_encode_proto_scalar(field_number, wire_type, kind, spec, item))",
                "            continue",
                "        out.extend(_encode_proto_scalar(field_number, wire_type, kind, spec, value))",
                "    return bytes(out)",
                "",
                "def _decode_varint(data: bytes, pos: int) -> tuple[int, int]:",
                "    result = 0",
                "    shift = 0",
                "    while pos < len(data):",
                "        byte = data[pos]",
                "        pos += 1",
                "        result |= (byte & 0x7F) << shift",
                "        if not (byte & 0x80):",
                "            return result, pos",
                "        shift += 7",
                "        if shift > 63:",
                '            raise ValueError("varint too long")',
                '    raise ValueError("truncated varint")',
                "",
                "def _decode_proto(data: bytes) -> list[dict[str, Any]]:",
                "    fields: list[dict[str, Any]] = []",
                "    pos = 0",
                "    try:",
                "        while pos < len(data):",
                "            key, pos = _decode_varint(data, pos)",
                "            field_number = key >> 3",
                "            wire_type = key & 7",
                "            if field_number == 0:",
                '                raise ValueError("field number 0")',
                '            entry: dict[str, Any] = {"field": field_number, "wire_type": wire_type}',
                "            if wire_type == 0:",
                "                value, pos = _decode_varint(data, pos)",
                '                entry["value"] = value',
                "            elif wire_type == 1:",
                "                if pos + 8 > len(data):",
                '                    raise ValueError("truncated fixed64")',
                "                raw = data[pos : pos + 8]",
                "                pos += 8",
                '                entry["value"] = struct.unpack("<d", raw)[0]',
                '                entry["uint64"] = int.from_bytes(raw, "little")',
                "            elif wire_type == 2:",
                "                length, pos = _decode_varint(data, pos)",
                "                if pos + length > len(data):",
                '                    raise ValueError("truncated length-delimited field")',
                "                payload = data[pos : pos + length]",
                "                pos += length",
                '                entry["base64"] = base64.b64encode(payload).decode("ascii")',
                "                try:",
                '                    text = payload.decode("utf-8")',
                "                except UnicodeDecodeError:",
                "                    text = None",
                "                if text is not None and text.isprintable():",
                '                    entry["text"] = text',
                "                try:",
                "                    nested = _decode_proto(payload) if payload else []",
                "                except ValueError:",
                "                    nested = []",
                "                if nested:",
                '                    entry["message"] = nested',
                "            elif wire_type == 5:",
                "                if pos + 4 > len(data):",
                '                    raise ValueError("truncated fixed32")',
                "                raw = data[pos : pos + 4]",
                "                pos += 4",
                '                entry["value"] = struct.unpack("<f", raw)[0]',
                '                entry["uint32"] = int.from_bytes(raw, "little")',
                "            else:",
                '                raise ValueError(f"unsupported wire type {wire_type}")',
                "            fields.append(entry)",
                "    except ValueError:",
                "        return fields",
                "    return fields",
                "",
                "def _strip_pb_fields(raw: bytes, skip_numbers: set[int]) -> bytes:",
                "    if not raw or not skip_numbers:",
                "        return raw",
                "    out = bytearray()",
                "    pos = 0",
                "    try:",
                "        while pos < len(raw):",
                "            start = pos",
                "            key, pos = _decode_varint(raw, pos)",
                "            field_number = key >> 3",
                "            wire_type = key & 7",
                "            if field_number == 0:",
                "                return raw",
                "            if wire_type == 0:",
                "                _, pos = _decode_varint(raw, pos)",
                "            elif wire_type == 1:",
                "                pos += 8",
                "            elif wire_type == 2:",
                "                length, pos = _decode_varint(raw, pos)",
                "                pos += length",
                "            elif wire_type == 5:",
                "                pos += 4",
                "            else:",
                "                return raw",
                "            if pos > len(raw):",
                "                return raw",
                "            if field_number not in skip_numbers:",
                "                out.extend(raw[start:pos])",
                "        return bytes(out)",
                "    except (ValueError, IndexError):",
                "        return raw",
                "",
                "def _merge_proto_fields(",
                "    base: bytes,",
                "    values: Mapping[str, Any],",
                "    fields: Mapping[str, Any],",
                ") -> bytes:",
                "    if not base:",
                "        return _encode_proto_fields(values, fields)",
                "    skip: set[int] = set()",
                "    for name, value in values.items():",
                "        if value is None:",
                "            continue",
                "        spec = fields.get(name)",
                "        if isinstance(spec, Mapping):",
                '            raw_field = spec.get("field", 0)',
                "            if isinstance(raw_field, int):",
                "                skip.add(raw_field)",
                "    return _strip_pb_fields(base, skip) + _encode_proto_fields(values, fields)",
                "",
            ]
        )
    if features["grpc"]:
        lines.extend(
            [
                "def _decode_base64_segments(raw: bytes) -> bytes:",
                '    text = "".join(raw.decode("ascii", errors="ignore").split())',
                "    if not text:",
                '        return b""',
                "    parts: list[str] = []",
                "    current: list[str] = []",
                "    for char in text:",
                "        current.append(char)",
                '        if char == "=" and len(current) % 4 == 0:',
                '            parts.append("".join(current))',
                "            current = []",
                "    if current:",
                '        parts.append("".join(current))',
                "    out = bytearray()",
                "    for part in parts:",
                '        padded = part + "=" * ((-len(part)) % 4)',
                "        try:",
                "            out.extend(base64.b64decode(padded))",
                "        except ValueError:",
                "            return raw",
                "    return bytes(out)",
                "",
                "def _decode_grpc_frames(",
                "    raw: bytes, is_text: bool",
                ") -> tuple[list[dict[str, Any]], dict[str, str], bytes]:",
                "    if is_text:",
                "        raw = _decode_base64_segments(raw)",
                "    frames: list[dict[str, Any]] = []",
                "    trailers: dict[str, str] = {}",
                "    pos = 0",
                "    while pos + 5 <= len(raw):",
                "        flags = raw[pos]",
                '        length = int.from_bytes(raw[pos + 1 : pos + 5], "big")',
                "        pos += 5",
                "        payload = raw[pos : pos + length]",
                "        pos += length",
                "        compressed = bool(flags & 1)",
                "        is_trailer = bool(flags & 0x80)",
                "        decoded = payload",
                "        if compressed:",
                "            try:",
                "                decoded = gzip.decompress(payload)",
                "            except (OSError, EOFError):",
                "                decoded = payload",
                "        entry: dict[str, Any] = {",
                '            "flags": flags,',
                '            "compressed": compressed,',
                '            "is_trailer": is_trailer,',
                '            "payload_base64": base64.b64encode(decoded).decode("ascii"),',
                "        }",
                "        if is_trailer:",
                '            text = decoded.decode("utf-8", errors="replace")',
                '            for line in text.replace("\\r\\n", "\\n").split("\\n"):',
                '                if ":" in line:',
                '                    key, value = line.split(":", 1)',
                "                    trailers[key.strip()] = value.strip()",
                '            entry["trailers"] = dict(trailers)',
                "        else:",
                '            entry["protobuf"] = _decode_proto(decoded)',
                "        frames.append(entry)",
                "    return frames, trailers, raw",
                "",
            ]
        )
    if features["projection"]:
        lines.extend(
            [
                "def _project_response(data: Any, fields: Sequence[str]) -> Any:",
                "    if not fields:",
                "        return data",
                "    if isinstance(data, list):",
                "        return [_project_response(item, fields) for item in data]",
                "    if not isinstance(data, dict):",
                "        return data",
                "    out: dict[str, Any] = {}",
                "    for path in fields:",
                '        _copy_path(data, out, path.split("."))',
                "    return out",
                "",
                "def _copy_path(source: Any, target: dict[str, Any], parts: list[str]) -> None:",
                "    if not parts or not isinstance(source, dict):",
                "        return",
                "    head = parts[0]",
                "    if head not in source:",
                "        return",
                "    value = source[head]",
                "    if len(parts) == 1:",
                "        target[head] = value",
                "        return",
                "    if isinstance(value, list):",
                '        tail = ".".join(parts[1:])',
                "        target[head] = [_project_response(item, (tail,)) for item in value]",
                "        return",
                "    existing = target.get(head)",
                "    child: dict[str, Any] = existing if isinstance(existing, dict) else {}",
                "    _copy_path(value, child, parts[1:])",
                "    target[head] = child",
                "",
            ]
        )
    if features["signer"]:
        lines.extend(
            [
                "@dataclass(frozen=True)",
                "class SignedRequest:",
                "    method: str",
                "    url: str",
                "    headers: dict[str, str]",
                "    body: bytes = b\"\"",
                "",
                "SignerHook = Callable[[SignedRequest], SignedRequest]",
                "",
                "_SIGNER_HOOK: SignerHook | None = None",
                "",
                "",
                "def set_signer_hook(hook: SignerHook | None) -> None:",
                "    global _SIGNER_HOOK",
                "    _SIGNER_HOOK = hook",
                "",
                "",
                "def _signer_from_command() -> SignerHook | None:",
                '    command = os.environ.get("WIRE2MCP_SIGNER_CMD")',
                "    if not command:",
                "        return None",
                "",
                "    def _hook(request: SignedRequest) -> SignedRequest:",
                "        payload = {",
                '            "method": request.method,',
                '            "url": request.url,',
                '            "headers": request.headers,',
                '            "body": request.body.decode("utf-8", errors="replace"),',
                '            "body_base64": base64.b64encode(request.body).decode("ascii"),',
                "        }",
                "        completed = subprocess.run(",
                "            shlex.split(command),",
                "            input=json.dumps(payload),",
                "            text=True,",
                "            capture_output=True,",
                "            check=True,",
                "        )",
                '        parsed: Any = json.loads(completed.stdout or "{}")',
                "        result: Mapping[str, Any] = parsed if isinstance(parsed, Mapping) else {}",
                "        headers = dict(request.headers)",
                '        raw_headers = result.get("headers")',
                "        if isinstance(raw_headers, Mapping):",
                "            for key, value in raw_headers.items():",
                "                headers[str(key)] = str(value)",
                "        body = request.body",
                '        body_b64 = result.get("body_base64")',
                "        if isinstance(body_b64, str):",
                "            body = base64.b64decode(body_b64)",
                "        else:",
                '            raw_body = result.get("body")',
                "            if isinstance(raw_body, str):",
                '                body = raw_body.encode("utf-8")',
                "        return SignedRequest(",
                "            method=request.method,",
                "            url=request.url,",
                "            headers=headers,",
                "            body=body,",
                "        )",
                "",
                "    return _hook",
                "",
                "",
                "def _apply_signer(",
                "    request: SignedRequest, signer: SignerHook | None, endpoint: str",
                ") -> SignedRequest:",
                "    hook = signer or _SIGNER_HOOK or _signer_from_command()",
                "    if hook is None:",
                "        raise RuntimeError(",
                '            f"Endpoint {endpoint!r} requires a dynamic request signature. "',
                '            "Set WIRE2MCP_SIGNER_CMD or call set_signer_hook()."',
                "        )",
                "    return hook(request)",
                "",
            ]
        )
    return lines


def _render_endpoint(
    spec: EndpointSpec,
    config: ExportConfig,
    function_name: str,
    param_names: dict[str, str],
    spec_bindings: dict[tuple[str, str], SecretBinding],
    engines_both: bool,
    features: dict[str, bool],
) -> tuple[list[str], list[str]]:
    tool_name = effective_tool_name(spec, config)
    dynamics = is_dynamic_signature(spec)
    signer_support = dynamics and config.signer_hook
    response_fields = response_fields_for_spec(spec, config)
    use_projection = bool(response_fields)
    secret_values = spec_secret_literals(spec)
    path_params = [p for p in spec.params if p.location == "path"]
    header_params = [p for p in spec.params if p.location == "header"]
    cookie_params = [p for p in spec.params if p.location == "cookie"]
    query_params = [p for p in spec.params if p.location == "query"]
    constant_query = [p for p in query_params if p.kind == "constant"]
    variable_query = [p for p in query_params if p.kind == "variable"]
    credential_query = [p for p in query_params if p.kind == "credential"]
    constant_headers = [p for p in header_params if p.kind == "constant"]
    variable_headers = [p for p in header_params if p.kind == "variable"]
    credential_headers = [p for p in header_params if p.kind == "credential"]
    constant_cookies = [p for p in cookie_params if p.kind == "constant"]
    variable_cookies = [p for p in cookie_params if p.kind == "variable"]
    credential_cookies = [p for p in cookie_params if p.kind == "credential"]
    body_params = [p for p in spec.params if p.location == "body"]
    variable_path = [p for p in path_params if p.kind in {"variable", "credential"}]

    # Signature parameters
    variable_params = [p for p in spec.params if p.kind == "variable"]
    required_vars = [p for p in variable_params if p.required]
    optional_vars = [p for p in variable_params if not p.required]
    ordered_vars = required_vars + optional_vars
    param_lines: list[str] = []
    for param in ordered_vars:
        py_name = param_names[param.name]
        py_type = python_type_for_schema(param.schema)
        if not param.required:
            if py_type != "Any" and "None" not in py_type:
                py_type = f"{py_type} | None"
            default_value = default_value_for_param(param, secret_values)
            default_repr = py_repr(default_value) if default_value is not None else "None"
            param_lines.append(f"    {py_name}: {py_type} = {default_repr},")
        else:
            param_lines.append(f"    {py_name}: {py_type},")
    if signer_support:
        param_lines.append("    signer: SignerHook | None = None,")

    if spec.protocol == "sse":
        return_type = "Any" if use_projection else "list[dict[str, Any]]"
    elif spec.protocol in {"protobuf", "grpc", "grpc-web", "grpc-web-text", "binary"}:
        return_type = "Any" if use_projection else "dict[str, Any]"
    elif spec.protocol == "text":
        return_type = "Any" if use_projection else "str"
    elif spec.protocol == "empty":
        return_type = "None"
    else:
        return_type = "Any"

    lines: list[str] = []
    if dynamics:
        reason = _sanitize_comment(dynamic_signature_details(spec))
        lines.append(
            f"# WARNING: {_sanitize_comment(tool_name)} requires a dynamic request signature; {reason}."
        )
        lines.append(
            "# Configure a SignerHook or the WIRE2MCP_SIGNER_CMD external signer command."
        )
    if param_lines:
        lines.append(f"def {function_name}(")
        lines.extend(param_lines)
        lines.append(f") -> {return_type}:")
    else:
        if signer_support:
            lines.append(
                f"def {function_name}(*, signer: SignerHook | None = None) -> {return_type}:"
            )
        else:
            lines.append(f"def {function_name}() -> {return_type}:")
    body: list[str] = []

    # Path
    path_literal = sanitize_path_template(spec)
    for param in path_params:
        if param.kind == "constant":
            value = constant_value(param, secret_values)
            if value is not None:
                path_literal = path_literal.replace("{" + param.name + "}", str(value))
    if not path_literal.startswith("/"):
        path_literal = "/" + path_literal
    body.append(f"    _path = {_py_str(path_literal)}")
    for param in variable_path:
        placeholder = "{" + param.name + "}"
        if param.kind == "credential":
            expr = f'os.environ[{_py_str(_binding_env(spec_bindings, param))}]'
            body.append(f'    _path = _path.replace({_py_str(placeholder)}, quote({expr}, safe=""))')
        else:
            py_name = param_names[param.name]
            if not param.required or param.schema.nullable:
                expr = f'"" if {py_name} is None else str({py_name})'
                body.append(f'    _path = _path.replace({_py_str(placeholder)}, quote({expr}, safe=""))')
            else:
                body.append(
                    f'    _path = _path.replace({_py_str(placeholder)}, quote(str({py_name}), safe=""))'
                )

    has_query = bool(constant_query or variable_query or credential_query)
    has_cookies = bool(constant_cookies or variable_cookies or credential_cookies)
    if has_query:
        body.append("    _query: dict[str, str] = {}")
        for param in constant_query:
            value = constant_value(param, secret_values)
            if value is not None:
                body.append(
                    f"    _query[{_py_str(param.name)}] = _to_query_value({py_repr(value)})"
                )
        for param in credential_query:
            env_var = _binding_env(spec_bindings, param)
            body.append(f"    _query[{_py_str(param.name)}] = os.environ[{_py_str(env_var)}]")
        for param in variable_query:
            py_name = param_names[param.name]
            guard = (not param.required) or param.schema.nullable
            assignment = f"    _query[{_py_str(param.name)}] = _to_query_value({py_name})"
            if guard:
                body.append(f"    if {py_name} is not None:")
                body.append("        " + assignment.strip())
            else:
                body.append(assignment)
    body.append("    _headers: dict[str, str] = {}")
    for param in constant_headers:
        value = constant_value(param, secret_values)
        if value is not None:
            body.append(
                f"    _headers[{_py_str(param.name)}] = {_py_str(str(value))}"
            )
    for param in credential_headers:
        env_var = _binding_env(spec_bindings, param)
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
        if prefix:
            body.append(
                f"    _headers[{_py_str(param.name)}] = {_py_str(prefix)} + os.environ[{_py_str(env_var)}]"
            )
        else:
            body.append(f"    _headers[{_py_str(param.name)}] = os.environ[{_py_str(env_var)}]")
    for param in variable_headers:
        py_name = param_names[param.name]
        guard = (not param.required) or param.schema.nullable
        assignment = f"    _headers[{_py_str(param.name)}] = _to_query_value({py_name})"
        if guard:
            body.append(f"    if {py_name} is not None:")
            body.append("        " + assignment.strip())
        else:
            body.append(assignment)
    if has_cookies:
        body.append("    _cookies: dict[str, str] = {}")
        for param in constant_cookies:
            value = constant_value(param, secret_values)
            if value is not None:
                body.append(
                    f"    _cookies[{_py_str(param.name)}] = _to_query_value({py_repr(value)})"
                )
        for param in credential_cookies:
            env_var = _binding_env(spec_bindings, param)
            body.append(f"    _cookies[{_py_str(param.name)}] = os.environ[{_py_str(env_var)}]")
        for param in variable_cookies:
            py_name = param_names[param.name]
            guard = (not param.required) or param.schema.nullable
            assignment = f"    _cookies[{_py_str(param.name)}] = _to_query_value({py_name})"
            if guard:
                body.append(f"    if {py_name} is not None:")
                body.append("        " + assignment.strip())
            else:
                body.append(assignment)
        body.append(
            '    _headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in _cookies.items())'
        )

    # Request body
    expects_body = has_request_body(spec)
    body_built = False
    body_content_type = protocol_body_content_type(spec.protocol, spec.request_content_type)
    if spec.protocol == "graphql":
        body.append("    _variables: dict[str, Any] = {}")
        for param in body_params:
            var_name = graphql_variable_name(param.name)
            if param.kind == "constant":
                value = constant_value(param, secret_values)
                if value is not None:
                    if "." in var_name:
                        body.append(
                            f"    _set_nested(_variables, {_py_str(var_name)}, {py_repr(value)})"
                        )
                    else:
                        body.append(
                            f"    _variables[{_py_str(var_name)}] = {py_repr(value)}"
                        )
            elif param.kind == "credential":
                env_var = _binding_env(spec_bindings, param)
                expr = f"os.environ[{_py_str(env_var)}]"
                if "." in var_name:
                    body.append(
                        f"    _set_nested(_variables, {_py_str(var_name)}, {expr})"
                    )
                else:
                    body.append(f"    _variables[{_py_str(var_name)}] = {expr}")
            elif param.kind == "variable":
                py_name = param_names[param.name]
                guard = (not param.required) or param.schema.nullable
                if "." in var_name:
                    assignment = f"    _set_nested(_variables, {_py_str(var_name)}, {py_name})"
                else:
                    assignment = f"    _variables[{_py_str(var_name)}] = {py_name}"
                if guard:
                    body.append(f"    if {py_name} is not None:")
                    body.append("        " + assignment.strip())
                else:
                    body.append(assignment)
        payload_entries = [
            f'"query": {_py_str(sanitize_graphql_query(spec))}',
            f'"operationName": {_py_str(spec.graphql_operation) if spec.graphql_operation else "None"}',
            '"variables": _variables',
        ]
        body.append("    _payload: dict[str, Any] = {" + ", ".join(payload_entries) + "}")
        body.append(
            '    _body = json.dumps(_payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")'
        )
        body_built = True
    elif spec.protocol == "form":
        body.append("    _form: dict[str, str] = {}")
        for param in body_params:
            if param.kind == "constant":
                value = constant_value(param, secret_values)
                if value is not None:
                    body.append(
                        f"    _form[{_py_str(param.name)}] = _to_query_value({py_repr(value)})"
                    )
            elif param.kind == "credential":
                env_var = _binding_env(spec_bindings, param)
                body.append(
                    f"    _form[{_py_str(param.name)}] = os.environ[{_py_str(env_var)}]"
                )
            elif param.kind == "variable":
                py_name = param_names[param.name]
                guard = (not param.required) or param.schema.nullable
                assignment = f"    _form[{_py_str(param.name)}] = _to_query_value({py_name})"
                if guard:
                    body.append(f"    if {py_name} is not None:")
                    body.append("        " + assignment.strip())
                else:
                    body.append(assignment)
        body.append('    _body = urlencode(_form).encode("utf-8")')
        body_built = True
    elif spec.protocol in {"protobuf", "grpc", "grpc-web", "grpc-web-text"}:
        descriptors = proto_param_descriptors(spec)
        if descriptors:
            value_entries: list[str] = []
            for param in body_params:
                if param.kind == "constant":
                    value = constant_value(param, secret_values)
                    if value is not None:
                        value_entries.append(
                            f"{_py_str(param.name)}: {py_repr(value)}"
                        )
                elif param.kind == "credential":
                    env_var = _binding_env(spec_bindings, param)
                    value_entries.append(
                        f"{_py_str(param.name)}: os.environ[{_py_str(env_var)}]"
                    )
                elif param.kind == "variable":
                    value_entries.append(
                        f"{_py_str(param.name)}: {param_names[param.name]}"
                    )
            values_literal = "{" + ", ".join(value_entries) + "}"
            desc_literal = py_repr(descriptors)
            base_payload = proto_base_payload(spec)
            if base_payload:
                encoded_call = (
                    f"_merge_proto_fields({_py_bytes_literal(base_payload)}, "
                    f"{values_literal}, {desc_literal})"
                )
            else:
                encoded_call = f"_encode_proto_fields({values_literal}, {desc_literal})"
            if spec.protocol == "protobuf":
                body.append(f"    _body = {encoded_call}")
            else:
                body.append(f"    _payload = {encoded_call}")
                body.append(
                    '    _frame = b"\\x00" + len(_payload).to_bytes(4, "big") + _payload'
                )
                if spec.protocol == "grpc-web-text":
                    body.append("    _body = base64.b64encode(_frame)")
                else:
                    body.append("    _body = _frame")
            body_built = True
        else:
            body.append(
                f"    _body = {_iso_response_body_literal(safe_sample_request_body(spec))}"
            )
            body_built = True
    elif expects_body:
        if body_params or spec.protocol == "json":
            body.append("    _payload: dict[str, Any] = {}")
            for param in body_params:
                if param.kind == "constant":
                    value = constant_value(param, secret_values)
                    if value is not None:
                        if "." in param.name:
                            body.append(
                                f"    _set_nested(_payload, {_py_str(param.name)}, {py_repr(value)})"
                            )
                        else:
                            body.append(
                                f"    _payload[{_py_str(param.name)}] = {py_repr(value)}"
                            )
                elif param.kind == "credential":
                    env_var = _binding_env(spec_bindings, param)
                    expr = f"os.environ[{_py_str(env_var)}]"
                    if "." in param.name:
                        body.append(
                            f"    _set_nested(_payload, {_py_str(param.name)}, {expr})"
                        )
                    else:
                        body.append(f"    _payload[{_py_str(param.name)}] = {expr}")
                elif param.kind == "variable":
                    py_name = param_names[param.name]
                    guard = (not param.required) or param.schema.nullable
                    if "." in param.name:
                        assignment = f"    _set_nested(_payload, {_py_str(param.name)}, {py_name})"
                    else:
                        assignment = f"    _payload[{_py_str(param.name)}] = {py_name}"
                    if guard:
                        body.append(f"    if {py_name} is not None:")
                        body.append("        " + assignment.strip())
                    else:
                        body.append(assignment)
            if body_params or spec.method.upper() not in {"GET", "HEAD"}:
                body.append(
                    '    _body = json.dumps(_payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")'
                )
            else:
                body.append('    _body = b""')
            body_built = True
        else:
            sample = safe_sample_request_body(spec)
            if sample:
                body.append(f"    _body = {_py_bytes_literal(sample)}")
            elif spec.method.upper() not in {"GET", "HEAD"}:
                body.append('    _body = b"{}"')
            else:
                body.append('    _body = b""')
            body_built = True
    if not body_built or not expects_body:
        body.append('    _body = b""')
    if expects_body and body_content_type:
        body.append(
            '    if _body and "content-type" not in {key.lower() for key in _headers}:'
        )
        body.append(f'        _headers["Content-Type"] = {_py_str(body_content_type)}')
    if spec.protocol == "sse":
        body.append(
            '    if "accept" not in {key.lower() for key in _headers}:'
        )
        body.append('        _headers["Accept"] = "text/event-stream"')

    # URL
    body.append(f"    _url = _base_url({_py_str(spec.base_url)}) + _path")
    if has_query:
        body.append("    _encoded = urlencode(_query)")
        body.append("    if _encoded:")
        body.append('        _url = f"{_url}?{_encoded}"')

    # Method / signer
    method_literal = _py_str(spec.method.upper())
    if dynamics:
        if signer_support:
            body.append(
                f"    _signed = _apply_signer("
                f"SignedRequest(method={method_literal}, url=_url, headers=_headers, body=_body), "
                f"signer, {_py_str(tool_name)})"
            )
            body.append("    _method = _signed.method")
            body.append("    _url = _signed.url")
            body.append("    _headers = _signed.headers")
            body.append("    _body = _signed.body")
        else:
            body.append(f"    _method = {method_literal}")
            body.append(
                f"    raise RuntimeError({_py_str('Endpoint ' + tool_name + ' requires a dynamic request signature; enable signer support.')})"
            )
    else:
        body.append(f"    _method = {method_literal}")

    # Send
    engine = engine_for_spec(spec, config)
    engine_arg = f"{_py_str(engine)}, " if engines_both else ""
    has_creds = bool(spec_bindings)
    needs_headers = has_creds or spec.protocol in {
        "protobuf",
        "grpc",
        "grpc-web",
        "grpc-web-text",
        "binary",
    }
    header_var = "_response_headers" if needs_headers else "_"
    body.append(
        f"    _status, {header_var}, _response_body = _send({engine_arg}_method, _url, _headers, _body, _VERIFY_SSL)"
    )
    if has_creds:
        indented_body = ["    _reload_env_file()", "    _status = 0", "    _response_headers: dict[str, str] = {}", '    _response_body = b""', "    for _attempt in range(2):"]
        indented_body.extend("    " + line for line in body)
        indented_body.extend(
            [
                "        if (",
                "            _attempt == 0",
                "            and _should_refresh_auth(_status, _response_headers, _response_body)",
                f"            and _run_auth_refresh({_py_str(tool_name)}, _status, _url, _response_headers)",
                "        ):",
                "            continue",
                "        break",
            ]
        )
        body = indented_body
    body.append("    _check_status(_status, _response_body)")

    # Response
    fields_literal = repr(tuple(response_fields))
    if spec.protocol in {"json", "graphql", "form"}:
        if use_projection:
            body.append("    _result = _decode_json_or_text(_response_body)")
            body.append(f"    return _project_response(_result, {fields_literal})")
        else:
            body.append("    return _decode_json_or_text(_response_body)")
    elif spec.protocol == "sse":
        body.append('    _text = _response_body.decode("utf-8", errors="replace")')
        if use_projection:
            body.append("    _result = _parse_sse(_text)")
            body.append(f"    return _project_response(_result, {fields_literal})")
        else:
            body.append("    return _parse_sse(_text)")
    elif spec.protocol == "text":
        if use_projection:
            body.append(
                '    _result = _response_body.decode("utf-8", errors="replace")'
            )
            body.append(f"    return _project_response(_result, {fields_literal})")
        else:
            body.append('    return _response_body.decode("utf-8", errors="replace")')
    elif spec.protocol == "protobuf":
        body.append("    _result: dict[str, Any] = {")
        body.append('        "status_code": _status,')
        body.append('        "content_type": _response_headers.get("content-type", ""),')
        body.append('        "protobuf": _decode_proto(_response_body),')
        body.append('        "base64": base64.b64encode(_response_body).decode("ascii"),')
        body.append("    }")
        if use_projection:
            body.append(f"    return _project_response(_result, {fields_literal})")
        else:
            body.append("    return _result")
    elif spec.protocol in {"grpc", "grpc-web", "grpc-web-text"}:
        is_text = spec.protocol == "grpc-web-text"
        body.append(
            f"    _frames, _trailers, _raw = _decode_grpc_frames(_response_body, {is_text!r})"
        )
        body.append("    _result: dict[str, Any] = {")
        body.append('        "status_code": _status,')
        body.append(
            '        "grpc_status": _response_headers.get("grpc-status") or _trailers.get("grpc-status"),'
        )
        body.append(
            '        "grpc_message": _response_headers.get("grpc-message") or _trailers.get("grpc-message"),'
        )
        body.append('        "frames": _frames,')
        body.append(
            '        "protobuf": _frames[0].get("protobuf", []) if _frames else [],'
        )
        body.append('        "base64": base64.b64encode(_raw).decode("ascii"),')
        body.append("    }")
        if use_projection:
            body.append(f"    return _project_response(_result, {fields_literal})")
        else:
            body.append("    return _result")
    elif spec.protocol == "binary":
        body.append("    _result: dict[str, Any] = {")
        body.append('        "status_code": _status,')
        body.append('        "content_type": _response_headers.get("content-type", ""),')
        body.append('        "base64": base64.b64encode(_response_body).decode("ascii"),')
        body.append("    }")
        if use_projection:
            body.append(f"    return _project_response(_result, {fields_literal})")
        else:
            body.append("    return _result")
    else:
        if use_projection:
            body.append("    return _project_response(None, " + fields_literal + ")")
        else:
            body.append("    return None")
    lines.extend(body)
    lines.append("")
    lines.append("")

    # Invoker wrapper
    invoke_lines: list[str] = []
    invoke_name = f"_invoke_{function_name}"
    invoke_lines.append(
        f"def {invoke_name}(arguments: Mapping[str, Any]) -> Any:"
    )
    call_args: list[str] = []
    for param in ordered_vars:
        py_name = param_names[param.name]
        if param.required:
            invoke_lines.append(f"    if {_py_str(param.name)} not in arguments:")
            invoke_lines.append(
                f"        raise ValueError({_py_str('Missing required argument: ' + param.name)})"
            )
            value_expr = f"arguments[{_py_str(param.name)}]"
        elif default_value_for_param(param, spec_secret_literals(spec)) is not None:
            invoker_default = default_value_for_param(param, spec_secret_literals(spec))
            value_expr = (
                f"arguments.get({_py_str(param.name)}, {py_repr(invoker_default)})"
            )
        else:
            value_expr = f"arguments.get({_py_str(param.name)})"
        call_args.append(f"{py_name}={value_expr}")
    invoke_lines.append(f"    return {function_name}({', '.join(call_args)})")
    invoke_lines.append("")
    return lines, invoke_lines


def _render_invokers(
    invoker_lines: list[str], entries: list[tuple[str, str]]
) -> list[str]:
    lines = list(invoker_lines)
    lines.append("_INVOKERS: dict[str, Callable[[Mapping[str, Any]], Any]] = {")
    for tool_name, invoke_name in entries:
        lines.append(f"    {_py_str(tool_name)}: {invoke_name},")
    lines.append("}")
    lines.append("")
    lines.append("")
    return lines


def _render_cli_main() -> list[str]:
    return [
        "def _main(argv: list[str] | None = None) -> int:",
        "    global _VERIFY_SSL",
        '    parser = argparse.ArgumentParser(description="wire2mcp generated Python client")',
        '    parser.add_argument("--call", required=True, help="Tool name to invoke")',
        '    parser.add_argument("--args", default="{}", help="JSON object of tool arguments")',
        '    parser.add_argument("--insecure", action="store_true", help="Disable TLS verification")',
        '    parser.add_argument("--base-url", default=None, help="Override the endpoint base URL")',
        "    parsed = parser.parse_args(argv)",
        "    if parsed.insecure:",
        "        _VERIFY_SSL = False",
        "    if parsed.base_url:",
        '        os.environ["WIRE2MCP_BASE_URL"] = parsed.base_url',
        "    invoker = _INVOKERS.get(parsed.call)",
        "    if invoker is None:",
        '        print(f"Unknown tool: {parsed.call}", file=sys.stderr)',
        "        return 2",
        "    raw_args: Any = json.loads(parsed.args)",
        "    if not isinstance(raw_args, dict):",
        '        parser.error("--args must be a JSON object")',
        "    try:",
        "        result = invoker(raw_args)",
        "    except Exception as exc:",
        '        print(f"Error: {exc}", file=sys.stderr)',
        "        return 1",
        "    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))",
        "    return 0",
        "",
        "",
        'if __name__ == "__main__":',
        "    raise SystemExit(_main())",
    ]


def _render_mcp_main(
    specs: Sequence[EndpointSpec], config: ExportConfig
) -> list[str]:
    tools_json = mcp_tools_list(list(specs), config)
    return [
        "def _mcp_tools() -> list[dict[str, Any]]:",
        f"    tools: Any = json.loads({_py_str(json.dumps(tools_json, ensure_ascii=False))})",
        "    return tools",
        "",
        "",
        "def _handle_request(message: Mapping[str, Any]) -> dict[str, Any] | None:",
        '    method = message.get("method")',
        '    message_id = message.get("id")',
        '    params_value = message.get("params")',
        "    params: Mapping[str, Any] = params_value if isinstance(params_value, dict) else {}",
        "    result: Any",
        '    if method == "initialize":',
        '        requested = params.get("protocolVersion")',
        "        protocol_version = (",
        '            requested if isinstance(requested, str) else "2025-06-18"',
        "        )",
        "        result = {",
        '            "protocolVersion": protocol_version,',
        '            "capabilities": {"tools": {}},',
        '            "serverInfo": {"name": "wire2mcp-mcp-server", "version": "0.1.0"},',
        "        }",
        '    elif method == "ping":',
        "        result = {}",
        '    elif method == "tools/list":',
        '        result = {"tools": _mcp_tools()}',
        '    elif method == "tools/call":',
        '        name_value = params.get("name")',
        '        arguments_value = params.get("arguments")',
        "        arguments: Mapping[str, Any] = (",
        "            arguments_value if isinstance(arguments_value, dict) else {}",
        "        )",
        "        if not isinstance(name_value, str):",
        "            result = {",
        '                "content": [{"type": "text", "text": "Missing tool name"}],',
        '                "isError": True,',
        "            }",
        "        else:",
        "            invoker = _INVOKERS.get(name_value)",
        "            if invoker is None:",
        "                result = {",
        '                    "content": [{"type": "text", "text": f"Unknown tool: {name_value}"}],',
        '                    "isError": True,',
        "                }",
        "            else:",
        "                try:",
        "                    tool_result = invoker(arguments)",
        '                    text = json.dumps(tool_result, ensure_ascii=False, default=str)',
        '                    result = {"content": [{"type": "text", "text": text}], "isError": False}',
        "                except Exception as exc:",
        "                    result = {",
        '                        "content": [{"type": "text", "text": f"Tool execution failed: {exc}"}],',
        '                        "isError": True,',
        "                    }",
        '    elif method == "resources/list":',
        '        result = {"resources": []}',
        '    elif method == "prompts/list":',
        '        result = {"prompts": []}',
        '    elif isinstance(method, str) and method.startswith("notifications/"):',
        "        return None",
        "    else:",
        '        if "id" not in message:',
        "            return None",
        "        return {",
        '            "jsonrpc": "2.0",',
        '            "id": message_id,',
        '            "error": {"code": -32601, "message": f"Unknown method: {method}"},',
        "        }",
        '    if "id" not in message:',
        "        return None",
        '    return {"jsonrpc": "2.0", "id": message_id, "result": result}',
        "",
        "",
        "def _serve() -> int:",
        "    for line in sys.stdin:",
        "        stripped = line.strip()",
        "        if not stripped:",
        "            continue",
        "        try:",
        "            message: Any = json.loads(stripped)",
        "        except json.JSONDecodeError:",
        "            continue",
        "        if not isinstance(message, dict):",
        "            continue",
        "        response = _handle_request(message)",
        "        if response is None:",
        "            continue",
        "        sys.stdout.write(json.dumps(response, ensure_ascii=False) + \"\\n\")",
        "        sys.stdout.flush()",
        "    return 0",
        "",
        "",
        "def _main() -> int:",
        "    return _serve()",
        "",
        "",
        'if __name__ == "__main__":',
        "    raise SystemExit(_main())",
    ]


def _generate_python_module(
    specs: Sequence[EndpointSpec],
    config: ExportConfig,
    mode: Literal["client", "mcp"],
) -> str:
    spec_list = list(specs)
    engines = [engine_for_spec(spec, config) for spec in spec_list]
    has_curl = "curl_cffi" in engines
    has_httpx = "httpx" in engines or not has_curl
    protocols = {spec.protocol for spec in spec_list}
    has_proto = bool(protocols & {"protobuf", "grpc", "grpc-web", "grpc-web-text"})
    has_grpc = bool(protocols & {"grpc", "grpc-web", "grpc-web-text"})
    has_sse = "sse" in protocols
    has_projection = any(
        response_fields_for_spec(spec, config) for spec in spec_list
    )
    has_dynamic = any(is_dynamic_signature(spec) for spec in spec_list)
    signer_enabled = has_dynamic and _dynamic_signer_active(config)
    has_query_or_form = any(
        any(
            param.location in {"query", "body"}
            and param.kind in {"variable", "constant", "credential"}
            and (param.location == "query" or spec.protocol == "form")
            for param in spec.params
        )
        for spec in spec_list
    )
    # urlencode is also needed for query constants/variables regardless of protocol
    has_query_or_form = has_query_or_form or any(
        param.location == "query" and param.kind in {"constant", "variable", "credential"}
        for spec in spec_list
        for param in spec.params
    ) or any(spec.protocol == "form" for spec in spec_list)
    has_quote = any(
        param.location == "path" and param.kind in {"variable", "credential"}
        for spec in spec_list
        for param in spec.params
    )
    has_dotted_body = any(
        "." in param.name and param.location == "body" and param.kind in {"variable", "constant", "credential"}
        for spec in spec_list
        for param in spec.params
    )
    per_spec_bindings, bindings = build_credential_bindings(spec_list)
    features: dict[str, bool] = {
        "httpx": has_httpx,
        "curl": has_curl,
        "base64": has_proto or signer_enabled or "binary" in protocols,
        "gzip": has_grpc,
        "struct": has_proto,
        "signer": signer_enabled,
        "auth_refresh": bool(bindings),
        "sse": has_sse,
        "proto": has_proto,
        "grpc": has_grpc,
        "projection": has_projection,
        "quote": has_quote,
        "urlencode": has_query_or_form or has_dotted_body,
        "set_nested": has_dotted_body,
    }
    lines = _render_preamble(spec_list, config, mode, features, bindings)
    invoker_blocks: list[str] = []
    invoker_entries: list[tuple[str, str]] = []
    used_function_names: set[str] = set()
    for spec_index, spec in enumerate(spec_list):
        function_name = py_identifier(
            effective_tool_name(spec, config), used_function_names
        )
        param_names = _param_py_names(spec)
        end_lines, invoker_lines = _render_endpoint(
            spec,
            config,
            function_name,
            param_names,
            per_spec_bindings[spec_index],
            has_httpx and has_curl,
            features,
        )
        lines.extend(end_lines)
        invoker_blocks.extend(invoker_lines)
        invoker_entries.append(
            (effective_tool_name(spec, config), f"_invoke_{function_name}")
        )
    lines.extend(_render_invokers(invoker_blocks, invoker_entries))
    if mode == "client":
        lines.extend(_render_cli_main())
    else:
        lines.extend(_render_mcp_main(spec_list, config))
    return "\n".join(lines) + "\n"


def generate_python_client(specs: Sequence[EndpointSpec], config: ExportConfig) -> str:
    return _generate_python_module(specs, config, "client")


def generate_python_mcp_core(
    specs: Sequence[EndpointSpec], config: ExportConfig
) -> str:
    return _generate_python_module(specs, config, "mcp")
