from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, Literal

from wire2mcp.export._common import (
    _sanitize_comment,
    build_credential_bindings,
    constant_value,
    credential_env_var,
    default_value_for_param,
    dynamic_signature_details,
    effective_tool_name,
    graphql_variable_name,
    is_dynamic_signature,
    mcp_tools_list,
    proto_base_payload,
    proto_param_descriptors,
    protocol_body_content_type,
    response_fields_for_spec,
    safe_sample_request_body,
    sanitize_graphql_query,
    sanitize_path_template,
    spec_secret_literals,
    ts_identifier,
    ts_property_key,
    ts_type_for_schema,
)
from wire2mcp.ir import EndpointSpec, ExportConfig, ParamSpec, SecretBinding


def _binding_env(
    spec_bindings: dict[tuple[str, str], SecretBinding], param: ParamSpec
) -> str:
    binding = spec_bindings.get((param.location, param.name))
    if binding is not None:
        return binding.env_var
    return credential_env_var(param)

_TS_HELPER_NAMES = {
    "_isRecord",
    "_parseJsonPreserveBigInt",
    "_base_url",
    "_to_query_value",
    "_require_env",
    "_require_arg",
    "_send",
    "_check_status",
    "_decode_json_or_text",
    "_parse_sse",
    "_concat_bytes",
    "_encode_varint",
    "_encode_proto_scalar",
    "_encode_proto_fields",
    "_strip_pb_fields",
    "_merge_proto_fields",
    "_to_bigint",
    "_decode_varint",
    "_decode_proto",
    "_decode_grpc_frames",
    "_grpc_frame",
    "_bytes_to_base64",
    "_base64_to_bytes",
    "_project_response",
    "_copy_path",
    "_apply_signer",
    "_signer_from_command",
    "_set_nested",
    "_has_header",
    "_reload_env_file",
    "_should_refresh_auth",
    "_run_auth_refresh",
    "_attempt",
    "path",
    "url",
    "headers",
    "query",
    "cookies",
    "body",
    "payload",
    "variables",
    "form",
    "encodedQuery",
    "method",
    "signalResult_placeholder",
}


def _js_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _js_bytes_literal(data: bytes) -> str:
    if not data:
        return "new Uint8Array(0)"
    return "new Uint8Array([" + ", ".join(str(byte) for byte in data) + "])"


def _js_literal(value: Any) -> str:
    if isinstance(value, bool):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int):
        if value > 9007199254740991 or value < -9007199254740991:
            return json.dumps(str(value), ensure_ascii=False)
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (str, float)) or value is None:
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ", ".join(_js_literal(item) for item in value) + "]"
    if isinstance(value, dict):
        entries = ", ".join(
            f"{_js_str(str(key))}: {_js_literal(item)}" for key, item in value.items()
        )
        return "{" + entries + "}"
    return json.dumps(str(value), ensure_ascii=False)


def _pascal_name(value: str) -> str:
    parts = [part for part in _split_nonalnum(value) if part]
    if not parts:
        return "Tool"
    name = "".join(part[:1].upper() + part[1:] for part in parts)
    if name[0].isdigit():
        name = f"Tool{name}"
    return name


def _split_nonalnum(value: str) -> list[str]:
    out: list[str] = []
    current: list[str] = []
    for char in value:
        if char.isalnum():
            current.append(char)
        elif current:
            out.append("".join(current))
            current = []
    if current:
        out.append("".join(current))
    return out


def _render_ts_common_helpers(features: dict[str, bool]) -> list[str]:
    lines: list[str] = [
        "interface _HttpResult {",
        "  status: number;",
        "  headers: Record<string, string>;",
        "  body: Uint8Array;",
        "  finalUrl: string;",
        "}",
        "",
        "function _isRecord(value: unknown): value is Record<string, unknown> {",
        '  return typeof value === "object" && value !== null && !Array.isArray(value);',
        "}",
        "",
        "function _parseJsonPreserveBigInt(raw: string): unknown {",
        "  const reviver = ((",
        "    _key: string,",
        "    value: unknown,",
        "    context?: { source?: string },",
        "  ): unknown => {",
        "    if (",
        '      typeof value === "number" &&',
        "      context?.source !== undefined &&",
        "      /^-?\\d+$/.test(context.source) &&",
        "      !Number.isSafeInteger(value)",
        "    ) {",
        "      return context.source;",
        "    }",
        "    return value;",
        "  }) as unknown as (this: unknown, key: string, value: unknown) => unknown;",
        "  return JSON.parse(raw, reviver);",
        "}",
        "",
        "function _base_url(fallback: string): string {",
        '  const override = process.env["WIRE2MCP_BASE_URL"];',
        "  const value = override !== undefined && override.length > 0 ? override : fallback;",
        '  return value.replace(/\\/+$/, "");',
        "}",
        "",
        "function _to_query_value(value: unknown): string {",
        '  if (typeof value === "boolean") {',
        '    return value ? "true" : "false";',
        "  }",
        '  if (typeof value === "object" && value !== null) {',
        "    return JSON.stringify(value);",
        "  }",
        "  return String(value);",
        "}",
        "",
        "function _require_env(name: string, value: string | undefined): string {",
        "  if (value === undefined || value.length === 0) {",
        "    throw new Error(`Missing required environment variable: ${name}`);",
        "  }",
        "  return value;",
        "}",
        "",
        "function _require_arg<T>(value: T | undefined, name: string): T {",
        "  if (value === undefined) {",
        "    throw new Error(`Missing required argument: ${name}`);",
        "  }",
        "  return value;",
        "}",
        "",
        "function _has_header(headers: Record<string, string>, name: string): boolean {",
        "  return Object.keys(headers).some((key) => key.toLowerCase() === name);",
        "}",
        "",
        "async function _send(",
        "  method: string,",
        "  url: string,",
        "  headers: Record<string, string>,",
        "  body: Uint8Array,",
        "  _verifySsl: boolean,",
        "): Promise<_HttpResult> {",
        "  const response = await fetch(url, {",
        "    method,",
        "    headers,",
        "    body: body.byteLength > 0 ? (body as unknown as BodyInit) : undefined,",
        "  });",
        "  const responseHeaders: Record<string, string> = {};",
        "  response.headers.forEach((value, key) => {",
        "    responseHeaders[key.toLowerCase()] = value;",
        "  });",
        "  const responseBody = new Uint8Array(await response.arrayBuffer());",
        "  return {",
        "    status: response.status,",
        "    headers: responseHeaders,",
        "    body: responseBody,",
        "    finalUrl: response.url || url,",
        "  };",
        "}",
        "",
        "function _check_status(status: number, body: Uint8Array): void {",
        "  if (status >= 400) {",
        "    const text = new TextDecoder().decode(body);",
        "    throw new Error(`HTTP ${status}: ${text.slice(0, 500)}`);",
        "  }",
        "}",
        "",
        "function _decode_json_or_text(body: Uint8Array): unknown {",
        "  const text = new TextDecoder().decode(body);",
        "  if (text.length === 0) {",
        "    return null;",
        "  }",
        "  try {",
        "    return JSON.parse(text);",
        "  } catch {",
        "    return text;",
        "  }",
        "}",
        "",
        "function _bytes_to_base64(bytes: Uint8Array): string {",
        '  let binary = "";',
        "  for (let index = 0; index < bytes.length; index += 1) {",
        "    const byte = bytes[index];",
        "    if (byte !== undefined) {",
        "      binary += String.fromCharCode(byte);",
        "    }",
        "  }",
        "  return btoa(binary);",
        "}",
        "",
        "function _base64_to_bytes(value: string): Uint8Array {",
        '  const cleaned = value.replace(/\\s+/g, "");',
        "  if (cleaned.length === 0) {",
        "    return new Uint8Array(0);",
        "  }",
        "  const parts: string[] = [];",
        '  let current = "";',
        "  for (let index = 0; index < cleaned.length; index += 1) {",
        '    const char = cleaned[index] ?? "";',
        "    current += char;",
        '    if (char === "=" && current.length % 4 === 0) {',
        "      parts.push(current);",
        '      current = "";',
        "    }",
        "  }",
        "  if (current.length > 0) {",
        "    parts.push(current);",
        "  }",
        "  const chunks: Uint8Array[] = [];",
        "  for (const rawPart of parts) {",
        "    const padding = (4 - (rawPart.length % 4)) % 4;",
        '    const binary = atob(rawPart + "=".repeat(padding));',
        "    const out = new Uint8Array(binary.length);",
        "    for (let index = 0; index < binary.length; index += 1) {",
        "      out[index] = binary.charCodeAt(index);",
        "    }",
        "    chunks.push(out);",
        "  }",
        "  return _concat_bytes(chunks);",
        "}",
        "",
        "function _concat_bytes(chunks: readonly Uint8Array[]): Uint8Array {",
        "  let total = 0;",
        "  for (const chunk of chunks) {",
        "    total += chunk.length;",
        "  }",
        "  const out = new Uint8Array(total);",
        "  let offset = 0;",
        "  for (const chunk of chunks) {",
        "    out.set(chunk, offset);",
        "    offset += chunk.length;",
        "  }",
        "  return out;",
        "}",
        "",
    ]
    if features["set_nested"]:
        lines.extend(
            [
                "function _set_nested(target: Record<string, unknown>, path: string, value: unknown): void {",
                '  const parts = path.split(".");',
                "  let cursor = target;",
                "  for (let index = 0; index < parts.length - 1; index += 1) {",
                "    const part = parts[index];",
                "    if (part === undefined) {",
                "      continue;",
                "    }",
                "    const existing = cursor[part];",
                "    if (!_isRecord(existing)) {",
                "      const nested: Record<string, unknown> = {};",
                "      cursor[part] = nested;",
                "      cursor = nested;",
                "    } else {",
                "      cursor = existing;",
                "    }",
                "  }",
                "  const last = parts[parts.length - 1];",
                "  if (last !== undefined) {",
                "    cursor[last] = value;",
                "  }",
                "}",
                "",
            ]
        )
    if features["sse"]:
        lines.extend(
            [
                "function _parse_sse(text: string): Array<Record<string, unknown>> {",
                "  const events: Array<Record<string, unknown>> = [];",
                "  let eventType: string | null = null;",
                "  let dataLines: string[] = [];",
                "  let eventId: string | null = null;",
                "  let retry: number | null = null;",
                "  const flush = (): void => {",
                "    if (dataLines.length === 0 && eventType === null && eventId === null && retry === null) {",
                "      return;",
                "    }",
                '    const rawData = dataLines.join("\\n");',
                "    let parsed: unknown = rawData;",
                "    if (rawData.length > 0) {",
                "      try {",
                "        parsed = JSON.parse(rawData);",
                "      } catch {",
                "        parsed = rawData;",
                "      }",
                "    }",
                '    const item: Record<string, unknown> = { event: eventType ?? "message", data: parsed };',
                "    if (eventId !== null) {",
                '      item["id"] = eventId;',
                "    }",
                "    if (retry !== null) {",
                '      item["retry"] = retry;',
                "    }",
                "    events.push(item);",
                "    eventType = null;",
                "    dataLines = [];",
                "    eventId = null;",
                "    retry = null;",
                "  };",
                '  for (const rawLine of text.replace(/\\r\\n/g, "\\n").replace(/\\r/g, "\\n").split("\\n")) {',
                '    if (rawLine === "") {',
                "      flush();",
                "      continue;",
                "    }",
                '    if (rawLine.startsWith(":")) {',
                "      continue;",
                "    }",
                '    const colon = rawLine.indexOf(":");',
                '    const field = colon >= 0 ? rawLine.slice(0, colon) : rawLine;',
                "    let value = colon >= 0 ? rawLine.slice(colon + 1) : \"\";",
                '    if (value.startsWith(" ")) {',
                "      value = value.slice(1);",
                "    }",
                '    if (field === "event") {',
                "      eventType = value;",
                '    } else if (field === "data") {',
                "      dataLines.push(value);",
                '    } else if (field === "id") {',
                "      eventId = value;",
                '    } else if (field === "retry") {',
                "      const parsedRetry = Number.parseInt(value, 10);",
                "      retry = Number.isNaN(parsedRetry) ? null : parsedRetry;",
                "    }",
                "  }",
                "  flush();",
                "  return events;",
                "}",
                "",
            ]
        )
    if features["proto"]:
        lines.extend(
            [
                "function _to_bigint(value: unknown): bigint {",
                '  if (typeof value === "bigint") {',
                "    return value;",
                "  }",
                '  if (typeof value === "string") {',
                "    return BigInt(value.trim());",
                "  }",
                '  if (typeof value === "number") {',
                "    if (!Number.isFinite(value)) {",
                '      throw new Error("invalid integer value");',
                "    }",
                "    return BigInt(Math.trunc(value));",
                "  }",
                '  if (typeof value === "boolean") {',
                "    return value ? 1n : 0n;",
                "  }",
                "  return BigInt(Number(value));",
                "}",
                "",
                "function _encode_varint(value: unknown): Uint8Array {",
                '  const parsed = typeof value === "string"',
                "    ? BigInt(value.trim())",
                '    : typeof value === "bigint"',
                "      ? value",
                "      : _to_bigint(value);",
                "  let current = BigInt.asUintN(64, parsed);",
                "  const bytes: number[] = [];",
                "  while (current > 0x7fn) {",
                "    bytes.push(Number(current & 0x7fn) | 0x80);",
                "    current >>= 7n;",
                "  }",
                "  bytes.push(Number(current));",
                "  return new Uint8Array(bytes);",
                "}",
                "",
                "function _bigint_to_json_value(value: bigint): number | string {",
                "  const maxSafe = BigInt(Number.MAX_SAFE_INTEGER);",
                "  const minSafe = BigInt(Number.MIN_SAFE_INTEGER);",
                "  if (value >= minSafe && value <= maxSafe) {",
                "    return Number(value);",
                "  }",
                "  return value.toString();",
                "}",
                "",
                "function _encode_proto_scalar(",
                "  fieldNumber: number,",
                "  wireType: number,",
                "  kind: string,",
                "  spec: Record<string, unknown>,",
                "  value: unknown,",
                "): Uint8Array {",
                '  if (kind === "object" && _isRecord(value)) {',
                '    const nestedFields = spec["fields"];',
                "    const fields: Record<string, unknown> = _isRecord(nestedFields) ? nestedFields : {};",
                "    const payload = _encode_proto_fields(value, fields);",
                "    return _concat_bytes([",
                "      _encode_varint((fieldNumber << 3) | 2),",
                "      _encode_varint(payload.length),",
                "      payload,",
                "    ]);",
                "  }",
                "  if (wireType === 0) {",
                "    const header = _encode_varint(fieldNumber << 3);",
                '    const scalar = kind === "boolean" ? (value ? 1n : 0n) : _to_bigint(value);',
                "    return _concat_bytes([header, _encode_varint(scalar)]);",
                "  }",
                "  if (wireType === 1) {",
                "    const header = _encode_varint((fieldNumber << 3) | 1);",
                "    const fixed = new Uint8Array(8);",
                "    const view = new DataView(fixed.buffer);",
                '    if (kind === "number") {',
                "      view.setFloat64(0, Number(value), true);",
                "    } else {",
                "      const numeric = BigInt.asUintN(64, _to_bigint(value));",
                "      view.setUint32(0, Number(numeric & 0xffffffffn), true);",
                "      view.setUint32(4, Number((numeric >> 32n) & 0xffffffffn), true);",
                "    }",
                "    return _concat_bytes([header, fixed]);",
                "  }",
                "  if (wireType === 5) {",
                "    const header = _encode_varint((fieldNumber << 3) | 5);",
                "    const fixed = new Uint8Array(4);",
                "    const view = new DataView(fixed.buffer);",
                '    if (kind === "number") {',
                "      view.setFloat32(0, Number(value), true);",
                "    } else {",
                "      const numeric = BigInt.asUintN(32, _to_bigint(value));",
                "      view.setUint32(0, Number(numeric), true);",
                "    }",
                "    return _concat_bytes([header, fixed]);",
                "  }",
                "  let payload: Uint8Array;",
                "  if (value instanceof Uint8Array) {",
                "    payload = value;",
                '  } else if (kind === "bytes" && typeof value === "string") {',
                "    payload = _base64_to_bytes(value);",
                '  } else if (typeof value === "string") {',
                "    payload = new TextEncoder().encode(value);",
                "  } else {",
                "    payload = new TextEncoder().encode(JSON.stringify(value));",
                "  }",
                "  return _concat_bytes([",
                "    _encode_varint((fieldNumber << 3) | 2),",
                "    _encode_varint(payload.length),",
                "    payload,",
                "  ]);",
                "}",
                "",
                "function _encode_proto_fields(",
                "  values: Record<string, unknown>,",
                "  fields: Record<string, unknown>,",
                "): Uint8Array {",
                "  const chunks: Uint8Array[] = [];",
                "  for (const [name, value] of Object.entries(values)) {",
                "    if (value === null || value === undefined) {",
                "      continue;",
                "    }",
                "    const spec = fields[name];",
                "    if (!_isRecord(spec)) {",
                "      continue;",
                "    }",
                '    const fieldNumber = Number(spec["field"] ?? 0);',
                '    const wireType = Number(spec["wire_type"] ?? 2);',
                '    const kind = String(spec["kind"] ?? "any");',
                '    if (kind === "array") {',
                "      const items: unknown[] = Array.isArray(value) ? value : [value];",
                '      const itemKind = String(spec["item_kind"] ?? "any");',
                '      if (wireType === 2 && (itemKind === "integer" || itemKind === "number" || itemKind === "boolean")) {',
                "        const packedParts: Uint8Array[] = [];",
                "        for (const item of items) {",
                '          if (itemKind === "boolean") {',
                "            packedParts.push(_encode_varint(item ? 1 : 0));",
                '          } else if (itemKind === "integer") {',
                "            packedParts.push(_encode_varint(item));",
                "          } else {",
                "            const fixed = new Uint8Array(8);",
                "            new DataView(fixed.buffer).setFloat64(0, Number(item), true);",
                "            packedParts.push(fixed);",
                "          }",
                "        }",
                "        const packed = _concat_bytes(packedParts);",
                "        chunks.push(_encode_varint((fieldNumber << 3) | 2));",
                "        chunks.push(_encode_varint(packed.length));",
                "        chunks.push(packed);",
                "      } else {",
                "        for (const item of items) {",
                "          chunks.push(_encode_proto_scalar(fieldNumber, wireType, itemKind, spec, item));",
                "        }",
                "      }",
                "      continue;",
                "    }",
                "    chunks.push(_encode_proto_scalar(fieldNumber, wireType, kind, spec, value));",
                "  }",
                "  return _concat_bytes(chunks);",
                "}",
                "",
                "function _decode_varint(data: Uint8Array, start: number): [bigint, number] {",
                "  let result = 0n;",
                "  let shift = 0n;",
                "  let position = start;",
                "  while (position < data.length) {",
                "    const byte = data[position];",
                "    if (byte === undefined) {",
                "      break;",
                "    }",
                "    position += 1;",
                "    result |= BigInt(byte & 0x7f) << shift;",
                "    if ((byte & 0x80) === 0) {",
                "      return [result, position];",
                "    }",
                "    shift += 7n;",
                "    if (shift > 63n) {",
                '      throw new Error("varint too long");',
                "    }",
                "  }",
                '  throw new Error("truncated varint");',
                "}",
                "",
                "function _strip_pb_fields(raw: Uint8Array, skipNumbers: Set<number>): Uint8Array {",
                "  if (raw.length === 0 || skipNumbers.size === 0) {",
                "    return raw;",
                "  }",
                "  const kept: Uint8Array[] = [];",
                "  let position = 0;",
                "  try {",
                "    while (position < raw.length) {",
                "      const start = position;",
                "      const decodedKey = _decode_varint(raw, position);",
                "      const key = Number(decodedKey[0]);",
                "      position = decodedKey[1];",
                "      const fieldNumber = Math.floor(key / 8);",
                "      const wireType = key & 7;",
                "      if (fieldNumber === 0) {",
                "        return raw;",
                "      }",
                "      if (wireType === 0) {",
                "        position = _decode_varint(raw, position)[1];",
                "      } else if (wireType === 1) {",
                "        position += 8;",
                "      } else if (wireType === 2) {",
                "        const decodedLength = _decode_varint(raw, position);",
                "        position = decodedLength[1] + Number(decodedLength[0]);",
                "      } else if (wireType === 5) {",
                "        position += 4;",
                "      } else {",
                "        return raw;",
                "      }",
                "      if (position > raw.length) {",
                "        return raw;",
                "      }",
                "      if (!skipNumbers.has(fieldNumber)) {",
                "        kept.push(raw.slice(start, position));",
                "      }",
                "    }",
                "    return _concat_bytes(kept);",
                "  } catch {",
                "    return raw;",
                "  }",
                "}",
                "",
                "function _merge_proto_fields(",
                "  base: Uint8Array,",
                "  values: Record<string, unknown>,",
                "  fields: Record<string, unknown>,",
                "): Uint8Array {",
                "  if (base.length === 0) {",
                "    return _encode_proto_fields(values, fields);",
                "  }",
                "  const skip = new Set<number>();",
                "  for (const [name, value] of Object.entries(values)) {",
                "    if (value === null || value === undefined) {",
                "      continue;",
                "    }",
                "    const spec = fields[name];",
                "    if (!_isRecord(spec)) {",
                "      continue;",
                "    }",
                '    const fieldNumber = Number(spec["field"] ?? 0);',
                "    if (Number.isInteger(fieldNumber) && fieldNumber > 0) {",
                "      skip.add(fieldNumber);",
                "    }",
                "  }",
                "  return _concat_bytes([_strip_pb_fields(base, skip), _encode_proto_fields(values, fields)]);",
                "}",
                "",
                "function _decode_proto(data: Uint8Array): Array<Record<string, unknown>> {",
                "  const fields: Array<Record<string, unknown>> = [];",
                "  let position = 0;",
                "  try {",
                "    while (position < data.length) {",
                "      const decodedKey = _decode_varint(data, position);",
                "      const key = Number(decodedKey[0]);",
                "      position = decodedKey[1];",
                "      const fieldNumber = Math.floor(key / 8);",
                "      const wireType = key & 7;",
                "      if (fieldNumber === 0) {",
                '        throw new Error("field number 0");',
                "      }",
                "      const entry: Record<string, unknown> = { field: fieldNumber, wire_type: wireType };",
                "      if (wireType === 0) {",
                "        const decodedValue = _decode_varint(data, position);",
                '        entry["value"] = _bigint_to_json_value(decodedValue[0]);',
                "        position = decodedValue[1];",
                "      } else if (wireType === 1) {",
                "        if (position + 8 > data.length) {",
                '          throw new Error("truncated fixed64");',
                "        }",
                "        const slice = data.slice(position, position + 8);",
                "        position += 8;",
                "        const view = new DataView(slice.buffer, slice.byteOffset, slice.byteLength);",
                '        entry["value"] = view.getFloat64(0, true);',
                "        const low = BigInt(view.getUint32(0, true));",
                "        const high = BigInt(view.getUint32(4, true));",
                '        entry["uint64"] = _bigint_to_json_value(low + (high << 32n));',
                "      } else if (wireType === 2) {",
                "        const decodedLength = _decode_varint(data, position);",
                "        const length = Number(decodedLength[0]);",
                "        position = decodedLength[1];",
                "        if (position + length > data.length) {",
                '          throw new Error("truncated length-delimited field");',
                "        }",
                "        const payload = data.slice(position, position + length);",
                "        position += length;",
                '        entry["base64"] = _bytes_to_base64(payload);',
                "        let text: string | null = null;",
                "        try {",
                '          text = new TextDecoder("utf-8", { fatal: true }).decode(payload);',
                "        } catch {",
                "          text = null;",
                "        }",
                "        if (text !== null && /^[\\x20-\\x7e\\n\\r\\t]*$/.test(text)) {",
                '          entry["text"] = text;',
                "        }",
                "        if (payload.length > 0) {",
                "          const nested = _decode_proto(payload);",
                "          if (nested.length > 0) {",
                '            entry["message"] = nested;',
                "          }",
                "        }",
                "      } else if (wireType === 5) {",
                "        if (position + 4 > data.length) {",
                '          throw new Error("truncated fixed32");',
                "        }",
                "        const slice = data.slice(position, position + 4);",
                "        position += 4;",
                "        const view = new DataView(slice.buffer, slice.byteOffset, slice.byteLength);",
                '        entry["value"] = view.getFloat32(0, true);',
                '        entry["uint32"] = view.getUint32(0, true);',
                "      } else {",
                '        throw new Error(`unsupported wire type ${wireType}`);',
                "      }",
                "      fields.push(entry);",
                "    }",
                "  } catch {",
                "    return fields;",
                "  }",
                "  return fields;",
                "}",
                "",
            ]
        )
    if features["grpc"]:
        lines.extend(
            [
                "function _grpc_frame(payload: Uint8Array): Uint8Array {",
                "  const header = new Uint8Array(5);",
                "  header[0] = 0;",
                "  header[1] = (payload.length >>> 24) & 0xff;",
                "  header[2] = (payload.length >>> 16) & 0xff;",
                "  header[3] = (payload.length >>> 8) & 0xff;",
                "  header[4] = payload.length & 0xff;",
                "  return _concat_bytes([header, payload]);",
                "}",
                "",
                "interface _GrpcDecoded {",
                "  frames: Array<Record<string, unknown>>;",
                "  trailers: Record<string, string>;",
                "  raw: Uint8Array;",
                "}",
                "",
                "function _decode_grpc_frames(rawInput: Uint8Array, isText: boolean): _GrpcDecoded {",
                "  let raw = rawInput;",
                "  if (isText) {",
                '    raw = _base64_to_bytes(new TextDecoder().decode(raw));',
                "  }",
                "  const frames: Array<Record<string, unknown>> = [];",
                "  const trailers: Record<string, string> = {};",
                "  let position = 0;",
                "  while (position + 5 <= raw.length) {",
                "    const flags = raw[position] ?? 0;",
                "    const length =",
                "      ((raw[position + 1] ?? 0) << 24) |",
                "      ((raw[position + 2] ?? 0) << 16) |",
                "      ((raw[position + 3] ?? 0) << 8) |",
                "      (raw[position + 4] ?? 0);",
                "    position += 5;",
                "    let payload = raw.slice(position, position + length);",
                "    position += length;",
                "    const compressed = (flags & 1) === 1;",
                "    const isTrailer = (flags & 0x80) === 0x80;",
                "    if (compressed) {",
                "      try {",
                '        const zlib = process.getBuiltinModule("node:zlib") as {',
                "          gunzipSync(data: Uint8Array): Uint8Array;",
                "        };",
                "        payload = new Uint8Array(zlib.gunzipSync(payload));",
                "      } catch {",
                "        // Keep raw payload when decompression fails.",
                "      }",
                "    }",
                "    const entry: Record<string, unknown> = {",
                "      flags,",
                "      compressed,",
                "      is_trailer: isTrailer,",
                "      payload_base64: _bytes_to_base64(payload),",
                "    };",
                "    if (isTrailer) {",
                "      const text = new TextDecoder().decode(payload);",
                '      for (const line of text.replace(/\\r\\n/g, "\\n").split("\\n")) {',
                '        const colon = line.indexOf(":");',
                "        if (colon >= 0) {",
                "          trailers[line.slice(0, colon).trim()] = line.slice(colon + 1).trim();",
                "        }",
                "      }",
                '      entry["trailers"] = { ...trailers };',
                "    } else {",
                '      entry["protobuf"] = _decode_proto(payload);',
                "    }",
                "    frames.push(entry);",
                "  }",
                "  return { frames, trailers, raw };",
                "}",
                "",
            ]
        )
    if features["projection"]:
        lines.extend(
            [
                "function _project_response(data: unknown, fields: readonly string[]): unknown {",
                "  if (fields.length === 0) {",
                "    return data;",
                "  }",
                "  if (Array.isArray(data)) {",
                "    return data.map((item) => _project_response(item, fields));",
                "  }",
                "  if (!_isRecord(data)) {",
                "    return data;",
                "  }",
                "  const out: Record<string, unknown> = {};",
                "  for (const path of fields) {",
                '    _copy_path(data, out, path.split("."));',
                "  }",
                "  return out;",
                "}",
                "",
                "function _copy_path(",
                "  source: unknown,",
                "  target: Record<string, unknown>,",
                "  parts: readonly string[],",
                "): void {",
                "  if (parts.length === 0 || !_isRecord(source)) {",
                "    return;",
                "  }",
                "  const head = parts[0];",
                "  if (head === undefined || !(head in source)) {",
                "    return;",
                "  }",
                "  const value = source[head];",
                "  if (parts.length === 1) {",
                "    target[head] = value;",
                "    return;",
                "  }",
                "  if (Array.isArray(value)) {",
                '    const tail = parts.slice(1).join(".");',
                "    target[head] = value.map((item) => _project_response(item, [tail]));",
                "    return;",
                "  }",
                "  const existing = target[head];",
                "  const child: Record<string, unknown> = _isRecord(existing) ? existing : {};",
                "  _copy_path(value, child, parts.slice(1));",
                "  target[head] = child;",
                "}",
                "",
            ]
        )
    if features["signer"] or features["auth_refresh"]:
        lines.extend(
            [
                "interface _SpawnSyncResult {",
                "  stdout?: string | null;",
                "  status?: number | null;",
                "  error?: Error;",
                "}",
                "",
                "interface _ChildProcessModule {",
                "  spawnSync(",
                "    command: string,",
                "    args: readonly string[],",
                "    options: { input: string; encoding: string },",
                "  ): _SpawnSyncResult;",
                "}",
                "",
                "function _split_command(command: string): string[] {",
                "  const parts: string[] = [];",
                '  let current = "";',
                '  let quote: string | null = null;',
                "  for (let index = 0; index < command.length; index += 1) {",
                '    const ch = command[index] ?? "";',
                "    if (quote !== null) {",
                "      if (ch === quote) {",
                "        quote = null;",
                '      } else if (ch === "\\\\" && quote === \'"\' && index + 1 < command.length) {',
                "        index += 1;",
                '        current += command[index] ?? "";',
                "      } else {",
                "        current += ch;",
                "      }",
                "      continue;",
                "    }",
                '    if (ch === \'"\' || ch === "\'") {',
                "      quote = ch;",
                '    } else if (/\\s/.test(ch)) {',
                "      if (current.length > 0) {",
                "        parts.push(current);",
                '        current = "";',
                "      }",
                "    } else {",
                "      current += ch;",
                "    }",
                "  }",
                "  if (current.length > 0) {",
                "    parts.push(current);",
                "  }",
                "  return parts;",
                "}",
                "",
            ]
        )
    if features["auth_refresh"]:
        lines.extend(
            [
                "interface _FsStatResult {",
                "  mtimeMs: number;",
                "}",
                "",
                "interface _FsModule {",
                "  existsSync(path: string): boolean;",
                "  statSync(path: string): _FsStatResult;",
                "  readFileSync(path: string, encoding: string): string;",
                "}",
                "",
                'const _ENV_FILE_STATE: { path: string; mtimeMs: number } = { path: "", mtimeMs: -1 };',
                "",
                "function _parse_env_line(rawLine: string): [string, string] | null {",
                "  let line = rawLine.trim();",
                '  if (line.length === 0 || line.startsWith("#")) {',
                "    return null;",
                "  }",
                '  if (line.startsWith("export ")) {',
                "    line = line.slice(7).trim();",
                "  }",
                '  const eq = line.indexOf("=");',
                "  if (eq <= 0) {",
                "    return null;",
                "  }",
                "  const key = line.slice(0, eq).trim();",
                "  let value = line.slice(eq + 1).trim();",
                "  if (key.length === 0) {",
                "    return null;",
                "  }",
                "  if (",
                "    value.length >= 2 &&",
                '    ((value.startsWith(\'"\') && value.endsWith(\'"\')) ||',
                '      (value.startsWith("\'") && value.endsWith("\'")))',
                "  ) {",
                "    const quoteChar = value[0];",
                "    let inner = value.slice(1, -1);",
                '    if (quoteChar === \'"\') {',
                '      inner = inner.replace(/\\\\n/g, "\\n").replace(/\\\\r/g, "\\r").replace(/\\\\"/g, \'"\').replace(/\\\\\\\\/g, "\\\\");',
                "    } else {",
                '      inner = inner.replace(/\'\\\\\'\'/g, "\'");',
                "    }",
                "    value = inner;",
                "  }",
                "  return [key, value];",
                "}",
                "",
                "function _reload_env_file(force = false): void {",
                '  const envPath = (process.env["WIRE2MCP_ENV_FILE"] ?? "").trim();',
                "  if (envPath.length === 0) {",
                "    return;",
                "  }",
                '  const fs = process.getBuiltinModule("node:fs") as _FsModule;',
                "  if (!fs.existsSync(envPath)) {",
                "    return;",
                "  }",
                "  let mtimeMs = -1;",
                "  try {",
                "    mtimeMs = fs.statSync(envPath).mtimeMs;",
                "  } catch {",
                "    return;",
                "  }",
                "  if (!force && _ENV_FILE_STATE.path === envPath && _ENV_FILE_STATE.mtimeMs === mtimeMs) {",
                "    return;",
                "  }",
                '  const content = fs.readFileSync(envPath, "utf8");',
                '  for (const rawLine of content.split(/\\r?\\n/)) {',
                "    const parsed = _parse_env_line(rawLine);",
                "    if (parsed !== null) {",
                "      process.env[parsed[0]] = parsed[1];",
                "    }",
                "  }",
                "  _ENV_FILE_STATE.path = envPath;",
                "  _ENV_FILE_STATE.mtimeMs = mtimeMs;",
                "}",
                "",
                "function _should_refresh_auth(",
                "  status: number,",
                "  headers: Record<string, string>,",
                "  requestUrl: string,",
                "  finalUrl: string,",
                "  body: Uint8Array,",
                "): boolean {",
                "  if (status === 401 || status === 403) {",
                "    return true;",
                "  }",
                '  const tokens = ["login", "passport", "signin", "auth"];',
                "  if (status >= 300 && status < 400) {",
                '    const location = (headers["location"] ?? "").toLowerCase();',
                "    if (tokens.some((tok) => location.includes(tok))) {",
                "      return true;",
                "    }",
                "  }",
                "  if (finalUrl !== requestUrl) {",
                "    const lowerFinal = finalUrl.toLowerCase();",
                "    const lowerReq = requestUrl.toLowerCase();",
                "    if (tokens.some((tok) => lowerFinal.includes(tok) && !lowerReq.includes(tok))) {",
                "      return true;",
                "    }",
                "  }",
                '  const pattern = (process.env["WIRE2MCP_AUTH_FAILURE_REGEX"] ?? "").trim();',
                "  if (pattern.length > 0 && body.byteLength > 0) {",
                "    try {",
                "      return new RegExp(pattern).test(new TextDecoder().decode(body));",
                "    } catch {",
                "      return false;",
                "    }",
                "  }",
                "  return false;",
                "}",
                "",
                "function _run_auth_refresh(",
                "  toolName: string,",
                "  status: number,",
                "  url: string,",
                "  headers: Record<string, string>,",
                "  finalUrl: string,",
                "): boolean {",
                '  const command = (process.env["WIRE2MCP_AUTH_REFRESH_CMD"] ?? "").trim();',
                "  if (command.length === 0) {",
                "    return false;",
                "  }",
                "  const parts = _split_command(command);",
                "  const executable = parts[0];",
                "  if (executable === undefined) {",
                "    return false;",
                "  }",
                '  const childProcess = process.getBuiltinModule("node:child_process") as _ChildProcessModule;',
                "  const payload = {",
                "    tool: toolName,",
                "    status,",
                "    url,",
                '    location: headers["location"] ?? (finalUrl !== url ? finalUrl : ""),',
                '    env_file: process.env["WIRE2MCP_ENV_FILE"] ?? "",',
                "  };",
                "  const completed = childProcess.spawnSync(executable, parts.slice(1), {",
                "    input: JSON.stringify(payload),",
                '    encoding: "utf8",',
                "  });",
                "  if (completed.error !== undefined || completed.status !== 0) {",
                "    return false;",
                "  }",
                '  const stdout = (completed.stdout ?? "").trim();',
                "  if (stdout.length > 0) {",
                "    try {",
                "      const parsed: unknown = JSON.parse(stdout);",
                '      if (_isRecord(parsed) && _isRecord(parsed["env"])) {',
                '        for (const [key, value] of Object.entries(parsed["env"])) {',
                "          process.env[key] = String(value);",
                "        }",
                "      }",
                "    } catch {",
                "      // Ignore non-JSON stdout; command may have updated WIRE2MCP_ENV_FILE directly.",
                "    }",
                "  }",
                "  _reload_env_file(true);",
                "  return true;",
                "}",
                "",
            ]
        )
    if features["signer"]:
        lines.extend(
            [
                "export interface SignedRequest {",
                "  method: string;",
                "  url: string;",
                "  headers: Record<string, string>;",
                "  bodyBase64: string;",
                "}",
                "",
                "export type SignerHook = (request: SignedRequest) => SignedRequest | Promise<SignedRequest>;",
                "",
                "let _SIGNER_HOOK: SignerHook | null = null;",
                "",
                "export function setSignerHook(hook: SignerHook | null): void {",
                "  _SIGNER_HOOK = hook;",
                "}",
                "",
                "function _signer_from_command(): SignerHook | null {",
                '  const command = process.env["WIRE2MCP_SIGNER_CMD"];',
                "  if (command === undefined || command.length === 0) {",
                "    return null;",
                "  }",
                "  return (request: SignedRequest): SignedRequest => {",
                "    const parts = _split_command(command);",
                "    const executable = parts[0];",
                "    if (executable === undefined) {",
                '      throw new Error("WIRE2MCP_SIGNER_CMD is empty");',
                "    }",
                '    const childProcess = process.getBuiltinModule("node:child_process") as _ChildProcessModule;',
                "    const payload = {",
                "      method: request.method,",
                "      url: request.url,",
                "      headers: request.headers,",
                '      body: new TextDecoder().decode(_base64_to_bytes(request.bodyBase64)),',
                "      body_base64: request.bodyBase64,",
                "    };",
                "    const completed = childProcess.spawnSync(executable, parts.slice(1), {",
                "      input: JSON.stringify(payload),",
                '      encoding: "utf8",',
                "    });",
                "    if (completed.error !== undefined) {",
                "      throw completed.error;",
                "    }",
                "    if (completed.status !== 0) {",
                "      throw new Error(`Signer command exited with status ${completed.status ?? -1}`);",
                "    }",
                '    const parsed: unknown = JSON.parse(completed.stdout ?? "{}");',
                "    const result: Record<string, unknown> = _isRecord(parsed) ? parsed : {};",
                "    const headers: Record<string, string> = { ...request.headers };",
                '    const rawHeaders = result["headers"];',
                "    if (_isRecord(rawHeaders)) {",
                "      for (const [key, value] of Object.entries(rawHeaders)) {",
                "        headers[key] = String(value);",
                "      }",
                "    }",
                "    let bodyBase64 = request.bodyBase64;",
                '    if (typeof result["body_base64"] === "string") {',
                '      bodyBase64 = result["body_base64"];',
                '    } else if (typeof result["body"] === "string") {',
                '      bodyBase64 = _bytes_to_base64(new TextEncoder().encode(result["body"]));',
                "    }",
                "    return { method: request.method, url: request.url, headers, bodyBase64 };",
                "  };",
                "}",
                "",
                "async function _apply_signer(",
                "  request: SignedRequest,",
                "  signer: SignerHook | null,",
                "  endpoint: string,",
                "): Promise<SignedRequest> {",
                "  const hook = signer ?? _SIGNER_HOOK ?? _signer_from_command();",
                "  if (hook === null) {",
                "    throw new Error(",
                "      `Endpoint ${endpoint} requires a dynamic request signature. Set WIRE2MCP_SIGNER_CMD or call setSignerHook().`,",
                "    );",
                "  }",
                "  return await hook(request);",
                "}",
                "",
            ]
        )
    return lines


def _ts_param_access(name: str) -> str:
    return f"args[{json.dumps(name)}]"


def _render_ts_endpoint(
    spec: EndpointSpec,
    config: ExportConfig,
    function_name: str,
    interface_name: str,
    param_vars: dict[str, str],
    spec_bindings: dict[tuple[str, str], SecretBinding],
    features: dict[str, bool],
) -> tuple[list[str], list[str], list[str]]:
    tool_name = effective_tool_name(spec, config)
    secret_values = spec_secret_literals(spec)
    dynamics = is_dynamic_signature(spec)
    signer_support = dynamics and config.signer_hook
    response_fields = response_fields_for_spec(spec, config)
    use_projection = bool(response_fields)

    lines: list[str] = []
    lines.append(f"export interface {interface_name} {{")
    for param in spec.params:
        if param.kind != "variable":
            continue
        optional = "?" if not param.required else ""
        key = ts_property_key(param.name)
        lines.append(
            f"  {key}{optional}: {ts_type_for_schema(param.schema)};"
        )
    lines.append("}")
    lines.append("")
    if dynamics:
        reason = _sanitize_comment(dynamic_signature_details(spec))
        lines.append(
            f"// WARNING: {_sanitize_comment(tool_name)} requires a dynamic request signature; {reason}."
        )
        lines.append(
            "// Configure a SignerHook or the WIRE2MCP_SIGNER_CMD external signer command."
        )
    if spec.protocol == "sse":
        return_type = "unknown" if use_projection else "Array<Record<string, unknown>>"
    elif spec.protocol in {"protobuf", "grpc", "grpc-web", "grpc-web-text", "binary"}:
        return_type = "unknown" if use_projection else "Record<string, unknown>"
    elif spec.protocol == "text":
        return_type = "unknown" if use_projection else "string"
    elif spec.protocol == "empty":
        return_type = "null"
    else:
        return_type = "unknown"
    if signer_support:
        lines.append(
            f"export async function {function_name}(args: {interface_name}, signer: SignerHook | null = null): Promise<{return_type}> {{"
        )
    else:
        lines.append(
            f"export async function {function_name}(args: {interface_name}): Promise<{return_type}> {{"
        )
    body: list[str] = []

    for param in spec.params:
        if param.kind != "variable":
            continue
        var_name = param_vars[param.name]
        access = _ts_param_access(param.name)
        if param.required:
            body.append(
                f"  const {var_name} = _require_arg({access}, {_js_str(param.name)});"
            )
        elif default_value_for_param(param, secret_values) is not None:
            safe_default = default_value_for_param(param, secret_values)
            body.append(
                f"  const {var_name} = {access} === undefined ? {_js_literal(safe_default)} : {access};"
            )
        else:
            body.append(f"  const {var_name} = {access};")

    has_credentials = any(param.kind == "credential" for param in spec.params)
    req_start = len(body)
    path_params = [p for p in spec.params if p.location == "path"]
    path_literal = sanitize_path_template(spec)
    for param in path_params:
        if param.kind == "constant":
            value = constant_value(param, secret_values)
            if value is not None:
                path_literal = path_literal.replace("{" + param.name + "}", str(value))
    if not path_literal.startswith("/"):
        path_literal = "/" + path_literal
    body.append(f"  let path = {_js_str(path_literal)};")
    for param in path_params:
        placeholder = "{" + param.name + "}"
        if param.kind == "credential":
            env_var = _binding_env(spec_bindings, param)
            expr = f'_require_env({_js_str(env_var)}, process.env[{_js_str(env_var)}])'
            body.append(
                f"  path = path.replace({_js_str(placeholder)}, encodeURIComponent({expr}));"
            )
        elif param.kind == "variable":
            var_name = param_vars[param.name]
            body.append(
                f"  path = path.replace({_js_str(placeholder)}, encodeURIComponent(String({var_name})));"
            )

    constant_query = [p for p in spec.params if p.location == "query" and p.kind == "constant"]
    variable_query = [p for p in spec.params if p.location == "query" and p.kind == "variable"]
    credential_query = [p for p in spec.params if p.location == "query" and p.kind == "credential"]
    has_query = bool(constant_query or variable_query or credential_query)
    if has_query:
        body.append("  const query: Record<string, string> = {};")
        for param in constant_query:
            value = constant_value(param, secret_values)
            if value is not None:
                body.append(
                    f"  query[{_js_str(param.name)}] = _to_query_value({_js_literal(value)});"
                )
        for param in credential_query:
            env_var = _binding_env(spec_bindings, param)
            body.append(
                f"  query[{_js_str(param.name)}] = _require_env({_js_str(env_var)}, process.env[{_js_str(env_var)}]);"
            )
        for param in variable_query:
            var_name = param_vars[param.name]
            guard = (not param.required) or param.schema.nullable
            assignment = f"  query[{_js_str(param.name)}] = _to_query_value({var_name});"
            if guard:
                body.append(f"  if ({var_name} !== undefined && {var_name} !== null) {{")
                body.append("  " + assignment)
                body.append("  }")
            else:
                body.append(assignment)

    body.append("  let headers: Record<string, string> = {};")
    for param in spec.params:
        if param.location != "header" or param.kind != "constant":
            continue
        value = constant_value(param)
        if value is not None:
            body.append(
                f"  headers[{_js_str(param.name)}] = {_js_str(str(value))};"
            )
    for param in spec.params:
        if param.location != "header" or param.kind != "credential":
            continue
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
        expr = f'_require_env({_js_str(env_var)}, process.env[{_js_str(env_var)}])'
        if prefix:
            body.append(
                f"  headers[{_js_str(param.name)}] = {_js_str(prefix)} + {expr};"
            )
        else:
            body.append(f"  headers[{_js_str(param.name)}] = {expr};")
    for param in spec.params:
        if param.location != "header" or param.kind != "variable":
            continue
        var_name = param_vars[param.name]
        guard = (not param.required) or param.schema.nullable
        assignment = f"  headers[{_js_str(param.name)}] = _to_query_value({var_name});"
        if guard:
            body.append(f"  if ({var_name} !== undefined && {var_name} !== null) {{")
            body.append("  " + assignment)
            body.append("  }")
        else:
            body.append(assignment)

    constant_cookies = [p for p in spec.params if p.location == "cookie" and p.kind == "constant"]
    variable_cookies = [p for p in spec.params if p.location == "cookie" and p.kind == "variable"]
    credential_cookies = [p for p in spec.params if p.location == "cookie" and p.kind == "credential"]
    has_cookies = bool(constant_cookies or variable_cookies or credential_cookies)
    if has_cookies:
        body.append("  const cookies: Record<string, string> = {};")
        for param in constant_cookies:
            value = constant_value(param)
            if value is not None:
                body.append(
                    f"  cookies[{_js_str(param.name)}] = _to_query_value({_js_literal(value)});"
                )
        for param in credential_cookies:
            env_var = _binding_env(spec_bindings, param)
            body.append(
                f"  cookies[{_js_str(param.name)}] = _require_env({_js_str(env_var)}, process.env[{_js_str(env_var)}]);"
            )
        for param in variable_cookies:
            var_name = param_vars[param.name]
            guard = (not param.required) or param.schema.nullable
            assignment = f"  cookies[{_js_str(param.name)}] = _to_query_value({var_name});"
            if guard:
                body.append(f"  if ({var_name} !== undefined && {var_name} !== null) {{")
                body.append("  " + assignment)
                body.append("  }")
            else:
                body.append(assignment)
        body.append(
            '  headers["Cookie"] = Object.entries(cookies).map(([key, value]) => `${key}=${value}`).join("; ");'
        )

    body_params = [p for p in spec.params if p.location == "body"]
    body.append("  let body: Uint8Array = new Uint8Array(0);")
    body_content_type = protocol_body_content_type(spec.protocol, spec.request_content_type)
    expects_body = (
        spec.protocol
        in {"graphql", "form", "protobuf", "grpc", "grpc-web", "grpc-web-text"}
        or any(p.location == "body" for p in spec.params)
        or (spec.method.upper() not in {"GET", "HEAD"} and bool(spec.sample_request_body_raw))
    )
    body_declared = False

    if spec.protocol == "graphql":
        body.append("  const variables: Record<string, unknown> = {};")
        for param in body_params:
            gql_name = graphql_variable_name(param.name)
            if param.kind == "constant":
                value = constant_value(param)
                if value is not None:
                    if "." in gql_name:
                        body.append(
                            f"  _set_nested(variables, {_js_str(gql_name)}, {_js_literal(value)});"
                        )
                    else:
                        body.append(
                            f"  variables[{_js_str(gql_name)}] = {_js_literal(value)};"
                        )
            elif param.kind == "credential":
                env_var = _binding_env(spec_bindings, param)
                expr = f'_require_env({_js_str(env_var)}, process.env[{_js_str(env_var)}])'
                if "." in gql_name:
                    body.append(
                        f"  _set_nested(variables, {_js_str(gql_name)}, {expr});"
                    )
                else:
                    body.append(f"  variables[{_js_str(gql_name)}] = {expr};")
            elif param.kind == "variable":
                var_name = param_vars[param.name]
                guard = (not param.required) or param.schema.nullable
                if "." in gql_name:
                    assignment = f"  _set_nested(variables, {_js_str(gql_name)}, {var_name});"
                else:
                    assignment = f"  variables[{_js_str(gql_name)}] = {var_name};"
                if guard:
                    body.append(
                        f"  if ({var_name} !== undefined && {var_name} !== null) {{"
                    )
                    body.append("  " + assignment)
                    body.append("  }")
                else:
                    body.append(assignment)
        payload_fields = [f"query: {_js_str(sanitize_graphql_query(spec))}"]
        if spec.graphql_operation:
            payload_fields.append(
                f"operationName: {_js_str(spec.graphql_operation)}"
            )
        payload_fields.append("variables")
        body.append(
            "  const payload: Record<string, unknown> = { "
            + ", ".join(payload_fields)
            + " };"
        )
        body.append(
            "  body = new TextEncoder().encode(JSON.stringify(payload));"
        )
        body_declared = True
    elif spec.protocol == "form":
        body.append("  const form: Record<string, string> = {};")
        for param in body_params:
            if param.kind == "constant":
                value = constant_value(param)
                if value is not None:
                    body.append(
                        f"  form[{_js_str(param.name)}] = _to_query_value({_js_literal(value)});"
                    )
            elif param.kind == "credential":
                env_var = _binding_env(spec_bindings, param)
                body.append(
                    f"  form[{_js_str(param.name)}] = _require_env({_js_str(env_var)}, process.env[{_js_str(env_var)}]);"
                )
            elif param.kind == "variable":
                var_name = param_vars[param.name]
                guard = (not param.required) or param.schema.nullable
                assignment = f"  form[{_js_str(param.name)}] = _to_query_value({var_name});"
                if guard:
                    body.append(
                        f"  if ({var_name} !== undefined && {var_name} !== null) {{"
                    )
                    body.append("  " + assignment)
                    body.append("  }")
                else:
                    body.append(assignment)
        body.append(
            "  body = new TextEncoder().encode(new URLSearchParams(form).toString());"
        )
        body_declared = True
    elif spec.protocol in {"protobuf", "grpc", "grpc-web", "grpc-web-text"}:
        descriptors = proto_param_descriptors(spec)
        if descriptors:
            entries: list[str] = []
            for param in body_params:
                if param.kind == "constant":
                    value = constant_value(param)
                    if value is not None:
                        entries.append(
                            f"{_js_str(param.name)}: {_js_literal(value)}"
                        )
                elif param.kind == "credential":
                    env_var = _binding_env(spec_bindings, param)
                    entries.append(
                        f"{_js_str(param.name)}: _require_env({_js_str(env_var)}, process.env[{_js_str(env_var)}])"
                    )
                elif param.kind == "variable":
                    entries.append(
                        f"{_js_str(param.name)}: {param_vars[param.name]}"
                    )
            values_literal = "{ " + ", ".join(entries) + " }"
            desc_literal = _js_literal(descriptors)
            base_payload = proto_base_payload(spec)
            if base_payload:
                encoded_expr = (
                    f"_merge_proto_fields({_js_bytes_literal(base_payload)}, "
                    f"{values_literal}, {desc_literal})"
                )
            else:
                encoded_expr = f"_encode_proto_fields({values_literal}, {desc_literal})"
            if spec.protocol == "protobuf":
                body.append(f"  body = {encoded_expr};")
            else:
                body.append(f"  const payload = {encoded_expr};")
                if spec.protocol == "grpc-web-text":
                    body.append(
                        "  body = new TextEncoder().encode(_bytes_to_base64(_grpc_frame(payload)));"
                    )
                else:
                    body.append("  body = _grpc_frame(payload);")
            body_declared = True
        else:
            body.append(
                f"  body = {_js_bytes_literal(safe_sample_request_body(spec))};"
            )
            body_declared = True
    elif expects_body:
        if body_params or spec.protocol == "json":
            body.append("  const payload: Record<string, unknown> = {};")
            for param in body_params:
                if param.kind == "constant":
                    value = constant_value(param)
                    if value is not None:
                        if "." in param.name:
                            body.append(
                                f"  _set_nested(payload, {_js_str(param.name)}, {_js_literal(value)});"
                            )
                        else:
                            body.append(
                                f"  payload[{_js_str(param.name)}] = {_js_literal(value)};"
                            )
                elif param.kind == "credential":
                    env_var = _binding_env(spec_bindings, param)
                    expr = f'_require_env({_js_str(env_var)}, process.env[{_js_str(env_var)}])'
                    if "." in param.name:
                        body.append(
                            f"  _set_nested(payload, {_js_str(param.name)}, {expr});"
                        )
                    else:
                        body.append(f"  payload[{_js_str(param.name)}] = {expr};")
                elif param.kind == "variable":
                    var_name = param_vars[param.name]
                    guard = (not param.required) or param.schema.nullable
                    if "." in param.name:
                        assignment = f"  _set_nested(payload, {_js_str(param.name)}, {var_name});"
                    else:
                        assignment = f"  payload[{_js_str(param.name)}] = {var_name};"
                    if guard:
                        body.append(
                            f"  if ({var_name} !== undefined && {var_name} !== null) {{"
                        )
                        body.append("  " + assignment)
                        body.append("  }")
                    else:
                        body.append(assignment)
            if body_params or spec.method.upper() not in {"GET", "HEAD"}:
                body.append(
                    "  body = new TextEncoder().encode(JSON.stringify(payload));"
                )
            else:
                body.append("  body = new Uint8Array(0);")
            body_declared = True
        else:
            sample = safe_sample_request_body(spec)
            if sample:
                body.append(f"  body = {_js_bytes_literal(sample)};")
            elif spec.method.upper() not in {"GET", "HEAD"}:
                body.append(
                    '  body = new TextEncoder().encode("{}");'
                )
            else:
                body.append("  body = new Uint8Array(0);")
            body_declared = True
    if not body_declared or not expects_body:
        body.append("  body = new Uint8Array(0);")
    if expects_body and body_content_type:
        body.append(
            '  if (body.byteLength > 0 && !_has_header(headers, "content-type")) {'
        )
        body.append(
            f"    headers[\"Content-Type\"] = {_js_str(body_content_type)};"
        )
        body.append("  }")
    if spec.protocol == "sse":
        body.append('  if (!_has_header(headers, "accept")) {')
        body.append('    headers["Accept"] = "text/event-stream";')
        body.append("  }")

    body.append(f"  let url = _base_url({_js_str(spec.base_url)}) + path;")
    if has_query:
        body.append(
            "  const encodedQuery = new URLSearchParams(query).toString();"
        )
        body.append(
            '  if (encodedQuery.length > 0) { url = `${url}?${encodedQuery}`; }'
        )

    method_literal = _js_str(spec.method.upper())
    body.append(f"  let method = {method_literal};")
    if dynamics:
        if signer_support:
            body.append("  const signed = await _apply_signer(")
            body.append("    {")
            body.append("      method,")
            body.append("      url,")
            body.append("      headers,")
            body.append("      bodyBase64: _bytes_to_base64(body),")
            body.append("    },")
            body.append("    signer,")
            body.append(f"    {_js_str(tool_name)},")
            body.append("  );")
            body.append("  method = signed.method;")
            body.append("  url = signed.url;")
            body.append("  headers = signed.headers;")
            body.append("  body = _base64_to_bytes(signed.bodyBase64);")
        else:
            body.append(
                f"  throw new Error({_js_str('Endpoint ' + tool_name + ' requires a dynamic request signature; enable signer support.')});"
            )
    if has_credentials:
        req_lines = body[req_start:]
        del body[req_start:]
        body.append("  let response: _HttpResult | undefined;")
        body.append("  for (let _attempt = 0; _attempt < 2; _attempt += 1) {")
        body.append("    _reload_env_file();")
        for req_line in req_lines:
            body.append(f"  {req_line}")
        body.append(
            "    response = await _send(method, url, headers, body, _VERIFY_SSL);"
        )
        body.append("    if (")
        body.append("      _attempt === 0 &&")
        body.append(
            "      _should_refresh_auth(response.status, response.headers, url, response.finalUrl, response.body) &&"
        )
        body.append(
            f"      _run_auth_refresh({_js_str(tool_name)}, response.status, url, response.headers, response.finalUrl)"
        )
        body.append("    ) {")
        body.append("      continue;")
        body.append("    }")
        body.append("    break;")
        body.append("  }")
        body.append(
            '  if (response === undefined) { throw new Error("No HTTP response received"); }'
        )
    else:
        body.append(
            "  const response = await _send(method, url, headers, body, _VERIFY_SSL);"
        )
    body.append("  _check_status(response.status, response.body);")
    fields_literal = _js_literal(list(response_fields))

    if spec.protocol in {"json", "graphql", "form"}:
        if use_projection:
            body.append(
                "  const result = _decode_json_or_text(response.body);"
            )
            body.append(
                f"  return _project_response(result, {fields_literal}) as {return_type};"
            )
        else:
            body.append("  return _decode_json_or_text(response.body);")
    elif spec.protocol == "sse":
        body.append(
            '  const text = new TextDecoder().decode(response.body);'
        )
        if use_projection:
            body.append("  const result = _parse_sse(text);")
            body.append(
                f"  return _project_response(result, {fields_literal}) as {return_type};"
            )
        else:
            body.append("  return _parse_sse(text);")
    elif spec.protocol == "text":
        if use_projection:
            body.append(
                "  const result = new TextDecoder().decode(response.body);"
            )
            body.append(
                f"  return _project_response(result, {fields_literal}) as {return_type};"
            )
        else:
            body.append("  return new TextDecoder().decode(response.body);")
    elif spec.protocol == "protobuf":
        body.append("  const result: Record<string, unknown> = {")
        body.append("    status_code: response.status,")
        body.append(
            '    content_type: response.headers["content-type"] ?? "",'
        )
        body.append("    protobuf: _decode_proto(response.body),")
        body.append("    base64: _bytes_to_base64(response.body),")
        body.append("  };")
        if use_projection:
            body.append(
                f"  return _project_response(result, {fields_literal}) as {return_type};"
            )
        else:
            body.append("  return result;")
    elif spec.protocol in {"grpc", "grpc-web", "grpc-web-text"}:
        is_text = "true" if spec.protocol == "grpc-web-text" else "false"
        body.append(
            f"  const decoded = _decode_grpc_frames(response.body, {is_text});"
        )
        body.append("  const result: Record<string, unknown> = {")
        body.append("    status_code: response.status,")
        body.append(
            '    grpc_status: response.headers["grpc-status"] ?? decoded.trailers["grpc-status"] ?? null,'
        )
        body.append(
            '    grpc_message: response.headers["grpc-message"] ?? decoded.trailers["grpc-message"] ?? null,'
        )
        body.append("    frames: decoded.frames,")
        body.append(
            "    protobuf: decoded.frames.length > 0 ? decoded.frames[0][\"protobuf\"] ?? [] : [],"
        )
        body.append("    base64: _bytes_to_base64(decoded.raw),")
        body.append("  };")
        if use_projection:
            body.append(
                f"  return _project_response(result, {fields_literal}) as {return_type};"
            )
        else:
            body.append("  return result;")
    elif spec.protocol == "binary":
        body.append("  const result: Record<string, unknown> = {")
        body.append("    status_code: response.status,")
        body.append(
            '    content_type: response.headers["content-type"] ?? "",'
        )
        body.append("    base64: _bytes_to_base64(response.body),")
        body.append("  };")
        if use_projection:
            body.append(
                f"  return _project_response(result, {fields_literal}) as {return_type};"
            )
        else:
            body.append("  return result;")
    else:
        if use_projection:
            body.append(
                f"  return _project_response(null, {fields_literal}) as {return_type};"
            )
        else:
            body.append("  return null;")

    lines.extend(body)
    lines.append("}")
    lines.append("")

    invoker_name = f"_invoke_{function_name}"
    invoker_lines = [
        f"function {invoker_name}(rawArgs: Record<string, unknown>): Promise<unknown> {{",
        f"  return {function_name}(rawArgs as unknown as {interface_name});",
        "}",
        "",
    ]
    return lines, invoker_lines, []


def generate_ts_client(specs: Sequence[EndpointSpec], config: ExportConfig) -> str:
    return _generate_ts_module(specs, config, "client")


def generate_ts_mcp_core(specs: Sequence[EndpointSpec], config: ExportConfig) -> str:
    return _generate_ts_module(specs, config, "mcp")


def _generate_ts_module(
    specs: Sequence[EndpointSpec],
    config: ExportConfig,
    mode: Literal["client", "mcp"],
) -> str:
    spec_list = list(specs)
    protocols = {spec.protocol for spec in spec_list}
    has_proto = bool(protocols & {"protobuf", "grpc", "grpc-web", "grpc-web-text"})
    has_grpc = bool(protocols & {"grpc", "grpc-web", "grpc-web-text"})
    has_sse = "sse" in protocols
    has_projection = any(
        response_fields_for_spec(spec, config) for spec in spec_list
    )
    has_dynamic = any(is_dynamic_signature(spec) for spec in spec_list)
    signer_enabled = has_dynamic and config.signer_hook
    has_dotted_body = any(
        "." in param.name
        and param.location == "body"
        and param.kind in {"variable", "constant", "credential"}
        for spec in spec_list
        for param in spec.params
    )
    has_credentials = any(
        param.kind == "credential"
        for spec in spec_list
        for param in spec.params
    )
    features: dict[str, bool] = {
        "proto": has_proto,
        "grpc": has_grpc,
        "sse": has_sse,
        "projection": has_projection,
        "signer": signer_enabled,
        "auth_refresh": has_credentials,
        "set_nested": has_dotted_body,
    }
    lines: list[str] = [
        "// Generated wire2mcp TypeScript " + ("client" if mode == "client" else "MCP stdio server") + ".",
        "// Credentials are read from environment variables only.",
        "// No external dependencies; runs on Node 24 native TypeScript stripping.",
        "// tsc --noEmit --strict compatible without @types/node.",
        "",
        "declare const process: {",
        "  env: Record<string, string | undefined>;",
        "  argv: string[];",
        "  exitCode: number | string | undefined;",
        "  stdin: {",
        "    setEncoding(encoding: string): void;",
        "    on(event: string, listener: (chunk: string) => void): void;",
        "  };",
        "  stdout: { write(text: string): boolean };",
        "  getBuiltinModule(id: string): unknown;",
        "};",
        "",
    ]
    per_spec_bindings, bindings = build_credential_bindings(spec_list)
    binding_lines: list[str] = []
    for binding in bindings:
        prefix_note = ""
        if binding.prefix:
            prefix_note = (
                f", client adds prefix {_sanitize_comment(binding.prefix.strip())}"
            )
        binding_lines.append(
            f"//   - {_sanitize_comment(binding.env_var)} "
            f"({_sanitize_comment(binding.location)} "
            f"{_sanitize_comment(binding.name)}{prefix_note})"
        )
    if binding_lines:
        lines.append("// Credential environment variables:")
        lines.extend(binding_lines)
        lines.append("")
    for spec in spec_list:
        if is_dynamic_signature(spec):
            tool_name = effective_tool_name(spec, config)
            reason = _sanitize_comment(dynamic_signature_details(spec))
            lines.append(
                f"// WARNING: {_sanitize_comment(tool_name)} requires a dynamic request signature; {reason}."
            )
            lines.append(
                "// Configure a SignerHook or the WIRE2MCP_SIGNER_CMD external signer command."
            )
    if any(is_dynamic_signature(spec) for spec in spec_list):
        lines.append("")
    if mode == "mcp":
        if config.verify_ssl:
            lines.append(
                'let _VERIFY_SSL = process.env["WIRE2MCP_INSECURE"] !== "1";'
            )
        else:
            lines.append("let _VERIFY_SSL = false;")
        lines.append(
            'if (!_VERIFY_SSL) { process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"; }'
        )
    else:
        lines.append(f"let _VERIFY_SSL = {'true' if config.verify_ssl else 'false'};")
    lines.append("")
    lines.extend(_render_ts_common_helpers(features))
    invoker_lines: list[str] = []
    invoker_entries: list[tuple[str, str]] = []
    used_fn_names: set[str] = set()
    used_iface_names: set[str] = set()
    for spec_index, spec in enumerate(spec_list):
        function_name = ts_identifier(
            effective_tool_name(spec, config), used_fn_names
        )
        interface_base = _pascal_name(effective_tool_name(spec, config))
        interface_name = f"{interface_base}Args"
        if interface_name in used_iface_names:
            suffix = 2
            while f"{interface_base}{suffix}Args" in used_iface_names:
                suffix += 1
            interface_name = f"{interface_base}{suffix}Args"
        used_iface_names.add(interface_name)
        used_param_vars = set(_TS_HELPER_NAMES) | {"args", "rawArgs"}
        param_vars: dict[str, str] = {}
        for param in spec.params:
            if param.kind != "variable":
                continue
            param_vars[param.name] = "arg_" + ts_identifier(param.name, used_param_vars)
        end_lines, inv, _ = _render_ts_endpoint(
            spec,
            config,
            function_name,
            interface_name,
            param_vars,
            per_spec_bindings[spec_index],
            features,
        )
        lines.extend(end_lines)
        invoker_lines.extend(inv)
        invoker_entries.append(
            (effective_tool_name(spec, config), f"_invoke_{function_name}")
        )
    lines.extend(invoker_lines)
    lines.append(
        "const _INVOKERS: Record<string, (rawArgs: Record<string, unknown>) => Promise<unknown>> = {"
    )
    for tool_name, invoker_name in invoker_entries:
        lines.append(f"  {_js_str(tool_name)}: {invoker_name},")
    lines.append("};")
    lines.append("")
    if mode == "client":
        lines.extend(_render_ts_cli_main())
    else:
        lines.extend(_render_ts_mcp_main(spec_list, config))
    return "\n".join(lines) + "\n"


def _render_ts_cli_main() -> list[str]:
    return [
        "interface _CliOptions {",
        "  call: string | null;",
        "  argsJson: string;",
        "  insecure: boolean;",
        "  baseUrl: string | null;",
        "}",
        "",
        "function _parse_cli(argv: readonly string[]): _CliOptions {",
        "  const options: _CliOptions = {",
        "    call: null,",
        '    argsJson: "{}",',
        "    insecure: false,",
        "    baseUrl: null,",
        "  };",
        "  for (let index = 0; index < argv.length; index += 1) {",
        "    const argument = argv[index];",
        '    if (argument === "--call") {',
        "      index += 1;",
        "      options.call = argv[index] ?? null;",
        '    } else if (argument === "--args") {',
        "      index += 1;",
        '      options.argsJson = argv[index] ?? "{}";',
        '    } else if (argument === "--insecure") {',
        "      options.insecure = true;",
        '    } else if (argument === "--base-url") {',
        "      index += 1;",
        "      options.baseUrl = argv[index] ?? null;",
        "    }",
        "  }",
        "  return options;",
        "}",
        "",
        "async function _main(argv: readonly string[]): Promise<number> {",
        "  const options = _parse_cli(argv);",
        "  if (options.call === null) {",
        '    console.error("Usage: --call <tool> --args \'<json>\' [--insecure]");',
        "    return 2;",
        "  }",
        "  if (options.insecure) {",
        "    _VERIFY_SSL = false;",
        '    process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";',
        "  }",
        "  if (options.baseUrl !== null) {",
        '    process.env["WIRE2MCP_BASE_URL"] = options.baseUrl;',
        "  }",
        "  const invoker = _INVOKERS[options.call];",
        "  if (invoker === undefined) {",
        "    console.error(`Unknown tool: ${options.call}`);",
        "    return 2;",
        "  }",
        "  let parsed: unknown;",
        "  try {",
        "    parsed = _parseJsonPreserveBigInt(options.argsJson);",
        "  } catch {",
        '    console.error("--args must be valid JSON");',
        "    return 2;",
        "  }",
        "  if (!_isRecord(parsed)) {",
        '    console.error("--args must be a JSON object");',
        "    return 2;",
        "  }",
        "  try {",
        "    const result = await invoker(parsed);",
        "    console.log(JSON.stringify(result, null, 2));",
        "    return 0;",
        "  } catch (error: unknown) {",
        "    const message = error instanceof Error ? error.message : String(error);",
        "    console.error(`Error: ${message}`);",
        "    return 1;",
        "  }",
        "}",
        "",
        'const _ENTRY = process.argv[1] ?? "";',
        'if (process.argv.includes("--call") || _ENTRY.endsWith("client.ts") || _ENTRY.endsWith("client.js")) {',
        "  _main(process.argv.slice(2)).then((code) => {",
        "    process.exitCode = code;",
        "  }).catch((error: unknown) => {",
        "    console.error(error);",
        "    process.exitCode = 1;",
        "  });",
        "}",
    ]


def _render_ts_mcp_main(
    specs: Sequence[EndpointSpec], config: ExportConfig
) -> list[str]:
    tools_json = mcp_tools_list(list(specs), config)
    encoded = json.dumps(tools_json, ensure_ascii=False)
    lines = [
        f"const _MCP_TOOLS: unknown = _parseJsonPreserveBigInt({json.dumps(encoded)});",
        "",
        "function _mcp_tools(): Array<Record<string, unknown>> {",
        "  return _MCP_TOOLS as Array<Record<string, unknown>>;",
        "}",
        "",
        "async function _handle_request(",
        "  message: Record<string, unknown>,",
        "): Promise<Record<string, unknown> | null> {",
        '  const method = message["method"];',
        '  const messageId = message["id"];',
        '  const paramsValue = message["params"];',
        "  const params: Record<string, unknown> = _isRecord(paramsValue) ? paramsValue : {};",
        "  let result: unknown;",
        '  if (method === "initialize") {',
        '    const requested = params["protocolVersion"];',
        '    const protocolVersion = typeof requested === "string" ? requested : "2025-06-18";',
        "    result = {",
        "      protocolVersion,",
        '      capabilities: { tools: {} },',
        '      serverInfo: { name: "wire2mcp-mcp-server", version: "0.1.0" },',
        "    };",
        '  } else if (method === "ping") {',
        "    result = {};",
        '  } else if (method === "tools/list") {',
        "    result = { tools: _mcp_tools() };",
        '  } else if (method === "tools/call") {',
        '    const nameValue = params["name"];',
        '    const argumentsValue = params["arguments"];',
        "    const callArgs: Record<string, unknown> = _isRecord(argumentsValue) ? argumentsValue : {};",
        '    if (typeof nameValue !== "string") {',
        "      result = {",
        '        content: [{ type: "text", text: "Missing tool name" }],',
        "        isError: true,",
        "      };",
        "    } else {",
        "      const invoker = _INVOKERS[nameValue];",
        "      if (invoker === undefined) {",
        "        result = {",
        "          content: [{ type: \"text\", text: `Unknown tool: ${nameValue}` }],",
        "          isError: true,",
        "        };",
        "      } else {",
        "        try {",
        "          const toolResult = await invoker(callArgs);",
        "          const text = JSON.stringify(toolResult);",
        "          result = { content: [{ type: \"text\", text }], isError: false };",
        "        } catch (error: unknown) {",
        "          const messageText = error instanceof Error ? error.message : String(error);",
        "          result = {",
        "            content: [{ type: \"text\", text: `Tool execution failed: ${messageText}` }],",
        "            isError: true,",
        "          };",
        "        }",
        "      }",
        "    }",
        '  } else if (method === "resources/list") {',
        "    result = { resources: [] };",
        '  } else if (method === "prompts/list") {',
        "    result = { prompts: [] };",
        '  } else if (typeof method === "string" && method.startsWith("notifications/")) {',
        "    return null;",
        "  } else {",
        '    if (!("id" in message)) {',
        "      return null;",
        "    }",
        "    return {",
        '      jsonrpc: "2.0",',
        "      id: messageId,",
        "      error: { code: -32601, message: `Unknown method: ${String(method)}` },",
        "    };",
        "  }",
        '  if (!("id" in message)) {',
        "    return null;",
        "  }",
        '  return { jsonrpc: "2.0", id: messageId, result };',
        "}",
        "",
        "function _serve(): void {",
        '  process.stdin.setEncoding("utf8");',
        '  let buffer = "";',
        "  let chain: Promise<void> = Promise.resolve();",
        "  const handleLine = (line: string): void => {",
        "    const stripped = line.trim();",
        "    if (stripped.length === 0) {",
        "      return;",
        "    }",
        "    let message: unknown;",
        "    try {",
        "      message = _parseJsonPreserveBigInt(stripped);",
        "    } catch {",
        "      return;",
        "    }",
        "    if (!_isRecord(message)) {",
        "      return;",
        "    }",
        "    chain = chain.then(async () => {",
        "      const response = await _handle_request(message);",
        "      if (response !== null) {",
        '        process.stdout.write(`${JSON.stringify(response)}\\n`);',
        "      }",
        "    }).catch((error: unknown) => {",
        "      console.error(String(error));",
        "    });",
        "  };",
        '  process.stdin.on("data", (chunk: string) => {',
        "    buffer += chunk;",
        '    let newlineIndex = buffer.indexOf("\\n");',
        "    while (newlineIndex >= 0) {",
        "      const line = buffer.slice(0, newlineIndex);",
        "      buffer = buffer.slice(newlineIndex + 1);",
        "      handleLine(line);",
        '      newlineIndex = buffer.indexOf("\\n");',
        "    }",
        "  });",
        "  process.stdin.on(\"end\", () => {",
        "    if (buffer.trim().length > 0) {",
        "      handleLine(buffer);",
        "    }",
        "  });",
        "}",
        "",
        "_serve();",
    ]
    return lines
