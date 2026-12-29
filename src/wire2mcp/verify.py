from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from wire2mcp.analysis.ablate import SKIP_MUTATION_NOTE, is_mutating_request
from wire2mcp.analysis.equivalence import bodies_equivalent
from wire2mcp.codecs import decode_body
from wire2mcp.export import (
    SecretLeakError,
    assert_no_leaks,
    extract_secret_bindings,
)
from wire2mcp.export._common import env_fragment
from wire2mcp.ir import BodyPayload, EndpointSpec, ParamSpec, SecretBinding, SseEvent

REPO_ROOT = Path(__file__).resolve().parents[2]
_GENERATED_FILES = (
    "client.py",
    "client.ts",
    "mcp_server.py",
    "mcp_server.ts",
    "commands.sh",
    ".env.example",
)
_TOOL_COMMENT_RE = re.compile(r"^# tool:\s*(\S+)\s*$")


@dataclass
class ArtifactCheck:
    target: str
    tool_name: str
    passed: bool
    detail: str


@dataclass
class VerifyReport:
    passed: bool
    checks: list[ArtifactCheck] = field(default_factory=list)
    leak_scan_passed: bool = True
    toolchain_checks: list[ArtifactCheck] = field(default_factory=list)
    replay_checks: list[ArtifactCheck] = field(default_factory=list)


def _is_dynamic_signature(spec: EndpointSpec) -> bool:
    if spec.ablation.signature.is_dynamic_signature:
        return True
    return any(param.kind == "dynamic_signature" for param in spec.params)


def _is_mutating_spec(spec: EndpointSpec) -> bool:
    graphql_op_type: str | None = None
    if spec.protocol == "graphql":
        graphql_op_type = "query" if spec.annotations.read_only_hint else "mutation"
    return is_mutating_request(
        spec.method,
        spec.protocol,
        spec.path_template,
        graphql_op_type=graphql_op_type,
        graphql_operation=spec.graphql_operation,
    )


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1"} or host.startswith("127.")


def _clean_env(bindings: Sequence[SecretBinding], *, insecure: bool) -> dict[str, str]:
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
    }
    for binding in bindings:
        env[binding.env_var] = binding.sample_value
    if insecure:
        env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"
        env["WIRE2MCP_INSECURE"] = "1"
    return env


def _binary(name: str) -> str:
    candidate = Path(sys.executable).parent / name
    if candidate.exists():
        return str(candidate)
    found = shutil.which(name)
    return found if found is not None else name


def _truncate(text: str, limit: int = 4000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n...[truncated]"


def _run(
    command: Sequence[str],
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float = 120.0,
    text: bool = True,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[Any]:
    return subprocess.run(
        list(command),
        cwd=str(cwd) if cwd is not None else None,
        env=dict(env) if env is not None else None,
        input=stdin_text,
        text=text,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def _combined_output(result: subprocess.CompletedProcess[Any]) -> str:
    stdout = result.stdout if isinstance(result.stdout, str) else result.stdout.decode("utf-8", "replace")
    stderr = result.stderr if isinstance(result.stderr, str) else result.stderr.decode("utf-8", "replace")
    return _truncate((stdout or "") + (stderr or "")).strip()


def _effective_tool_names(specs: Sequence[EndpointSpec], out_dir: Path) -> list[str]:
    default_names = [spec.tool_name for spec in specs]
    commands_path = out_dir / "commands.sh"
    if not commands_path.exists():
        return default_names
    names: list[str] = []
    for line in commands_path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = _TOOL_COMMENT_RE.match(line.strip())
        if match is not None:
            names.append(match.group(1))
    if len(names) == len(specs):
        return names
    return default_names


def _sample_value(param: ParamSpec) -> Any:
    if param.example_values:
        return param.example_values[0]
    if param.default_value is not None:
        return param.default_value
    kind = param.schema.kind
    if kind == "integer":
        return 0
    if kind == "number":
        return 0.0
    if kind == "boolean":
        return False
    if kind == "array":
        return []
    if kind == "object":
        return {}
    return ""


def _sample_args(spec: EndpointSpec) -> dict[str, Any]:
    args: dict[str, Any] = {}
    for param in spec.params:
        if param.kind != "variable":
            continue
        if param.required:
            args[param.name] = _sample_value(param)
        elif param.default_value is not None:
            args[param.name] = param.default_value
    return args


def _baseline_payload(spec: EndpointSpec) -> tuple[int, BodyPayload]:
    baseline = decode_body(
        spec.sample_response_body_raw,
        spec.response_content_type,
        is_request=False,
    )
    return spec.sample_response_status, baseline


def _json_body(data: Any) -> BodyPayload:
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return decode_body(raw, "application/json", is_request=False)


def _sse_body_from_client(events: Any) -> BodyPayload | None:
    if not isinstance(events, list):
        return None
    parsed_events: list[SseEvent] = []
    payload = BodyPayload(protocol="sse")
    for raw_event in events:
        if not isinstance(raw_event, dict):
            return None
        event_map: dict[str, Any] = dict(raw_event)  # type: ignore[arg-type]
        name = event_map.get("event")
        data = event_map.get("data")
        event_id = event_map.get("id")
        retry = event_map.get("retry")
        parsed_json = data if not isinstance(data, str) else None
        data_text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
        parsed_events.append(
            SseEvent(
                event=str(name) if name is not None else "message",
                data=data_text,
                id=str(event_id) if event_id is not None else None,
                retry=int(retry) if isinstance(retry, int) else None,
                parsed_json=parsed_json,
            )
        )
    return BodyPayload(
        raw=payload.raw,
        content_type="text/event-stream",
        protocol="sse",
        sse_events=tuple(parsed_events),
    )


def _payload_from_client_output(
    spec: EndpointSpec, output: Any
) -> tuple[int | None, BodyPayload] | None:
    """Convert generated client/MCP output without inventing a replay status code."""

    protocol = spec.protocol
    if protocol in {"json", "graphql", "form"}:
        if output is None:
            _baseline_status, baseline = _baseline_payload(spec)
            if baseline.protocol in {"json", "graphql"} and baseline.raw.strip() == b"null":
                return None, _json_body(None)
            return None
        return None, _json_body(output)
    if protocol == "sse":
        if not isinstance(output, list) or not output:
            return None
        body = _sse_body_from_client(output)
        if body is None:
            return None
        return None, body
    if protocol == "text":
        if not isinstance(output, str) or output == "":
            return None
        return None, decode_body(
            output.encode("utf-8"), spec.response_content_type or "text/plain"
        )
    if not isinstance(output, dict):
        return None
    output_map: dict[str, Any] = dict(output)  # type: ignore[arg-type]
    status_raw = output_map.get("status_code")
    if not isinstance(status_raw, int):
        return None
    status = status_raw
    raw_b64 = output_map.get("base64")
    if not isinstance(raw_b64, str) or not raw_b64:
        return None
    try:
        raw = base64.b64decode(raw_b64)
    except ValueError:
        return None
    content_type = spec.response_content_type
    if isinstance(output_map.get("content_type"), str) and output_map["content_type"]:
        content_type = str(output_map["content_type"])
    if protocol in {"grpc-web", "grpc-web-text"} and "grpc-web-text" in content_type:
        content_type = content_type.replace("grpc-web-text", "grpc-web")
    return status, decode_body(raw, content_type, is_request=False)


def _compare_payload(
    spec: EndpointSpec,
    status: int | None,
    payload: BodyPayload,
    *,
    require_status: bool = False,
) -> tuple[bool, str]:
    baseline_status, baseline = _baseline_payload(spec)
    if status is None:
        if require_status:
            return False, "missing actual replay status"
    elif status != baseline_status:
        return False, f"status mismatch: expected {baseline_status}, got {status}"
    volatile = spec.volatile_response_paths
    if bodies_equivalent(baseline, payload, volatile):
        return True, "equivalent"
    return False, _equivalence_detail(baseline, payload, volatile)


def _equivalence_detail(
    baseline: BodyPayload, replay: BodyPayload, volatile: Sequence[str]
) -> str:
    if baseline.protocol != replay.protocol:
        return f"protocol mismatch: expected {baseline.protocol}, got {replay.protocol}"
    if baseline.protocol == "sse" or replay.protocol == "sse":
        if len(baseline.sse_events) != len(replay.sse_events):
            return (
                f"SSE event count mismatch: expected {len(baseline.sse_events)}, "
                f"got {len(replay.sse_events)}"
            )
        return f"SSE business payload mismatch; volatile={list(volatile)}"
    if baseline.protocol in {"protobuf", "grpc", "grpc-web", "grpc-web-text"}:
        return f"protobuf/gRPC business payload mismatch; volatile={list(volatile)}"
    if baseline.protocol in {"json", "graphql"}:
        return f"JSON business payload mismatch; volatile={list(volatile)}"
    return f"raw payload mismatch; volatile={list(volatile)}"


def _run_client_python(
    spec: EndpointSpec,
    tool_name: str,
    args: Mapping[str, Any],
    out_dir: Path,
    env: Mapping[str, str],
    *,
    insecure: bool,
    timeout: float,
) -> tuple[int | None, BodyPayload] | None:
    script = out_dir / "client.py"
    if not script.exists():
        return None
    command = [
        sys.executable,
        str(script),
        "--call",
        tool_name,
        "--args",
        json.dumps(args, ensure_ascii=False),
    ]
    if insecure:
        command.append("--insecure")
    result = _run(command, cwd=out_dir, env=env, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"client.py exited {result.returncode}: {_combined_output(result)}")
    try:
        output = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"client.py produced invalid JSON: {exc}") from exc
    converted = _payload_from_client_output(spec, output)
    if converted is None:
        raise RuntimeError(f"client.py returned unexpected shape: {_truncate(str(output), 500)}")
    return converted


def _run_client_ts(
    spec: EndpointSpec,
    tool_name: str,
    args: Mapping[str, Any],
    out_dir: Path,
    env: Mapping[str, str],
    *,
    insecure: bool,
    timeout: float,
) -> tuple[int | None, BodyPayload] | None:
    script = out_dir / "client.ts"
    if not script.exists():
        return None
    command = [
        _binary("node"),
        str(script),
        "--call",
        tool_name,
        "--args",
        json.dumps(args, ensure_ascii=False),
    ]
    if insecure:
        command.append("--insecure")
    result = _run(command, cwd=out_dir, env=env, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"client.ts exited {result.returncode}: {_combined_output(result)}")
    try:
        output = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"client.ts produced invalid JSON: {exc}") from exc
    converted = _payload_from_client_output(spec, output)
    if converted is None:
        raise RuntimeError(f"client.ts returned unexpected shape: {_truncate(str(output), 500)}")
    return converted


def _variable_env(spec: EndpointSpec) -> dict[str, str]:
    env: dict[str, str] = {}
    for param in spec.params:
        if param.kind != "variable":
            continue
        value = _sample_value(param)
        if value is None:
            continue
        if isinstance(value, bool):
            text = "true" if value else "false"
        elif isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        else:
            text = str(value)
        if param.location in {"path", "query"}:
            text = quote(text, safe="")
        env["WIRE2MCP_ARG_" + env_fragment(param.name)] = text
    return env


def _parse_tool_output(tool_name: str, stdout: bytes) -> tuple[int, bytes]:
    begin_marker = f"__WIRE2MCP_TOOL_BEGIN__:{tool_name}\n".encode()
    end_marker = f"__WIRE2MCP_TOOL_END__:{tool_name}\n".encode()
    status_marker = b"\n__WIRE2MCP_STATUS__:"
    begin_index = stdout.find(begin_marker)
    if begin_index < 0:
        raise RuntimeError(f"commands.sh output missing begin marker for {tool_name}")
    body_start = begin_index + len(begin_marker)
    status_index = stdout.find(status_marker, body_start)
    if status_index < 0:
        raise RuntimeError(f"commands.sh output missing status marker for {tool_name}")
    body_raw = stdout[body_start:status_index]
    status_start = status_index + len(status_marker)
    status_end = stdout.find(b"\n", status_start)
    if status_end < 0:
        raise RuntimeError(f"commands.sh output missing status terminator for {tool_name}")
    try:
        status = int(stdout[status_start:status_end].strip())
    except ValueError as exc:
        raise RuntimeError(f"commands.sh status unparseable for {tool_name}") from exc
    trailing = stdout[status_end + 1 :]
    if not trailing.startswith(end_marker):
        raise RuntimeError(f"commands.sh output missing end marker for {tool_name}")
    return status, body_raw


def _run_curl(
    spec: EndpointSpec,
    tool_name: str,
    out_dir: Path,
    env: Mapping[str, str],
    *,
    insecure: bool,
    timeout: float,
) -> tuple[int, BodyPayload]:
    commands_path = out_dir / "commands.sh"
    if not commands_path.is_file():
        raise RuntimeError("commands.sh missing from exported bundle")
    run_env = dict(env)
    run_env.update(_variable_env(spec))
    use_config = insecure or _is_loopback_url(spec.base_url)
    temp_context = (
        tempfile.TemporaryDirectory(prefix="wire2mcp-curl-")
        if use_config
        else None
    )
    try:
        if temp_context is not None:
            curl_home = Path(temp_context.name)
            config_lines: list[str] = []
            if insecure:
                config_lines.append("insecure")
            if _is_loopback_url(spec.base_url):
                config_lines.append('noproxy = "*"')
            config_text = "\n".join(config_lines) + "\n"
            (curl_home / ".curlrc").write_text(config_text, encoding="utf-8")
            (curl_home / "curlrc").write_text(config_text, encoding="utf-8")
            run_env["CURL_HOME"] = str(curl_home)
            run_env["XDG_CONFIG_HOME"] = str(curl_home)
            run_env["HOME"] = str(curl_home)
        result = _run(
            ["bash", str(commands_path), tool_name],
            cwd=out_dir,
            env=run_env,
            timeout=timeout,
            text=False,
        )
    finally:
        if temp_context is not None:
            temp_context.cleanup()
    if result.returncode != 0:
        detail = (result.stdout + result.stderr).decode("utf-8", "replace")
        raise RuntimeError(
            f"commands.sh exited {result.returncode} for {tool_name}: {_truncate(detail)}"
        )
    status, body_raw = _parse_tool_output(tool_name, result.stdout)
    body = decode_body(body_raw, spec.response_content_type, is_request=False)
    return status, body


def _toolchain_checks(
    out_dir: Path,
    env: Mapping[str, str],
) -> list[ArtifactCheck]:
    checks: list[ArtifactCheck] = []
    py_files = [out_dir / name for name in ("client.py", "mcp_server.py") if (out_dir / name).exists()]
    if py_files:
        ruff = _binary("ruff")
        command = [ruff, "check"]
        config = REPO_ROOT / "pyproject.toml"
        if config.exists():
            command.extend(["--config", str(config)])
        command.extend(str(path) for path in py_files)
        try:
            result = _run(command, cwd=REPO_ROOT, env=env, timeout=120.0)
            passed = result.returncode == 0
            detail = "clean" if passed else _combined_output(result)
        except Exception as exc:
            passed = False
            detail = f"{type(exc).__name__}: {exc}"
        checks.append(
            ArtifactCheck(
                target="ruff",
                tool_name=",".join(path.name for path in py_files),
                passed=passed,
                detail=detail,
            )
        )
        pyright = _binary("pyright")
        with tempfile.TemporaryDirectory(prefix="wire2mcp-pyright-") as temp_name:
            temp_dir = Path(temp_name)
            include: list[str] = []
            for path in py_files:
                target = temp_dir / path.name
                target.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
                include.append(path.name)
            (temp_dir / "pyrightconfig.json").write_text(
                json.dumps(
                    {
                        "typeCheckingMode": "standard",
                        "pythonVersion": "3.12",
                        "include": include,
                    }
                ),
                encoding="utf-8",
            )
            try:
                result = _run(
                    [
                        pyright,
                        "--pythonpath",
                        sys.executable,
                        "--project",
                        str(temp_dir),
                    ],
                    cwd=temp_dir,
                    env=env,
                    timeout=120.0,
                )
                passed = result.returncode == 0
                detail = "clean" if passed else _combined_output(result)
            except Exception as exc:
                passed = False
                detail = f"{type(exc).__name__}: {exc}"
        checks.append(
            ArtifactCheck(
                target="pyright",
                tool_name=",".join(path.name for path in py_files),
                passed=passed,
                detail=detail,
            )
        )
    ts_files = [out_dir / name for name in ("client.ts", "mcp_server.ts") if (out_dir / name).exists()]
    if ts_files:
        tsc = _binary("tsc")
        command = [tsc, "--noEmit", "--strict", *(str(path) for path in ts_files)]
        try:
            result = _run(command, cwd=out_dir, env=env, timeout=120.0)
            passed = result.returncode == 0
            detail = "clean" if passed else _combined_output(result)
        except Exception as exc:
            passed = False
            detail = f"{type(exc).__name__}: {exc}"
        checks.append(
            ArtifactCheck(
                target="tsc",
                tool_name=",".join(path.name for path in ts_files),
                passed=passed,
                detail=detail,
            )
        )
    return checks


def _read_bundle_files(out_dir: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    names: list[str] = list(_GENERATED_FILES)
    for path in sorted(out_dir.iterdir()):
        if path.is_file() and path.name not in names:
            names.append(path.name)
    for name in names:
        path = out_dir / name
        if path.is_file():
            files[name] = path.read_text(encoding="utf-8", errors="replace")
    return files


def _leak_scan_files(
    out_dir: Path, bindings: Sequence[SecretBinding]
) -> ArtifactCheck:
    files = _read_bundle_files(out_dir)
    try:
        assert_no_leaks(files, bindings)
        return ArtifactCheck("leak_scan", "files", True, f"scanned {len(files)} generated files")
    except SecretLeakError as exc:
        return ArtifactCheck("leak_scan", "files", False, _truncate(str(exc)))


def _mcp_server_command(server_path: Path) -> list[str]:
    if server_path.suffix == ".py":
        return [sys.executable, str(server_path)]
    return [_binary("node"), str(server_path)]


def mcp_handshake() -> list[dict[str, Any]]:
    return [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "wire2mcp-verify", "version": "0.1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]


def _mcp_payload(
    effective_names: Sequence[str],
    args_by_name: Mapping[str, Mapping[str, Any]],
) -> tuple[str, dict[int, str]]:
    lines = mcp_handshake()
    id_to_tool: dict[int, str] = {}
    next_id = 3
    for name in effective_names:
        if name not in args_by_name:
            continue
        lines.append(
            {
                "jsonrpc": "2.0",
                "id": next_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": args_by_name[name]},
            }
        )
        id_to_tool[next_id] = name
        next_id += 1
    return "".join(json.dumps(line, ensure_ascii=False) + "\n" for line in lines), id_to_tool


def _verify_mcp_server(
    server_name: str,
    server_path: Path,
    specs: Sequence[EndpointSpec],
    effective_names: Sequence[str],
    args_by_spec_name: Mapping[str, Mapping[str, Any]],
    bindings: Sequence[SecretBinding],
    env: Mapping[str, str],
    *,
    timeout: float,
    live: bool = True,
    allow_mutations: bool = False,
) -> tuple[list[ArtifactCheck], list[ArtifactCheck]]:
    replay_checks: list[ArtifactCheck] = []
    leak_checks: list[ArtifactCheck] = []
    non_dynamic_names = [
        effective_names[index]
        for index, spec in enumerate(specs)
        if not _is_dynamic_signature(spec)
    ]
    replay_names: list[str] = []
    skipped_names: list[str] = []
    if live:
        for index, spec in enumerate(specs):
            if _is_dynamic_signature(spec):
                continue
            name = effective_names[index]
            if not allow_mutations and _is_mutating_spec(spec):
                skipped_names.append(name)
            else:
                replay_names.append(name)
    payload, id_to_tool = _mcp_payload(replay_names, args_by_spec_name)
    command = _mcp_server_command(server_path)
    try:
        result = _run(
            command,
            cwd=server_path.parent,
            env=env,
            timeout=max(timeout * 4, timeout),
            text=True,
            stdin_text=payload,
        )
    except Exception as exc:
        detail = f"{type(exc).__name__}: {exc}"
        for tool_name in non_dynamic_names:
            replay_checks.append(
                ArtifactCheck(server_name, tool_name, False, f"server failed: {detail}")
            )
        leak_checks.append(
            ArtifactCheck(f"leak_scan:{server_name}", "tools/list", False, f"server failed: {detail}")
        )
        return replay_checks, leak_checks

    stdout_lines = [line for line in result.stdout.splitlines() if line.strip()]
    if result.returncode != 0:
        err_detail = _combined_output(result)
        if not err_detail:
            err_detail = f"server exited {result.returncode}"
        for tool_name in non_dynamic_names:
            replay_checks.append(
                ArtifactCheck(server_name, tool_name, False, f"server failed: {err_detail}")
            )
        leak_checks.append(
            ArtifactCheck(
                f"leak_scan:{server_name}",
                "tools/list",
                False,
                f"server failed: {err_detail}",
            )
        )
        return replay_checks, leak_checks

    responses: dict[int, dict[str, Any]] = {}
    raw_by_id: dict[int, str] = {}
    for line in stdout_lines:
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        response_map: dict[str, Any] = dict(parsed)  # type: ignore[arg-type]
        raw_id = response_map.get("id")
        if isinstance(raw_id, int):
            responses[raw_id] = response_map
            raw_by_id[raw_id] = line

    err_detail = ""

    tools_list_response = responses.get(2)
    tools_schema: Any = None
    raw_tools_line = raw_by_id.get(2, "")
    tools_ok = False
    if tools_list_response is not None:
        response_result = tools_list_response.get("result")
        if isinstance(response_result, dict):
            result_map: dict[str, Any] = dict(response_result)  # type: ignore[arg-type]
            tools_schema = result_map.get("tools")
            tools_ok = isinstance(tools_schema, list)
    if raw_tools_line:
        try:
            assert_no_leaks(
                {f"mcp_tools_list[{server_name}]": raw_tools_line},
                bindings,
                mcp_tools_schema=tools_schema if tools_ok else None,
            )
            leak_checks.append(
                ArtifactCheck(
                    f"leak_scan:{server_name}",
                    "tools/list",
                    True,
                    "live tools/list schema is clean",
                )
            )
        except SecretLeakError as exc:
            leak_checks.append(
                ArtifactCheck(
                    f"leak_scan:{server_name}",
                    "tools/list",
                    False,
                    _truncate(str(exc)),
                )
            )
    else:
        leak_checks.append(
            ArtifactCheck(
                f"leak_scan:{server_name}",
                "tools/list",
                False,
                err_detail or "missing tools/list response",
            )
        )

    spec_by_effective = {
        effective_names[index]: spec for index, spec in enumerate(specs)
    }
    for call_id, tool_name in id_to_tool.items():
        spec = spec_by_effective.get(tool_name)
        if spec is None:
            continue
        response = responses.get(call_id)
        if response is None:
            replay_checks.append(
                ArtifactCheck(
                    server_name,
                    tool_name,
                    False,
                    err_detail or "missing tools/call response",
                )
            )
            continue
        error = response.get("error")
        if error is not None:
            replay_checks.append(
                ArtifactCheck(
                    server_name,
                    tool_name,
                    False,
                    f"JSON-RPC error: {_truncate(json.dumps(error), 500)}",
                )
            )
            continue
        result_value = response.get("result")
        if not isinstance(result_value, dict):
            replay_checks.append(
                ArtifactCheck(server_name, tool_name, False, "missing tools/call result")
            )
            continue
        result_map = dict(result_value)  # type: ignore[arg-type]
        if result_map.get("isError") is True:
            content_any = result_map.get("content")
            content_text = json.dumps(content_any, ensure_ascii=False)
            replay_checks.append(
                ArtifactCheck(
                    server_name,
                    tool_name,
                    False,
                    f"tools/call returned isError: {_truncate(content_text, 500)}",
                )
            )
            continue
        content = result_map.get("content")
        if not isinstance(content, list) or not content:
            replay_checks.append(
                ArtifactCheck(server_name, tool_name, False, "empty tools/call content")
            )
            continue
        first_content = content[0]
        if not isinstance(first_content, dict):
            replay_checks.append(
                ArtifactCheck(server_name, tool_name, False, "invalid tools/call content item")
            )
            continue
        content_map = dict(first_content)  # type: ignore[arg-type]
        text_value = content_map.get("text")
        if not isinstance(text_value, str):
            replay_checks.append(
                ArtifactCheck(server_name, tool_name, False, "tools/call content missing text")
            )
            continue
        try:
            output = json.loads(text_value)
        except json.JSONDecodeError as exc:
            replay_checks.append(
                ArtifactCheck(
                    server_name,
                    tool_name,
                    False,
                    f"tools/call text is not JSON: {exc}",
                )
            )
            continue
        converted = _payload_from_client_output(spec, output)
        if converted is None:
            replay_checks.append(
                ArtifactCheck(
                    server_name,
                    tool_name,
                    False,
                    "tools/call returned unexpected shape",
                )
            )
            continue
        status, payload_body = converted
        if status is None and spec.protocol in {"protobuf", "grpc", "grpc-web", "grpc-web-text", "binary"}:
            replay_checks.append(
                ArtifactCheck(
                    server_name,
                    tool_name,
                    False,
                    "missing actual replay status",
                )
            )
            continue
        passed, detail = _compare_payload(spec, status, payload_body)
        replay_checks.append(
            ArtifactCheck(server_name, tool_name, passed, detail)
        )
    for tool_name in skipped_names:
        replay_checks.append(
            ArtifactCheck(server_name, tool_name, True, SKIP_MUTATION_NOTE)
        )
    return replay_checks, leak_checks


def verify_exported_bundle(
    specs: Sequence[EndpointSpec],
    out_dir: Path,
    *,
    insecure: bool = False,
    timeout: float = 15.0,
    allow_mutations: bool = False,
    live: bool = True,
) -> VerifyReport:
    """Run toolchain, secret-leak, and live replay equivalence gates on an exported bundle."""

    spec_list = list(specs)
    directory = Path(out_dir)
    bindings = extract_secret_bindings(spec_list)
    env = _clean_env(bindings, insecure=insecure)
    effective_names = _effective_tool_names(spec_list, directory)
    args_by_effective: dict[str, dict[str, Any]] = {
        effective_names[index]: _sample_args(spec)
        for index, spec in enumerate(spec_list)
    }

    if not directory.is_dir():
        missing_check = ArtifactCheck(
            "bundle", "files", False, f"exported bundle directory not found: {directory}"
        )
        return VerifyReport(
            passed=False,
            checks=[missing_check],
            leak_scan_passed=False,
            toolchain_checks=[],
            replay_checks=[],
        )

    required_missing = [
        name
        for name in ("client.py", "client.ts", "commands.sh")
        if not (directory / name).is_file()
    ]
    if not any(
        (directory / name).is_file() for name in ("mcp_server.py", "mcp_server.ts")
    ):
        required_missing.append("mcp_server.py|mcp_server.ts")
    bundle_check = ArtifactCheck(
        "bundle",
        "files",
        not required_missing,
        "complete" if not required_missing else f"missing: {', '.join(required_missing)}",
    )

    checks: list[ArtifactCheck] = [bundle_check]
    toolchain_checks = _toolchain_checks(directory, env)
    checks.extend(toolchain_checks)

    file_leak_check = _leak_scan_files(directory, bindings)
    checks.append(file_leak_check)
    leak_checks: list[ArtifactCheck] = [file_leak_check]

    replay_checks: list[ArtifactCheck] = []
    for index, spec in enumerate(spec_list):
        if _is_dynamic_signature(spec):
            continue
        if not live:
            continue
        tool_name = effective_names[index]
        if not allow_mutations and _is_mutating_spec(spec):
            for target in ("client.py", "client.ts", "commands.sh"):
                if (directory / target).exists():
                    replay_checks.append(
                        ArtifactCheck(target, tool_name, True, SKIP_MUTATION_NOTE)
                    )
            continue
        args = _sample_args(spec)

        if (directory / "client.py").exists():
            try:
                converted = _run_client_python(
                    spec,
                    tool_name,
                    args,
                    directory,
                    env,
                    insecure=insecure,
                    timeout=timeout,
                )
                if converted is None:
                    replay_checks.append(
                        ArtifactCheck("client.py", tool_name, False, "no output")
                    )
                else:
                    status, payload = converted
                    passed, detail = _compare_payload(spec, status, payload)
                    replay_checks.append(
                        ArtifactCheck("client.py", tool_name, passed, detail)
                    )
            except Exception as exc:
                replay_checks.append(
                    ArtifactCheck("client.py", tool_name, False, _truncate(str(exc)))
                )
        if (directory / "client.ts").exists():
            try:
                converted = _run_client_ts(
                    spec,
                    tool_name,
                    args,
                    directory,
                    env,
                    insecure=insecure,
                    timeout=timeout,
                )
                if converted is None:
                    replay_checks.append(
                        ArtifactCheck("client.ts", tool_name, False, "no output")
                    )
                else:
                    status, payload = converted
                    passed, detail = _compare_payload(spec, status, payload)
                    replay_checks.append(
                        ArtifactCheck("client.ts", tool_name, passed, detail)
                    )
            except Exception as exc:
                replay_checks.append(
                    ArtifactCheck("client.ts", tool_name, False, _truncate(str(exc)))
                )

        try:
            status, payload = _run_curl(
                spec,
                tool_name,
                directory,
                env,
                insecure=insecure,
                timeout=timeout,
            )
            passed, detail = _compare_payload(
                spec, status, payload, require_status=True
            )
            replay_checks.append(
                ArtifactCheck("commands.sh", tool_name, passed, detail)
            )
        except Exception as exc:
            replay_checks.append(
                ArtifactCheck(
                    "commands.sh", tool_name, False, _truncate(str(exc))
                )
            )

    for server_name in ("mcp_server.py", "mcp_server.ts"):
        server_path = directory / server_name
        if not server_path.exists():
            continue
        server_replay, server_leaks = _verify_mcp_server(
            server_name,
            server_path,
            spec_list,
            effective_names,
            args_by_effective,
            bindings,
            env,
            timeout=timeout,
            live=live,
            allow_mutations=allow_mutations,
        )
        replay_checks.extend(server_replay)
        checks.extend(server_leaks)
        leak_checks.extend(server_leaks)

    checks.extend(replay_checks)
    # Avoid duplicate entries for the file leak check while preserving ordering.
    deduped_checks: list[ArtifactCheck] = []
    seen_ids: set[int] = set()
    for check in checks:
        if id(check) in seen_ids:
            continue
        seen_ids.add(id(check))
        deduped_checks.append(check)
    leak_scan_passed = all(check.passed for check in leak_checks)
    passed = all(check.passed for check in deduped_checks) and leak_scan_passed
    return VerifyReport(
        passed=passed,
        checks=deduped_checks,
        leak_scan_passed=leak_scan_passed,
        toolchain_checks=toolchain_checks,
        replay_checks=replay_checks,
    )


def report_to_dict(report: VerifyReport) -> dict[str, Any]:
    return {
        "passed": report.passed,
        "leak_scan_passed": report.leak_scan_passed,
        "checks": [check.__dict__ for check in report.checks],
        "toolchain_checks": [check.__dict__ for check in report.toolchain_checks],
        "replay_checks": [check.__dict__ for check in report.replay_checks],
    }


__all__ = [
    "ArtifactCheck",
    "VerifyReport",
    "report_to_dict",
    "verify_exported_bundle",
]
