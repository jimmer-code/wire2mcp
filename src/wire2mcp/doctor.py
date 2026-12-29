"""Offline diagnostics for trusted wire2mcp export directories."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from wire2mcp.export import SecretLeakError, assert_no_leaks
from wire2mcp.export.redact import is_placeholder_secret_value
from wire2mcp.verify import mcp_handshake

_OPTIONAL = {
    "WIRE2MCP_CONTRACT_LIVE",
    "WIRE2MCP_CONTRACT_ALLOW_MUTATIONS",
    "WIRE2MCP_BASE_URL",
    "WIRE2MCP_INSECURE",
    "WIRE2MCP_SIGNER_CMD",
    "WIRE2MCP_AUTH_REFRESH_CMD",
    "WIRE2MCP_ENV_FILE",
    "WIRE2MCP_AUTH_FAILURE_REGEX",
}
_REFERENCE = re.compile(
    r"""(?:os\.(?:getenv\(|environ(?:\.get\(|\[))|process\.env\[|_require_env\()\s*["'](WIRE2MCP_\w+)["']"""
    r"""|process\.env\.(WIRE2MCP_\w+)|\$\{?(WIRE2MCP_\w+)"""
)
_ASSIGNMENT = re.compile(r"(?m)^\s*(?:export\s+)?(WIRE2MCP_\w+)[ \t]*=(.*)$")
_INVOKER = re.compile(r"""(?m)^\s*["']([^"']+)["']:\s*_invoke_\w+,""")
_TYPES = {"string", "integer", "number", "boolean", "object", "array", "null"}


@dataclass(frozen=True)
class Check:
    target: str
    status: Literal["pass", "fail", "skip"]
    detail: str


def _environment(files: dict[str, str]) -> Check:
    template = files.get(".env.example")
    if template is None:
        return Check("Environment", "fail", "Missing .env.example")
    names = [key for key, _ in _ASSIGNMENT.findall(template)]
    declared = set(names)
    if len(names) != len(declared):
        return Check("Environment", "fail", "Duplicate variables in .env.example")
    used: set[str] = set()
    for name, source in files.items():
        if name.endswith((".py", ".ts", ".sh")):
            for match in _REFERENCE.finditer(source):
                used.update(key for key in match.groups() if key)
    required = {key for key in used - _OPTIONAL if not key.startswith("WIRE2MCP_ARG_")}
    issues = []
    for label, diff in [("Missing", required - declared), ("Unused", declared - used)]:
        if diff:
            issues.append(label + " " + ", ".join(sorted(diff)))
    if issues:
        return Check("Environment", "fail", ". ".join(issues))
    return Check("Environment", "pass", f"{len(declared)} variables matched")


def _valid_schema(schema: Any) -> bool:
    if not isinstance(schema, dict):
        return False
    if "anyOf" in schema:
        options = schema["anyOf"]
        return isinstance(options, list) and bool(options) and all(map(_valid_schema, options))
    kind = schema.get("type")
    types = kind if isinstance(kind, list) else [kind]
    if not types or not all(isinstance(t, str) and t in _TYPES for t in types):
        return False
    if len(set(types)) != len(types):
        return False
    if "enum" in schema and (not isinstance(schema["enum"], list) or not schema["enum"]):
        return False
    extra = schema.get("additionalProperties", True)
    if not isinstance(extra, bool) and not _valid_schema(extra):
        return False
    if "items" in schema and not _valid_schema(schema["items"]):
        return False
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    return (
        isinstance(properties, dict)
        and all(map(_valid_schema, properties.values()))
        and isinstance(required, list)
        and all(isinstance(key, str) and key in properties for key in required)
        and len(set(required)) == len(required)
    )


class ProtocolError(Exception):
    """A diagnostic safe to display without including server output."""


def _tool_schemas(tools: Any) -> dict[str, Any]:
    if not isinstance(tools, list) or not tools:
        raise ProtocolError("tools/list returned no tools")
    schemas = {}
    for tool in tools:
        if not isinstance(tool, dict):
            raise ProtocolError("Invalid tool entry")
        name = tool.get("name")
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[\w.-]{1,128}", name, re.ASCII)
            or name in schemas
        ):
            raise ProtocolError("Invalid or duplicate tool name")
        schema = tool.get("inputSchema")
        if (
            not isinstance(schema, dict)
            or not _valid_schema(schema)
            or schema.get("type") != "object"
            or "properties" not in schema
        ):
            raise ProtocolError("Invalid tool inputSchema")
        schemas[name] = schema
    return schemas


async def _handshake(command: list[str], root: Path) -> dict[str, Any]:
    process = await asyncio.create_subprocess_exec(
        *command,
        cwd=root,
        env={"PATH": os.defpath, "LANG": "C.UTF-8"},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        limit=4 * 1024 * 1024,
    )
    schemas: dict[str, Any] = {}
    assert process.stdin and process.stdout
    try:
        async with asyncio.timeout(8):
            for request in mcp_handshake():
                process.stdin.write(json.dumps(request).encode() + b"\n")
                await process.stdin.drain()
                if "id" not in request:
                    continue
                response = json.loads(await process.stdout.readline())
                if (
                    not isinstance(response, dict)
                    or response.get("jsonrpc") != "2.0"
                    or type(response.get("id")) is not int
                    or response["id"] != request["id"]
                    or "error" in response
                    or not isinstance(response.get("result"), dict)
                ):
                    raise ProtocolError(f"Invalid JSON-RPC response to {request['method']}")
                result = response["result"]
                if request["method"] == "initialize":
                    info = result.get("serverInfo")
                    capabilities = result.get("capabilities")
                    if (
                        result.get("protocolVersion") != request["params"]["protocolVersion"]
                        or not isinstance(info, dict)
                        or not all(
                            isinstance(info.get(k), str) and info[k] for k in ("name", "version")
                        )
                        or not isinstance(capabilities, dict)
                        or not isinstance(capabilities.get("tools"), dict)
                    ):
                        raise ProtocolError("Invalid initialize result or missing tools capability")
                else:
                    assert_no_leaks({}, [], mcp_tools_schema=result)
                    schemas = _tool_schemas(result.get("tools"))
            process.stdin.close()
            if await process.stdout.read(1) or await process.wait():
                raise ProtocolError("Unexpected output or nonzero exit after tools/list")
            return schemas
    finally:
        if process.returncode is None:
            process.kill()
            await process.communicate()


def _node() -> str | None:
    node = shutil.which("node")
    if node:
        try:
            result = subprocess.run([node, "--version"], capture_output=True, env={}, timeout=3)
            if result.returncode == 0 and re.match(rb"v24\.", result.stdout):
                return node
        except (OSError, subprocess.TimeoutExpired):
            pass
    return None


def _servers(root: Path, files: dict[str, str]) -> list[Check]:
    checks = []
    expected = set(re.findall(r"(?m)^# tool: (\S+)$", files.get("commands.sh", "")))
    baseline = None
    for name in ("mcp_server.py", "mcp_server.ts"):
        if name not in files:
            continue
        command = [sys.executable, "-I", "-B", name]
        if name.endswith(".ts"):
            node = _node()
            if not node:
                checks.append(Check(name, "skip", "Node 24 unavailable"))
                continue
            command = [node, name]
        try:
            schemas = asyncio.run(_handshake(command, root))
            invokers = set(_INVOKER.findall(files[name]))
            if (expected and expected != schemas.keys()) or (
                "_INVOKERS" in files[name] and invokers != schemas.keys()
            ):
                raise ProtocolError("tools/list differs from exported tools")
            if baseline is not None and baseline != schemas:
                raise ProtocolError("Tool schemas differ between runtimes")
            baseline = schemas
            count = len(schemas)
            checks.append(
                Check(
                    name,
                    "pass",
                    f"initialize + tools/list · {count} tool{'s' if count != 1 else ''}",
                )
            )
        except ProtocolError as exc:
            checks.append(Check(name, "fail", str(exc)))
        except TimeoutError:
            checks.append(Check(name, "fail", "MCP handshake timed out"))
        except SecretLeakError:
            checks.append(Check(name, "fail", "Secret Leak Gate blocked tools/list"))
        except (ValueError, OSError, RecursionError):
            checks.append(Check(name, "fail", "Server failed to start or returned invalid JSON"))
    if not checks:
        checks.append(Check("MCP", "fail", "Missing mcp_server.py or mcp_server.ts"))
    elif all(check.status == "skip" for check in checks):
        checks.append(Check("MCP", "fail", "No runtime available for a handshake"))
    return checks


def _check_directory(root: Path) -> list[Check]:
    if not root.is_dir():
        return [Check("Directory", "fail", "Export directory unavailable")]
    files = {}
    ignored = {".git", ".venv", "__pycache__", "node_modules"}
    for folder, dirs, names in root.walk():
        dirs[:] = [name for name in dirs if name not in ignored]
        for name in names:
            path = folder / name
            if path.is_symlink() or not path.is_file():
                return [Check("Directory", "fail", "Expected regular export files")]
            relative = path.relative_to(root).as_posix()
            files[relative] = path.read_text(encoding="utf-8", errors="replace")
    checks = [_environment(files)]
    # Studio packages a second copy of the selected server and its template in bundle/.
    if (root / "bundle").is_dir():
        servers = [name for name in ("mcp_server.py", "mcp_server.ts") if "bundle/" + name in files]
        if not servers or any(
            files.get("bundle/" + name) != files.get(name) for name in [*servers, ".env.example"]
        ):
            checks.append(
                Check("Bundle", "fail", "Server or template differs from the root export")
            )
    try:
        assert_no_leaks(files, [])
        for name, source in files.items():
            if Path(name).name.startswith(".env"):
                for _, value in _ASSIGNMENT.findall(source):
                    if not is_placeholder_secret_value(value.strip().strip("'\"")):
                        raise SecretLeakError("Non-placeholder environment value")
        checks.append(Check("Secret Leak Gate", "pass", f"{len(files)} files scanned"))
    except SecretLeakError:
        checks.append(Check("Secret Leak Gate", "fail", "Possible plaintext credential"))
    checks.extend(_servers(root, files))
    return checks


def doctor(root: Path) -> dict[str, Any]:
    try:
        checks = _check_directory(root)
    except OSError:
        checks = [Check("Directory", "fail", "Cannot read export files")]
    return {
        "passed": all(check.status != "fail" for check in checks),
        "checks": [asdict(check) for check in checks],
    }
