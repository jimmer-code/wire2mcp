from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from wire2mcp.export._common import build_credential_bindings
from wire2mcp.ir import EndpointSpec, SecretBinding

_TOKEN_PREFIXES = (
    "tok_",
    "sk_",
    "pk_",
    "w2m_",
    "rpc_sec_",
    "ghp_",
    "gho_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "AKIA",
    "eyJ",
)
_ENV_VAR_RE = re.compile(r"^(?:WIRE2MCP_[A-Z0-9_]+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$")
_MIME_RE = re.compile(r"^[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+$")
_HEADER_NAME_RE = re.compile(r"^[a-z]+(?:-[a-z]+)+$")
_SIMPLE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_QUERY_PAIR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=[^=&]+$")
_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
_LOWER_SNAKE_RE = re.compile(r"^[a-z_][a-z0-9]*(?:_[a-z0-9]+)+$")
_PASCAL_IDENT_RE = re.compile(r"^[A-Z][A-Za-z0-9]*(?:[A-Z][a-z0-9]+)+$")
_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_./:+-])([A-Za-z0-9_][A-Za-z0-9_\-+/=.:]{15,})")
_AUTH_HEADER_RE = re.compile(
    r"(?i)\bauthorization[\"']?\]?\s*[:=]\s*[\"']?\s*(?:bearer|basic)\s+([A-Za-z0-9._~+/=-]{4,})"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?i)\b(?:set-)?cookie[\"']?\]?\s*[:=]\s*[\"']?\s*([A-Za-z0-9_\-]+)=([^\s;'\"`]{4,})"
)


class SecretLeakError(RuntimeError):
    """Raised when generated artifacts contain a credential or high-entropy literal."""


def extract_secret_bindings(specs: Sequence[EndpointSpec]) -> list[SecretBinding]:
    _, bindings = build_credential_bindings(specs)
    return bindings


def _env_quote(value: str) -> str:
    if value and not re.search(r"[\s#\"'\\$]", value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_env_template(
    bindings: Sequence[SecretBinding], include_values: bool = False
) -> str:
    lines = [
        "# wire2mcp environment template",
        "# Fill in every variable before running the generated artifacts.",
        "# Never commit .env.local or real credentials to version control.",
    ]
    for binding in bindings:
        lines.append("")
        lines.append(f"# {binding.location} {binding.name}")
        if binding.prefix:
            lines.append(f"# client adds prefix: {binding.prefix.strip()}")
        if include_values:
            value = binding.sample_value if binding.sample_value else ""
            lines.append(f"{binding.env_var}={_env_quote(value)}")
        else:
            lines.append(f"{binding.env_var}=replace_me")
    if not bindings:
        lines.append("")
        lines.append("# No credential bindings were detected.")
    return "\n".join(lines) + "\n"


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _looks_like_secret_candidate(token: str) -> bool:
    if len(token) < 16:
        return False
    if _ENV_VAR_RE.match(token):
        return False
    if _MIME_RE.match(token):
        return False
    lowered = token.lower()
    if lowered.startswith(("http://", "https://", "ws://", "wss://")):
        return False
    if "://" in token:
        return False
    if _HEADER_NAME_RE.match(token):
        return False
    if _QUERY_PAIR_RE.match(token):
        return False
    if _DOTTED_IDENT_RE.match(token):
        return False
    slash_parts = token.split("/")
    if len(slash_parts) >= 3 and all(part.isalpha() for part in slash_parts):
        return False
    prefixed = token.startswith(_TOKEN_PREFIXES)
    if not prefixed and (_LOWER_SNAKE_RE.match(token) or _PASCAL_IDENT_RE.match(token)):
        return False
    if not prefixed and "-" in token and token == token.lower():
        hyphen_parts = token.split("-")
        word_parts = sum(
            1
            for part in hyphen_parts
            if len(part) >= 2 and part.isalpha()
        )
        has_numeric_segment = any(part.isdigit() for part in hyphen_parts)
        if word_parts >= 2 and has_numeric_segment:
            return False
    has_digit = any(char.isdigit() for char in token)
    if _SIMPLE_IDENT_RE.match(token) and not prefixed and not has_digit:
        return False
    if token.isdigit():
        return False
    if not prefixed:
        mixed_case = any(char.islower() for char in token) and any(
            char.isupper() for char in token
        )
        if not has_digit and not mixed_case:
            return False
    return shannon_entropy(token) >= 3.4


def scan_for_leaked_secrets(
    text: str, forbidden_literals: Sequence[str] = ()
) -> list[str]:
    findings: list[str] = []
    for index, literal in enumerate(forbidden_literals):
        if literal and literal in text:
            findings.append(f"forbidden literal #{index + 1} found in output")
    for match in _AUTH_HEADER_RE.finditer(text):
        token = match.group(1)
        if not token.startswith(("$", "{", "<", "%")):
            findings.append(
                f"hardcoded Authorization header literal at offset {match.start()}"
            )
            break
    for match in _COOKIE_HEADER_RE.finditer(text):
        value = match.group(2)
        if not value.startswith(("$", "{", "<", "%")):
            findings.append(f"hardcoded Cookie header literal at offset {match.start()}")
            break
    for match in _CANDIDATE_RE.finditer(text):
        token = match.group(1).rstrip(".:")
        if _looks_like_secret_candidate(token):
            findings.append(
                f"high-entropy token literal at offset {match.start()} "
                f"(length {len(token)}, entropy {shannon_entropy(token):.2f})"
            )
    return findings


def assert_no_leaks(
    files: Mapping[str, str],
    bindings: Sequence[SecretBinding],
    mcp_tools_schema: Any = None,
) -> None:
    forbidden: list[str] = []
    seen: set[str] = set()
    for binding in bindings:
        candidates = [binding.sample_value]
        if binding.prefix and binding.sample_value:
            candidates.append(f"{binding.prefix}{binding.sample_value}")
        for value in candidates:
            if value and value not in seen:
                seen.add(value)
                forbidden.append(value)
    problems: list[str] = []
    for name, content in files.items():
        findings = scan_for_leaked_secrets(content, forbidden)
        for finding in findings:
            problems.append(f"{name}: {finding}")
    if mcp_tools_schema is not None:
        serialized = json.dumps(
            mcp_tools_schema, ensure_ascii=False, sort_keys=True, default=str
        )
        findings = scan_for_leaked_secrets(serialized, forbidden)
        for finding in findings:
            problems.append(f"mcp tools schema: {finding}")
    if problems:
        raise SecretLeakError(
            "Generated artifacts leak credentials or high-entropy secrets:\n"
            + "\n".join(problems)
        )
