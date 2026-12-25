from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote, unquote, unquote_plus

from wire2mcp.export._common import _sanitize_comment, build_credential_bindings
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
_SECRET_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?:sk_live_|sk_test_|github_pat_|rpc_sec_|ghp_|gho_|tok_|w2m_|xoxb-|xoxp-|AKIA)"
    r"[A-Za-z0-9_\-/+=.]{6,}"
)
_INLINE_SECRET_KEY_TOKENS = {
    "password",
    "passwd",
    "passcode",
    "passphrase",
    "pass",
    "pwd",
    "pin",
    "secret",
    "token",
    "apikey",
    "authorization",
}
_INLINE_SECRET_KEY_COMPOUNDS = {
    "client_secret",
    "refresh_token",
    "access_token",
    "auth_token",
    "private_key",
    "session_token",
    "api_key",
    "access_key",
}
_GENERIC_KV_QUOTED_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<key>[A-Za-z_][A-Za-z0-9_-]{1,63})"
    r"[\"'`]?\]?\s*(?P<sep>[:=])\s*(?P<quote>[\"'`])(?P<value>[^\"'`\n\r]+)(?P=quote)"
)
_GENERIC_KV_NUMERIC_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<key>[A-Za-z_][A-Za-z0-9_-]{1,63})"
    r"\s*(?P<sep>[:=])\s*(?P<value>[0-9]{4,})\b"
)


def _name_tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [token for token in re.split(r"[^a-z0-9]+", spaced.lower()) if token]


def _is_inline_secret_key(key: str) -> bool:
    tokens = _name_tokens(key)
    if not tokens:
        return False
    if any(token in _INLINE_SECRET_KEY_TOKENS for token in tokens):
        return True
    joined = "_".join(tokens)
    return any(compound in joined for compound in _INLINE_SECRET_KEY_COMPOUNDS)


def _iter_inline_secret_matches(text: str) -> list[tuple[int, str, str]]:
    found: list[tuple[int, str, str]] = []
    for match in _GENERIC_KV_QUOTED_RE.finditer(text):
        key = match.group("key")
        value = match.group("value")
        if _is_inline_secret_key(key) and not is_placeholder_secret_value(value):
            found.append((match.start(), key, value))
    for match in _GENERIC_KV_NUMERIC_RE.finditer(text):
        key = match.group("key")
        value = match.group("value")
        if _is_inline_secret_key(key) and not is_placeholder_secret_value(value):
            found.append((match.start(), key, value))
    return found
_SENSITIVE_NAME_RE = re.compile(
    r"(?i)(?:password|passwd|passcode|passphrase|secret|token|api[_-]?key|apikey|"
    r"authorization|credential|private[_-]?key|access[_-]?key|session(?:[_-]?id)?|cookie|"
    r"(?<![A-Za-z])(?:pass|pwd|pin)(?![A-Za-z]))"
)
_SHORT_SENSITIVE_NAME_TOKENS = {"pass", "pwd", "pin", "passcode", "passphrase"}
_ENV_VAR_RE = re.compile(r"^(?:WIRE2MCP_[A-Z0-9_]+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$")
_ENV_EXPR_RE = re.compile(
    r"^WIRE2MCP_[A-Z0-9_]+(?::[-?][A-Za-z0-9_.@:%+\-]+)?$"
)
_MIME_RE = re.compile(
    r"^[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+(?:;\s*[A-Za-z0-9_.-]+=[A-Za-z0-9_.-]+)*$"
)
_ANALYTICS_COOKIE_NAME_RE = re.compile(r"^(?:Hm_(?:lvt|lpvt|up)_[0-9a-f]{32}|_ga_[A-Z0-9]{8,})$")
_HEADER_NAME_RE = re.compile(r"^[a-z]+(?:-[a-z]+)+$")
_SIMPLE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
_LOWER_SNAKE_RE = re.compile(r"^[a-z_][a-z0-9]*(?:_[a-z0-9]+)+$")
_PASCAL_IDENT_RE = re.compile(r"^[A-Z][a-z]+(?:[A-Z][a-z]+)+$")
_PASCAL_SEGMENT_RE = re.compile(r"[A-Z][a-z0-9]*")
_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_./:+-])([A-Za-z0-9_][A-Za-z0-9_\-+/=.:?&@%]{15,})")
_AUTH_HEADER_RE = re.compile(
    r"(?i)\bauthorization[\"']?\]?\s*[:=]\s*[\"']?\s*(?:bearer|basic)\s+([A-Za-z0-9._~+/=-]{4,})"
)
_COOKIE_HEADER_START_RE = re.compile(
    r"(?i)\b(?:set-)?cookie[\"']?\]?\s*[:=]\s*"
)
_PLACEHOLDER_VALUES = {
    "replace_me",
    "redacted",
    "<redacted>",
    "<value>",
    "none",
    "null",
    "true",
    "false",
    "example",
    "placeholder",
}


class SecretLeakError(RuntimeError):
    """Raised when generated artifacts contain a credential or high-entropy literal."""


def extract_secret_bindings(specs: Sequence[EndpointSpec]) -> list[SecretBinding]:
    _, bindings = build_credential_bindings(specs)
    return bindings


def _env_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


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
        lines.append(
            f"# {_sanitize_comment(binding.location)} {_sanitize_comment(binding.name)}"
        )
        if binding.prefix:
            lines.append(
                f"# client adds prefix: {_sanitize_comment(binding.prefix.strip())}"
            )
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


def is_sensitive_param_name(name: str) -> bool:
    if _SENSITIVE_NAME_RE.search(name):
        return True
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    tokens = [token for token in re.split(r"[^a-z0-9]+", spaced.lower()) if token]
    return any(token in _SHORT_SENSITIVE_NAME_TOKENS for token in tokens)


def is_placeholder_secret_value(value: str) -> bool:
    lowered = value.strip().lower()
    if not lowered:
        return True
    if lowered in _PLACEHOLDER_VALUES or lowered in {"bearer", "basic"}:
        return True
    return lowered.startswith(("$", "{", "<", "%", "os.environ", "process.env", "wire2mcp_"))


def is_secret_prefixed_token(token: str) -> bool:
    if not token:
        return False
    lowered = token.lower()
    if lowered.startswith("w2m_") and token == lowered:
        suffix = token[4:]
        if not any(char.isdigit() for char in suffix) and re.fullmatch(
            r"[a-z0-9_]+", suffix
        ):
            return False
    return True


def has_secret_prefix(text: str) -> bool:
    return any(
        is_secret_prefixed_token(match.group(0))
        for match in _SECRET_PREFIX_RE.finditer(text)
    )


def _looks_like_pascal_code_identifier(token: str) -> bool:
    if not token or not token[0].isupper():
        return False
    if not re.fullmatch(r"[A-Za-z0-9]+", token):
        return False
    segments = _PASCAL_SEGMENT_RE.findall(token)
    if len(segments) < 2:
        return False
    return any(len(segment) >= 3 and segment.isalpha() for segment in segments)


def looks_like_secret_token(token: str) -> bool:
    if not token:
        return False
    prefix_match = _SECRET_PREFIX_RE.search(token)
    if prefix_match is not None and is_secret_prefixed_token(prefix_match.group(0)):
        return True
    if len(token) < 16:
        if token.lower().startswith(("sk_live_", "sk_test_", "ghp_", "gho_", "tok_", "rpc_sec_")):
            return is_secret_prefixed_token(token)
        return False
    if _ENV_VAR_RE.match(token) or "__WIRE2MCP_" in token:
        return False
    if _MIME_RE.match(token) or _ANALYTICS_COOKIE_NAME_RE.match(token):
        return False
    if _HEADER_NAME_RE.match(token):
        return False
    if _DOTTED_IDENT_RE.match(token):
        return False
    prefixed = any(
        token.startswith(prefix) for prefix in _TOKEN_PREFIXES if prefix != "w2m_"
    ) or (
        token.startswith("w2m_")
        and is_secret_prefixed_token(token)
        and _SECRET_PREFIX_RE.match(token) is not None
    )
    if prefixed:
        return shannon_entropy(token) >= 2.8 or any(char.isdigit() for char in token)
    if (
        _LOWER_SNAKE_RE.match(token)
        or _PASCAL_IDENT_RE.match(token)
        or _looks_like_pascal_code_identifier(token)
    ):
        return False
    if "-" in token and token == token.lower():
        hyphen_parts = token.split("-")
        word_parts = sum(1 for part in hyphen_parts if len(part) >= 2 and part.isalpha())
        has_numeric_segment = any(part.isdigit() for part in hyphen_parts)
        if word_parts >= 2 and has_numeric_segment:
            return False
    has_digit = any(char.isdigit() for char in token)
    if _SIMPLE_IDENT_RE.match(token) and not has_digit:
        return False
    if token.isdigit():
        return False
    mixed_case = any(char.islower() for char in token) and any(char.isupper() for char in token)
    if not has_digit and not mixed_case:
        return False
    return shannon_entropy(token) >= 3.4


def is_secret_like_text(value: str) -> bool:
    if not value:
        return False
    if has_secret_prefix(value):
        return True
    if _iter_inline_secret_matches(value):
        return True
    for match in _CANDIDATE_RE.finditer(value):
        token = match.group(1).rstrip(".:")
        if _token_has_secret(token):
            return True
    return False


def _literal_variants(literal: str) -> list[str]:
    variants: list[str] = [literal]
    encoded_url = quote(literal, safe="")
    if encoded_url != literal:
        variants.append(encoded_url)
        lowered = re.sub(
            r"%[0-9A-F]{2}",
            lambda match: match.group(0).lower(),
            encoded_url,
        )
        if lowered not in variants:
            variants.append(lowered)
    raw_bytes = literal.encode("utf-8", errors="replace")
    if len(raw_bytes) >= 4:
        full_percent_upper = "".join(f"%{byte:02X}" for byte in raw_bytes)
        full_percent_lower = "".join(f"%{byte:02x}" for byte in raw_bytes)
        for variant in (full_percent_upper, full_percent_lower):
            if variant not in variants:
                variants.append(variant)
        b64 = base64.b64encode(raw_bytes).decode("ascii")
        variants.append(b64)
        if b64.rstrip("=") not in variants:
            variants.append(b64.rstrip("="))
        hex_chunks = [f"\\x{byte:02x}" for byte in raw_bytes]
        variants.append("".join(hex_chunks))
        variants.append("".join(chunk.replace("\\x", "\\x").upper() for chunk in hex_chunks))
        upper_x = "".join(f"\\x{byte:02X}" for byte in raw_bytes)
        if upper_x not in variants:
            variants.append(upper_x)
        hex_0x = [f"0x{byte:02x}" for byte in raw_bytes]
        variants.append(", ".join(hex_0x))
        variants.append(",".join(hex_0x))
        dec = [str(byte) for byte in raw_bytes]
        variants.append(", ".join(dec))
        variants.append(",".join(dec))
        variants.append("[" + ", ".join(dec) + "]")
        variants.append("(" + ", ".join(hex_0x) + ")")
    return [variant for variant in variants if variant]


def _segment_candidates(segment: str) -> list[str]:
    raw = segment.strip("()[]{}\"'`,;")
    if not raw:
        return []
    out = [raw]
    decoded = unquote(raw)
    if decoded != raw:
        out.append(decoded)
    decoded_plus = unquote_plus(raw)
    if decoded_plus not in out:
        out.append(decoded_plus)
    return out


def _is_query_pair_token(value: str) -> bool:
    key, sep, rest = value.partition("=")
    if not sep or not rest.strip("="):
        return False
    return re.match(r"^[A-Za-z_][A-Za-z0-9_.\-]*$", key) is not None


def _token_has_secret(token: str) -> bool:
    if not token:
        return False
    value = token.rstrip(".:")
    if not value:
        return False
    if _ENV_EXPR_RE.match(value):
        return False
    if "://" in value:
        return _scan_hosted_or_path(value) != []
    # k=v pairs (URL fragments and query pairs without a scheme)
    if _is_query_pair_token(value):
        return _scan_query_fragment(value) != []
    # Path-like values: split segments instead of exempting the whole string.
    if "/" in value:
        for part in value.split("/"):
            for candidate in _segment_candidates(part):
                if looks_like_secret_token(candidate) or has_secret_prefix(candidate):
                    return True
        return False
    for candidate in _segment_candidates(value):
        if looks_like_secret_token(candidate) or has_secret_prefix(candidate):
            return True
    return False


def _scan_query_fragment(fragment: str) -> list[str]:
    problems: list[str] = []
    for pair in re.split(r"[&;]", fragment):
        if not pair:
            continue
        key, sep, value = pair.partition("=")
        targets = [value] if sep else [pair]
        for target in targets:
            for candidate in _segment_candidates(target):
                if looks_like_secret_token(candidate) or has_secret_prefix(candidate):
                    problems.append(f"secret-like value in query/path segment {key!r}")
                    break
    return problems


def _scan_hosted_or_path(value: str) -> list[str]:
    problems: list[str] = []
    _, _, rest = value.partition("://")
    authority, slash, tail = rest.partition("/")
    if "@" in authority:
        userinfo, _, _ = authority.partition("@")
        for part in userinfo.split(":"):
            for candidate in _segment_candidates(part):
                if looks_like_secret_token(candidate) or has_secret_prefix(candidate):
                    problems.append("secret-like credential in URL userinfo")
                    break
    path_and_query = (slash + tail) if slash else ""
    if not path_and_query:
        return problems
    path_part, qmark, query_part = path_and_query.partition("?")
    path_part = path_part.split("#", 1)[0]
    for segment in path_part.split("/"):
        for candidate in _segment_candidates(segment):
            if looks_like_secret_token(candidate) or has_secret_prefix(candidate):
                problems.append("secret-like token in URL path segment")
                break
    if qmark:
        query_only = query_part.split("#", 1)[0]
        problems.extend(_scan_query_fragment(query_only))
    return problems


def _scan_token_candidate(token: str) -> list[str]:
    value = token.rstrip(".:")
    if not value:
        return []
    if _ENV_VAR_RE.match(value) or _ENV_EXPR_RE.match(value):
        return []
    if "://" in value:
        return _scan_hosted_or_path(value)
    if _is_query_pair_token(value):
        return _scan_query_fragment(value)
    if "/" in value:
        problems = []
        for segment in value.split("/"):
            for candidate in _segment_candidates(segment):
                if looks_like_secret_token(candidate) or has_secret_prefix(candidate):
                    problems.append(
                        f"high-entropy token literal in path segment "
                        f"(length {len(candidate)}, entropy {shannon_entropy(candidate):.2f})"
                    )
                    break
        return problems
    for candidate in _segment_candidates(value):
        if looks_like_secret_token(candidate):
            return [
                f"high-entropy token literal at offset placeholder "
                f"(length {len(candidate)}, entropy {shannon_entropy(candidate):.2f})"
            ]
    return []


def _cookie_header_findings(text: str) -> list[str]:
    for match in _COOKIE_HEADER_START_RE.finditer(text):
        segment = text[match.end() :].splitlines()[0] if match.end() < len(text) else ""
        for raw_pair in segment.split(";"):
            pair = raw_pair.strip().strip("\"'")
            if "=" not in pair:
                continue
            name, _, value = pair.partition("=")
            name = name.strip().strip("\"'")
            value = value.strip().strip("\"'")
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
                continue
            if not value or value.startswith(("$", "{", "<", "%")):
                continue
            if "WIRE2MCP_" in value:
                continue
            if (
                is_sensitive_param_name(name)
                or has_secret_prefix(value)
                or looks_like_secret_token(value)
                or is_secret_like_text(value)
            ):
                return [f"hardcoded Cookie header literal at offset {match.start()}"]
    return []


def scan_for_leaked_secrets(
    text: str, forbidden_literals: Sequence[str] = ()
) -> list[str]:
    findings: list[str] = []
    decoded_text = unquote_plus(text)
    for index, literal in enumerate(forbidden_literals):
        if not literal:
            continue
        variants = _literal_variants(literal)
        if any(variant and (variant in text or variant in decoded_text) for variant in variants):
            findings.append(f"forbidden literal #{index + 1} found in output")
    for match in _AUTH_HEADER_RE.finditer(text):
        token = match.group(1)
        if not token.startswith(("$", "{", "<", "%")):
            findings.append(
                f"hardcoded Authorization header literal at offset {match.start()}"
            )
            break
    findings.extend(_cookie_header_findings(text))
    for offset, key, _value in _iter_inline_secret_matches(text):
        findings.append(f"hardcoded {key} literal at offset {offset}")
    for match in _SECRET_PREFIX_RE.finditer(text):
        if is_secret_prefixed_token(match.group(0)):
            findings.append(
                f"secret-prefixed token at offset {match.start()} "
                f"(length {len(match.group(0))})"
            )
    seen_messages: set[str] = set()
    for match in _CANDIDATE_RE.finditer(text):
        token = match.group(1).rstrip(".:")
        if _token_has_secret(token):
            for finding in _scan_token_candidate(token):
                message = finding.replace("offset placeholder", f"offset {match.start()}")
                if message not in seen_messages:
                    seen_messages.add(message)
                    findings.append(message)
    return findings


def assert_no_leaks(
    files: Mapping[str, str],
    bindings: Sequence[SecretBinding],
    mcp_tools_schema: Any = None,
) -> None:
    forbidden: list[str] = []
    seen: set[str] = set()
    for binding in bindings:
        sample = binding.sample_value
        if sample and len(sample) >= 6 and sample not in seen:
            seen.add(sample)
            forbidden.append(sample)
        composed = f"{binding.prefix}{sample}" if binding.prefix and sample else ""
        if composed and len(composed) >= 6 and composed not in seen:
            seen.add(composed)
            forbidden.append(composed)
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


def scrub_secret_text(text: str, secrets: Sequence[str] = ()) -> str:
    """Redact known secret literals and obvious inline credential patterns."""

    if not text:
        return text
    cleaned = text
    for secret in secrets:
        if not secret or len(secret) < 4:
            continue
        for variant in _literal_variants(secret):
            if variant and variant in cleaned:
                cleaned = cleaned.replace(variant, "<redacted>")
    def _replace_kv_quoted(match: re.Match[str]) -> str:
        key = match.group("key")
        value = match.group("value")
        if not _is_inline_secret_key(key) or is_placeholder_secret_value(value):
            return match.group(0)
        return (
            f"{key}{match.group('sep')}"
            f"{match.group('quote')}<redacted>{match.group('quote')}"
        )

    def _replace_kv_numeric(match: re.Match[str]) -> str:
        key = match.group("key")
        value = match.group("value")
        if not _is_inline_secret_key(key) or is_placeholder_secret_value(value):
            return match.group(0)
        return f"{key}{match.group('sep')}<redacted>"

    cleaned = _GENERIC_KV_QUOTED_RE.sub(_replace_kv_quoted, cleaned)
    cleaned = _GENERIC_KV_NUMERIC_RE.sub(_replace_kv_numeric, cleaned)

    def _replace_prefix(match: re.Match[str]) -> str:
        if is_secret_prefixed_token(match.group(0)):
            return "<redacted>"
        return match.group(0)

    cleaned = _SECRET_PREFIX_RE.sub(_replace_prefix, cleaned)
    for match in list(_CANDIDATE_RE.finditer(cleaned)):
        token = match.group(1).rstrip(".:")
        if _token_has_secret(token):
            replacement = "<redacted>"
            if "/" in token:
                # Scrub only the offending segments, preserving path structure.
                parts = token.split("/")
                new_parts = [
                    replacement
                    if _token_has_secret(part)
                    else part
                    for part in parts
                ]
                replacement = "/".join(new_parts)
            elif _is_query_pair_token(token):
                key, sep, _ = token.partition("=")
                replacement = f"{key}{sep}<redacted>"
            cleaned = cleaned.replace(token, replacement)
    return cleaned
