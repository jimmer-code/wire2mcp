from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

from wire2mcp.analysis.equivalence import discover_volatile_paths, responses_equivalent
from wire2mcp.analysis.replay import (
    ReplayResult,
    diagnose_tls_and_replay,
    send_request,
)
from wire2mcp.codecs import decode_body
from wire2mcp.ir import (
    AblationReport,
    BodyPayload,
    CanonicalFlow,
    EndpointCluster,
    SignatureDiagnosis,
    TlsDiagnosis,
)

_EXCLUDED_HEADER_ATOMS = {
    "cookie",
    "content-length",
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "content-encoding",
    "expect",
}

_BROWSER_NOISE_HEADERS = {
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "cache-control",
    "pragma",
    "dnt",
    "priority",
    "origin",
    "referer",
    "upgrade-insecure-requests",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "x-forwarded-for",
    "x-b3-traceid",
    "x-b3-spanid",
    "x-datadog-trace-id",
    "x-request-id",
}

_ANALYTICS_NOISE_COOKIES = {
    "_ga",
    "_gid",
    "_fbp",
    "hmaccount",
}
_ANALYTICS_NOISE_COOKIE_PREFIXES = (
    "_ga_",
    "hm_lvt_",
    "hm_lpvt_",
    "hm_up_",
)


def _is_universal_noise_atom(atom: str) -> bool:
    lower = atom.lower()
    if lower in _BROWSER_NOISE_HEADERS or lower in _ANALYTICS_NOISE_COOKIES:
        return True
    return lower.startswith(_ANALYTICS_NOISE_COOKIE_PREFIXES)

_SIGNATURE_TERMS = (
    "signature",
    "expired",
    "replay",
    "nonce",
    "timestamp",
    "hmac",
)

_STRONG_SIGNATURE_TERMS = (
    "signature",
    "replay",
    "nonce",
    "timestamp",
    "hmac",
)

_EXPLICIT_SIGNATURE_ERROR_PHRASES = (
    "invalid signature",
    "invalid_signature",
    "signature expired",
    "signature_expired",
    "signature mismatch",
    "bad signature",
    "missing signature",
    "missing_signature",
    "replay_detected",
    "replay detected",
    "invalid nonce",
    "bad nonce",
    "nonce reused",
    "timestamp expired",
    "timestamp_expired",
    "timestamp drift",
    "hmac",
)

_EXPLICIT_AUTH_ERROR_PHRASES = (
    "session token expired",
    "session expired",
    "token expired",
    "token_expired",
    "invalid token",
    "jwt expired",
    "expired token",
    "unauthorized",
)

_READ_LIKE_PATH_TOKENS = ("query", "get", "list", "search", "fetch")

SKIP_MUTATION_NOTE = (
    "Skipped live replay for mutating endpoint "
    "(pass allow_mutations=True / --allow-mutations to test live)"
)
_SKIP_MUTATION_NOTE = SKIP_MUTATION_NOTE

_DIAGNOSE_TWO_REQUEST_REASONS = {
    "TLS_HANDSHAKE_REJECTED",
    "TLS_JA3_WAF_BLOCK",
    "CURL_CFFI_PROBE_FAILED",
    "CURL_CFFI_STATUS_MISMATCH",
}


@dataclass(frozen=True)
class _BuiltRequest:
    method: str
    url: str
    headers: tuple[tuple[str, str], ...]
    body: bytes
    http_version: str


def _header_atom_names(flow: CanonicalFlow) -> list[str]:
    return [
        key.lower()
        for key, _ in flow.request.headers
        if key.lower() not in _EXCLUDED_HEADER_ATOMS and not key.startswith(":")
    ]


def _cookie_atom_names(flow: CanonicalFlow) -> list[str]:
    return [key for key, _ in flow.request.cookies]


def _query_atom_names(flow: CanonicalFlow) -> list[str]:
    return [key for key, _ in flow.request.query]


def _unique_in_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _atoms_for_flow(flow: CanonicalFlow) -> list[str]:
    return _unique_in_order(
        _header_atom_names(flow)
        + _unique_in_order(_cookie_atom_names(flow))
        + _unique_in_order(_query_atom_names(flow))
    )


def _cluster_atoms(cluster: EndpointCluster) -> list[str]:
    combined: list[str] = []
    for flow in cluster.flows:
        combined.extend(_atoms_for_flow(flow))
    return _unique_in_order(combined)


def is_mutating_request(
    method: str,
    protocol: str,
    path: str,
    *,
    graphql_op_type: str | None = None,
    graphql_operation: str | None = None,
) -> bool:
    """Return True when replaying a request live could change server state."""

    method = method.upper()
    if method in {"GET", "HEAD", "OPTIONS"}:
        return False
    if method in {"DELETE", "PUT", "PATCH"}:
        return True
    if method == "POST":
        if protocol == "graphql":
            return graphql_op_type != "query"
        if protocol in ("protobuf", "grpc", "grpc-web", "grpc-web-text"):
            method_segment = path.rstrip("/").rsplit("/", 1)[-1]
            rpc_name = method_segment.rsplit(".", 1)[-1]
            spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", rpc_name)
            tokens = [token for token in re.split(r"[^a-z0-9]+", spaced.lower()) if token]
            return not (bool(tokens) and tokens[0] in _READ_LIKE_PATH_TOKENS)
        return True
    return True


def _is_mutating_cluster(cluster: EndpointCluster) -> bool:
    return is_mutating_request(
        cluster.method,
        cluster.protocol,
        cluster.normalized_path,
        graphql_op_type=cluster.graphql_op_type,
        graphql_operation=cluster.graphql_operation,
    )


def _diagnose_request_count(tls: TlsDiagnosis) -> int:
    if tls.reason == "PREFERRED_CURL_CFFI":
        return 1
    if tls.reason in _DIAGNOSE_TWO_REQUEST_REASONS:
        return 2
    return 1


def _resolve_origin(flow: CanonicalFlow, base_url_override: str | None) -> tuple[str, str, int]:
    if base_url_override:
        parsed = urlsplit(base_url_override)
        scheme = parsed.scheme or flow.request.scheme
        host = parsed.hostname or flow.request.host
        default_port = 443 if scheme == "https" else 80
        port = parsed.port or default_port
        return scheme, host, port
    return flow.request.scheme, flow.request.host, flow.request.port


def _build_request(
    flow: CanonicalFlow,
    atoms: frozenset[str],
    *,
    base_url_override: str | None = None,
    query_override: list[tuple[str, str]] | None = None,
    body_override: bytes | None = None,
) -> _BuiltRequest:
    scheme, host, port = _resolve_origin(flow, base_url_override)
    default_port = 443 if scheme == "https" else 80
    netloc = host if port == default_port else f"{host}:{port}"
    if query_override is None:
        query_pairs = [
            (key, value) for key, value in flow.request.query if key in atoms
        ]
    else:
        query_pairs = list(query_override)
    query_string = urlencode(query_pairs) if query_pairs else ""
    path = flow.request.path
    url = f"{scheme}://{netloc}{path}"
    if query_string:
        url = f"{url}?{query_string}"

    headers: list[tuple[str, str]] = []
    for key, value in flow.request.headers:
        lower = key.lower()
        if lower in _EXCLUDED_HEADER_ATOMS or lower.startswith(":"):
            continue
        if lower in atoms:
            headers.append((key, value))
    cookie_pairs = [
        (key, value) for key, value in flow.request.cookies if key in atoms
    ]
    if cookie_pairs:
        headers.append(
            ("cookie", "; ".join(f"{key}={value}" for key, value in cookie_pairs))
        )

    body = body_override if body_override is not None else flow.request.body.raw
    if (
        scheme == "http"
        and flow.request.http_version.upper().startswith("HTTP/2")
    ):
        http_version = "HTTP/1.1"
    else:
        http_version = flow.request.http_version
    return _BuiltRequest(
        method=flow.request.method.upper(),
        url=url,
        headers=tuple(headers),
        body=body,
        http_version=http_version,
    )


def _send_built(
    built: _BuiltRequest,
    *,
    engine: str,
    verify_ssl: bool,
    timeout: float,
) -> ReplayResult:
    return send_request(
        built.method,
        built.url,
        headers=built.headers,
        body=built.body,
        http_version=built.http_version,
        timeout=timeout,
        verify_ssl=verify_ssl,
        engine=engine,
    )


def _decode_result(result: ReplayResult) -> BodyPayload:
    if result.error is not None or result.status_code == 0:
        return BodyPayload()
    return decode_body(result.body_raw, result.content_type or "", is_request=False)


def _result_text(result: ReplayResult) -> str:
    if not result.body_raw:
        return ""
    return result.body_raw.decode("utf-8", errors="replace")


def _has_signature_term(text: str) -> bool:
    lower = text.lower()
    return any(term in lower for term in _SIGNATURE_TERMS)


def _has_strong_signature_term(text: str) -> bool:
    lower = text.lower()
    return any(term in lower for term in _STRONG_SIGNATURE_TERMS)


def _has_explicit_signature_error(text: str) -> bool:
    lower = text.lower()
    return any(phrase in lower for phrase in _EXPLICIT_SIGNATURE_ERROR_PHRASES)


def _has_explicit_auth_error(text: str) -> bool:
    lower = text.lower()
    return any(phrase in lower for phrase in _EXPLICIT_AUTH_ERROR_PHRASES)


def _has_signature_rejection(text: str) -> bool:
    if _has_explicit_signature_error(text):
        return True
    lower = text.lower()
    return any(term in lower for term in ("signature", "hmac", "nonce", "replay"))


def _signature_reason(text: str) -> str:
    lower = text.lower()
    if "expired" in lower:
        return "SIGNATURE_EXPIRED"
    if "replay" in lower:
        return "REPLAY_DETECTED"
    if "invalid_signature" in lower or "invalid signature" in lower:
        return "INVALID_SIGNATURE"
    if "hmac" in lower:
        return "INVALID_HMAC"
    if "nonce" in lower:
        return "NONCE_REJECTED"
    if "timestamp" in lower:
        return "TIMESTAMP_REJECTED"
    if "signature" in lower:
        return "DYNAMIC_SIGNATURE_REQUIRED"
    return "DYNAMIC_SIGNATURE_REQUIRED"


def _is_signature_name(name: str) -> bool:
    lower = name.lower()
    if lower in {"sign", "sig", "ts", "x-sign", "x-sig", "x-ts"}:
        return True
    return any(
        token in lower for token in ("signature", "timestamp", "nonce", "hmac")
    )


def _extra_signature_x_headers(cluster: EndpointCluster) -> list[str]:
    names: list[str] = []
    for flow in cluster.flows:
        for key, _value in flow.request.headers:
            lower = key.lower()
            if (
                lower.startswith("x-")
                and lower not in _EXCLUDED_HEADER_ATOMS
                and lower not in _BROWSER_NOISE_HEADERS
                and not _is_signature_name(lower)
            ):
                names.append(lower)
    return _unique_in_order(names)


def _signature_candidates(
    cluster: EndpointCluster,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    headers: list[str] = []
    query_params: list[str] = []
    body_fields: list[str] = []
    for flow in cluster.flows:
        for key, _ in flow.request.headers:
            lower = key.lower()
            if lower not in _EXCLUDED_HEADER_ATOMS and _is_signature_name(lower):
                headers.append(lower)
        for key, _ in flow.request.query:
            if _is_signature_name(key):
                query_params.append(key)
        body = flow.request.body
        if body.protocol == "json" and isinstance(body.json_value, dict):
            for key in body.json_value:
                if _is_signature_name(str(key)):
                    body_fields.append(str(key))
        elif body.protocol == "graphql" and body.graphql is not None:
            for key in body.graphql.variables:
                if _is_signature_name(str(key)):
                    body_fields.append(f"variables.{key}")
        elif body.protocol == "form":
            for key, _ in body.form_fields:
                if _is_signature_name(key):
                    body_fields.append(key)
    return (
        tuple(_unique_in_order(headers)),
        tuple(_unique_in_order(query_params)),
        tuple(_unique_in_order(body_fields)),
    )


def _perturb_string(value: str) -> str:
    if re.fullmatch(r"-?\d+", value):
        return str(int(value) + 1)
    lower = value.lower()
    if lower == "true":
        return "false"
    if lower == "false":
        return "true"
    if value.endswith("_asc"):
        return value[:-4] + "_desc"
    if value.endswith("_desc"):
        return value[:-5] + "_asc"
    return f"{value}_mut" if value else "mut"


def _perturb_json_value(value: Any) -> Any:
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, float):
        return value + 1.0
    if isinstance(value, str):
        return _perturb_string(value)
    if value is None:
        return "mut"
    return value


def _mutation_probe_target(
    flow: CanonicalFlow,
) -> tuple[list[tuple[str, str]] | None, bytes | None]:
    body = flow.request.body
    if body.protocol == "graphql" and body.graphql is not None and isinstance(
        body.json_value, dict
    ):
        for key, value in body.graphql.variables.items():
            if isinstance(value, (bool, int, float, str)):
                mutated_vars = dict(body.graphql.variables)
                mutated_vars[key] = _perturb_json_value(value)
                envelope = dict(body.json_value)
                envelope["variables"] = mutated_vars
                raw = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
                return None, raw
        return None, None
    if body.protocol == "json" and isinstance(body.json_value, dict):
        for key, value in body.json_value.items():
            if isinstance(value, (bool, int, float, str)):
                mutated = dict(body.json_value)
                mutated[key] = _perturb_json_value(value)
                raw = json.dumps(mutated, separators=(",", ":")).encode("utf-8")
                return None, raw
    if body.protocol == "form" and body.form_fields:
        pairs = list(body.form_fields)
        key, value = pairs[0]
        pairs[0] = (key, _perturb_string(value))
        return None, urlencode(pairs).encode("utf-8")
    if flow.request.query:
        pairs = list(flow.request.query)
        key, value = pairs[0]
        pairs[0] = (key, _perturb_string(value))
        return pairs, None
    return None, None


def _noise_filtered_atoms(atoms: list[str]) -> tuple[list[str], list[str]]:
    noise = [
        atom
        for atom in atoms
        if _is_universal_noise_atom(atom)
    ]
    kept = [atom for atom in atoms if atom not in noise]
    return kept, noise


def _static_report(
    cluster: EndpointCluster,
    atoms: list[str],
    signature: SignatureDiagnosis | None = None,
    *,
    notes: tuple[str, ...] = (),
    replay_verified: bool = False,
    probe_count: int = 0,
    volatile_response_paths: tuple[str, ...] = (),
    tls: TlsDiagnosis | None = None,
    ran_live: bool = True,
) -> AblationReport:
    kept, _dropped = _noise_filtered_atoms(atoms)
    kept_set = set(kept)
    ordered_kept = tuple(atom for atom in atoms if atom in kept_set)
    ordered_dropped = tuple(atom for atom in atoms if atom not in kept_set)
    return AblationReport(
        ran_live=ran_live,
        total_candidates=len(atoms),
        kept_atoms=ordered_kept,
        dropped_atoms=ordered_dropped,
        probe_count=probe_count,
        volatile_response_paths=volatile_response_paths,
        signature=signature or SignatureDiagnosis(),
        tls=tls or TlsDiagnosis(),
        replay_verified=replay_verified,
        notes=notes,
    )


def ablate_cluster(
    cluster: EndpointCluster,
    *,
    live: bool = True,
    allow_mutations: bool = False,
    base_url_override: str | None = None,
    verify_ssl: bool = True,
    timeout: float = 10.0,
) -> AblationReport:
    """Empirically ablate headers, cookies, and query params against the live target."""

    atoms = _cluster_atoms(cluster)
    rep = cluster.flows[0]

    if not live:
        filtered_kept, filtered_dropped = _noise_filtered_atoms(atoms)
        return AblationReport(
            ran_live=False,
            total_candidates=len(atoms),
            kept_atoms=tuple(filtered_kept),
            dropped_atoms=tuple(filtered_dropped),
            probe_count=0,
            volatile_response_paths=(),
            notes=("live ablation disabled; using static browser-noise heuristics only",),
        )

    if not allow_mutations and _is_mutating_cluster(cluster):
        kept, _dropped = _noise_filtered_atoms(atoms)
        kept_set = set(kept)
        return AblationReport(
            ran_live=False,
            total_candidates=len(atoms),
            kept_atoms=tuple(atom for atom in atoms if atom in kept_set),
            dropped_atoms=tuple(atom for atom in atoms if atom not in kept_set),
            probe_count=0,
            volatile_response_paths=(),
            notes=(_SKIP_MUTATION_NOTE,),
        )

    active_rep = [atom for atom in atoms if atom in set(_atoms_for_flow(rep))]
    full_atoms = frozenset(active_rep)
    built_base = _build_request(rep, full_atoms, base_url_override=base_url_override)
    captured_status = rep.response.status_code if rep.response is not None else None
    base_result, tls = diagnose_tls_and_replay(
        built_base.method,
        built_base.url,
        headers=built_base.headers,
        body=built_base.body,
        http_version=built_base.http_version,
        timeout=timeout,
        verify_ssl=verify_ssl,
        captured_status=captured_status,
    )
    engine = "curl_cffi" if tls.recommended_engine == "curl_cffi" else "httpx"
    total_live_requests = _diagnose_request_count(tls)
    ablation_probes = 0

    def _request_note() -> str:
        return (
            f"ablation_probes={ablation_probes}; "
            f"total_live_requests={total_live_requests}"
        )

    if base_result.error is not None or base_result.status_code == 0:
        return _static_report(
            cluster,
            atoms,
            notes=(
                f"baseline replay failed: {base_result.error}",
                _request_note(),
            ),
            replay_verified=False,
            probe_count=total_live_requests,
            tls=tls,
        )

    sig_headers, sig_query, sig_body = _signature_candidates(cluster)
    has_sig_candidates = bool(sig_headers or sig_query or sig_body)

    def _make_signature(
        reason: str,
        *,
        baseline_status: int | None,
        replay_status: int | None,
        snippet: str | None,
    ) -> SignatureDiagnosis:
        return SignatureDiagnosis(
            is_dynamic_signature=True,
            reason=reason,
            baseline_status=baseline_status,
            replay_status=replay_status,
            error_snippet=snippet,
            candidate_headers=sig_headers,
            candidate_query_params=sig_query,
            candidate_body_fields=sig_body,
        )

    error_text = _result_text(base_result)
    captured_success = captured_status is not None and 200 <= captured_status < 300
    replay_failed = not (200 <= base_result.status_code < 300)
    if replay_failed:
        if _has_explicit_signature_error(error_text):
            extra_headers = _extra_signature_x_headers(cluster)
            if extra_headers:
                sig_headers = tuple(
                    _unique_in_order([*sig_headers, *extra_headers])
                )
                has_sig_candidates = True
            signature = _make_signature(
                _signature_reason(error_text)
                if _has_signature_term(error_text)
                else "DYNAMIC_SIGNATURE_REQUIRED",
                baseline_status=captured_status,
                replay_status=base_result.status_code,
                snippet=error_text.strip()[:200] or None,
            )
            return _static_report(
                cluster,
                atoms,
                signature,
                notes=(
                    "dynamic signature / anti-replay detected on full baseline replay; "
                    f"{_request_note()}",
                ),
                replay_verified=False,
                probe_count=total_live_requests,
                tls=tls,
            )
        has_authorization_header = any(
            key.lower() == "authorization"
            for flow in cluster.flows
            for key, _value in flow.request.headers
        )
        auth_rejected = base_result.status_code in (401, 403) and (
            not has_sig_candidates
            or (
                has_authorization_header
                and _has_explicit_auth_error(error_text)
            )
        )
        if auth_rejected:
            auth_diag = SignatureDiagnosis(
                is_dynamic_signature=False,
                reason="AUTH_REJECTED",
                baseline_status=captured_status,
                replay_status=base_result.status_code,
                error_snippet=error_text.strip()[:200] or None,
                candidate_headers=sig_headers,
                candidate_query_params=sig_query,
                candidate_body_fields=sig_body,
            )
            report = _static_report(
                cluster,
                atoms,
                auth_diag,
                notes=(
                    "Baseline replay rejected with 401/403 "
                    "(likely expired credential, not dynamic signature)",
                    _request_note(),
                ),
                replay_verified=False,
                probe_count=total_live_requests,
                tls=tls,
            )
            return report
        signature_failure = (
            captured_success
            and base_result.status_code in (400, 401, 403)
            and has_sig_candidates
            and _has_signature_rejection(error_text)
        )
        if signature_failure:
            signature = _make_signature(
                _signature_reason(error_text)
                if _has_signature_term(error_text)
                else "REPLAY_REJECTED",
                baseline_status=captured_status,
                replay_status=base_result.status_code,
                snippet=error_text.strip()[:200] or None,
            )
            return _static_report(
                cluster,
                atoms,
                signature,
                notes=(
                    "dynamic signature / anti-replay detected on full baseline replay; "
                    f"{_request_note()}",
                ),
                replay_verified=False,
                probe_count=total_live_requests,
                tls=tls,
            )

    if has_sig_candidates and 200 <= base_result.status_code < 300:
        query_override, body_override = _mutation_probe_target(rep)
        if query_override is not None or body_override is not None:
            mutated_built = _build_request(
                rep,
                full_atoms,
                base_url_override=base_url_override,
                query_override=query_override,
                body_override=body_override,
            )
            mutated_result = _send_built(
                mutated_built,
                engine=engine,
                verify_ssl=verify_ssl,
                timeout=timeout,
            )
            total_live_requests += 1
            mutated_text = _result_text(mutated_result)
            mutation_signature_rejected = (
                mutated_result.status_code in (401, 403)
                or (
                    mutated_result.status_code == 400
                    and _has_signature_rejection(mutated_text)
                )
            )
            if mutated_result.error is None and mutation_signature_rejected:
                signature = _make_signature(
                    _signature_reason(mutated_text)
                    if _has_signature_term(mutated_text)
                    else "DYNAMIC_SIGNATURE_REQUIRED",
                    baseline_status=captured_status,
                    replay_status=mutated_result.status_code,
                    snippet=mutated_text.strip()[:200] or None,
                )
                return _static_report(
                    cluster,
                    atoms,
                    signature,
                    notes=(
                        "body/query mutation triggered signature rejection; "
                        f"{_request_note()}",
                    ),
                    replay_verified=False,
                    probe_count=total_live_requests,
                    tls=tls,
                )

    base_body = _decode_result(base_result)
    if not (200 <= base_result.status_code < 300):
        return _static_report(
            cluster,
            atoms,
            notes=(
                f"baseline status {base_result.status_code} is not successful; "
                "skipping empirical ablation",
                _request_note(),
            ),
            replay_verified=False,
            probe_count=total_live_requests,
            tls=tls,
        )

    second_built = _build_request(rep, full_atoms, base_url_override=base_url_override)
    second_result = _send_built(
        second_built,
        engine=engine,
        verify_ssl=verify_ssl,
        timeout=timeout,
    )
    total_live_requests += 1
    second_body = _decode_result(second_result)
    second_ok = (
        second_result.error is None
        and second_result.status_code == base_result.status_code
    )
    volatile_paths = (
        discover_volatile_paths(base_body, second_body) if second_ok else ()
    )
    replay_verified = (
        rep.response is not None
        and second_ok
        and base_result.status_code == rep.response.status_code
        and responses_equivalent(
            rep.response.status_code,
            rep.response.body,
            base_result.status_code,
            base_body,
            volatile_paths,
        )
    )
    if not replay_verified:
        return _static_report(
            cluster,
            atoms,
            notes=(
                "captured baseline not reproduced by live replay; "
                "skipping ablation to avoid false drops",
                _request_note(),
            ),
            replay_verified=False,
            probe_count=total_live_requests,
            volatile_response_paths=volatile_paths,
            tls=tls,
        )

    notes: list[str] = []

    def _send_and_decode(
        flow: CanonicalFlow,
        subset: frozenset[str],
        *,
        query_override: list[tuple[str, str]] | None = None,
        body_override: bytes | None = None,
    ) -> tuple[ReplayResult, BodyPayload]:
        nonlocal total_live_requests, ablation_probes
        total_live_requests += 1
        ablation_probes += 1
        built = _build_request(
            flow,
            subset,
            base_url_override=base_url_override,
            query_override=query_override,
            body_override=body_override,
        )
        result = _send_built(
            built,
            engine=engine,
            verify_ssl=verify_ssl,
            timeout=timeout,
        )
        return result, _decode_result(result)

    cache: dict[frozenset[str], bool] = {full_atoms: True}

    def works(subset: frozenset[str]) -> bool:
        if subset in cache:
            return cache[subset]
        result, body = _send_and_decode(rep, subset)
        ok = (
            result.error is None
            and result.status_code == base_result.status_code
            and responses_equivalent(
                base_result.status_code,
                base_body,
                result.status_code,
                body,
                volatile_paths,
            )
        )
        cache[subset] = ok
        return ok

    working_atoms = list(active_rep)
    noise_drop = [
        atom
        for atom in active_rep
        if _is_universal_noise_atom(atom)
    ]
    if noise_drop:
        reduced = frozenset(atom for atom in active_rep if atom not in noise_drop)
        result, body = _send_and_decode(rep, reduced)
        reduced_ok = (
            result.error is None
            and result.status_code == base_result.status_code
            and responses_equivalent(
                base_result.status_code,
                base_body,
                result.status_code,
                body,
                volatile_paths,
            )
        )
        cache[reduced] = reduced_ok
        if reduced_ok:
            working_atoms = [atom for atom in active_rep if atom in reduced]
            notes.append(
                f"bulk prefilter accepted: dropped {len(noise_drop)} browser/telemetry "
                "atoms in 1 probe"
            )
        else:
            notes.append(
                "bulk prefilter rejected; falling back to full atom set for QuickXplain"
            )

    def minimize(candidates: list[str], base: frozenset[str]) -> list[str]:
        if not candidates:
            return []
        if works(base):
            return []
        if len(candidates) == 1:
            return [candidates[0]]
        mid = len(candidates) // 2
        first = candidates[:mid]
        second = candidates[mid:]
        if works(base | frozenset(first)):
            return minimize(first, base)
        if works(base | frozenset(second)):
            return minimize(second, base)
        kept_first = minimize(first, base | frozenset(second))
        kept_second = minimize(second, base | frozenset(kept_first))
        return kept_first + kept_second

    required_rep = minimize(working_atoms, frozenset())
    required_set = set(required_rep)
    notes.append(
        f"QuickXplain minimized {len(working_atoms)} atoms to {len(required_rep)} "
        f"required atoms"
    )

    query_keys: list[str] = []
    for flow in cluster.flows:
        query_keys.extend(_query_atom_names(flow))
    query_keys = _unique_in_order(query_keys)
    query_key_set = set(query_keys)

    active_set = set(active_rep)
    untested_atoms = [
        atom
        for atom in atoms
        if atom not in active_set and atom not in query_key_set
    ]
    if untested_atoms:
        required_set.update(untested_atoms)
        notes.append(
            f"preserved {len(untested_atoms)} header/cookie atoms not present on "
            "representative sample (never ablated)"
        )

    sample_cache: dict[str, tuple[int, BodyPayload]] = {
        rep.flow_id: (base_result.status_code, base_body)
    }

    def sample_baseline(flow: CanonicalFlow) -> tuple[int, BodyPayload]:
        if flow.flow_id in sample_cache:
            return sample_cache[flow.flow_id]
        flow_atoms = frozenset(_atoms_for_flow(flow))
        result, body = _send_and_decode(flow, flow_atoms)
        status = result.status_code if result.error is None else 0
        sample_cache[flow.flow_id] = (status, body)
        return status, body

    functional_query: list[str] = []
    if query_keys:
        for key in query_keys:
            if key in required_set:
                functional_query.append(key)
                continue
            functional = False
            for flow in cluster.flows:
                query_pairs = list(flow.request.query)
                if not any(k == key for k, _ in query_pairs):
                    continue
                sample_status, sample_body = sample_baseline(flow)
                if sample_status == 0:
                    continue
                key_set = frozenset(_atoms_for_flow(flow))
                dropped_query = [(k, v) for k, v in query_pairs if k != key]
                drop_result, drop_body = _send_and_decode(
                    flow, key_set, query_override=dropped_query
                )
                if (
                    drop_result.error is not None
                    or drop_result.status_code != sample_status
                    or not responses_equivalent(
                        sample_status,
                        sample_body,
                        drop_result.status_code,
                        drop_body,
                        volatile_paths,
                    )
                ):
                    functional = True
                    break
                mutated_query = [
                    (k, _perturb_string(v) if k == key else v)
                    for k, v in query_pairs
                ]
                if mutated_query == query_pairs:
                    continue
                mut_result, mut_body = _send_and_decode(
                    flow, key_set, query_override=mutated_query
                )
                if (
                    mut_result.error is not None
                    or mut_result.status_code != sample_status
                    or not responses_equivalent(
                        sample_status,
                        sample_body,
                        mut_result.status_code,
                        mut_body,
                        volatile_paths,
                    )
                ):
                    functional = True
                    break
            if functional:
                functional_query.append(key)

        dropped_query_keys = [
            key for key in query_keys if key not in functional_query
        ]
        notes.append(
            "multi-sample query preservation kept "
            f"{len(functional_query)} functional query keys and dropped "
            f"{len(dropped_query_keys)} dead query keys"
        )
        required_set.update(functional_query)

    kept_final = tuple(atom for atom in atoms if atom in required_set)
    dropped_final = tuple(atom for atom in atoms if atom not in required_set)
    notes.append(_request_note())
    return AblationReport(
        ran_live=True,
        total_candidates=len(atoms),
        kept_atoms=kept_final,
        dropped_atoms=dropped_final,
        probe_count=total_live_requests,
        volatile_response_paths=volatile_paths,
        signature=SignatureDiagnosis(),
        tls=tls,
        replay_verified=replay_verified,
        notes=tuple(notes),
    )


__all__ = ["SKIP_MUTATION_NOTE", "ablate_cluster", "is_mutating_request"]
