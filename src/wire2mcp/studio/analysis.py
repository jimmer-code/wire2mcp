"""Offline capture snapshots and their credential-safe Studio views."""

from __future__ import annotations

import math
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from wire2mcp.analysis import (
    ablate_cluster,
    analyze_clusters,
    classify_cluster_params,
    cluster_flows,
)
from wire2mcp.analysis.ablate import is_mutating_request
from wire2mcp.analysis.classify import _is_credential_param
from wire2mcp.export._common import (
    build_credential_bindings,
    proto_credential_field_numbers,
    split_credential_prefix,
)
from wire2mcp.export.redact import is_secret_like_text, is_sensitive_param_name, scrub_secret_text
from wire2mcp.ingest import load_flows
from wire2mcp.ingest._util import parse_cookie_header
from wire2mcp.ir import (
    BodyPayload,
    CanonicalFlow,
    CanonicalRequest,
    EndpointCluster,
    EndpointSpec,
    ParamSpec,
    SchemaNode,
    SecretBinding,
    WireField,
)

_MASK = "<redacted>"
_EXTRA_KEYS = re.compile(r"(?i)(?:^|[-_])(?:key|csrf|xsrf|nonce|sig|sign|signature|hmac)(?:$|[-_])")
_INLINE = re.compile(
    r"(?i)\b(?:basic|bearer)\s+\S+|\b[\w-]*(?:token|password|secret|api[_-]?key|signature|cookie)\s*[:=]\s*\S+"
)


def _mutating(cluster: EndpointCluster) -> bool:
    for flow in cluster.flows:
        request = flow.request
        op = request.body.graphql
        if op and re.search(r"\b(?:mutation|subscription)\b", op.query):
            return True
        if is_mutating_request(
            request.method,
            request.body.protocol,
            request.path,
            graphql_op_type=op.operation_type if op else None,
            graphql_operation=op.operation_name if op else None,
        ):
            return True
    return False


def replay_origin(base_url: str) -> str:
    origin = urlsplit(base_url)
    if (
        origin.scheme not in {"http", "https"}
        or not origin.hostname
        or origin.username is not None
        or origin.port == 0
        or origin.path not in {"", "/"}
        or origin.query
        or origin.fragment
        or re.search(r"[\\%\s\x00-\x1f]", base_url)
    ):
        raise ValueError("--base-url must be an HTTP(S) origin without credentials or a path.")
    return f"{origin.scheme}://{origin.netloc}"


def _check_replay(cluster: EndpointCluster, base_url: str | None, allow_mutations: bool) -> None:
    if not base_url:
        raise PermissionError("Live analysis requires an explicit base URL")
    replay_origin(base_url)
    if not allow_mutations and _mutating(cluster):
        raise PermissionError("Live mutation requires explicit permission")
    for flow in cluster.flows:
        path = flow.request.path
        if not path.startswith("/") or re.search(r"^//|[\\\x00-\x1f\x7f]", unquote(path)):
            raise PermissionError("Invalid replay path")


@dataclass(frozen=True)
class Capture:
    specs: tuple[EndpointSpec, ...]
    clusters: tuple[EndpointCluster, ...]

    @classmethod
    def load(cls, path: Path, base_url: str | None = None) -> Capture:
        return cls.from_flows(load_flows(path), base_url)

    @classmethod
    def from_flows(cls, flows: list[CanonicalFlow], base_url: str | None) -> Capture:
        clusters = cluster_flows(flows)
        if not clusters:
            raise ValueError("Capture contains no API endpoints")
        specs = analyze_clusters(clusters, live_ablate=False, base_url_override=base_url)
        return cls(tuple(_protect_inputs(spec) for spec in specs), tuple(clusters))

    def analyze(
        self, endpoint_id: str, *, live: bool, base_url: str | None, allow_mutations: bool
    ) -> Capture:
        for index, spec in enumerate(self.specs):
            if spec.endpoint_id == endpoint_id:
                cluster = self.clusters[index]
                break
        else:
            raise KeyError(endpoint_id)
        if live:
            _check_replay(cluster, base_url, allow_mutations)
        report = ablate_cluster(
            cluster, live=live, base_url_override=base_url, allow_mutations=allow_mutations
        )
        updated = replace(
            spec,
            base_url=base_url.rstrip("/") if base_url else spec.base_url,
            ablation=report,
            params=classify_cluster_params(cluster, report),
            volatile_response_paths=report.volatile_response_paths,
        )
        return replace(
            self, specs=self.specs[:index] + (_protect_inputs(updated),) + self.specs[index + 1 :]
        )

    def endpoints(self) -> list[dict[str, Any]]:
        bindings, _ = build_credential_bindings(self.specs)
        view = _View()
        # Collect before rendering: another sample or endpoint can echo a credential.
        for spec, cluster in zip(self.specs, self.clusters, strict=True):
            view.collect(spec, cluster)
        return [
            view.endpoint(spec, cluster, mapping)
            for spec, cluster, mapping in zip(self.specs, self.clusters, bindings, strict=True)
        ]


def _atoms(request: CanonicalRequest) -> Iterator[tuple[str, str, str]]:
    for name, value in request.headers:
        if name.lower() != "cookie" and not name.startswith(":"):
            yield "header", name.lower(), value
    for name, value in request.cookies:
        yield "cookie", name, value
    for name, value in request.query:
        yield "query", name, value


def _sensitive(name: str) -> bool:
    return (
        is_sensitive_param_name(name)
        or bool(_EXTRA_KEYS.search(name))
        or _is_credential_param(name, [])
    )


def _protect_inputs(spec: EndpointSpec) -> EndpointSpec:
    # Values hidden by Studio must also stay out of the automatically generated preview.
    params: list[ParamSpec] = []
    for param in spec.params:
        if param.kind in ("constant", "variable") and (
            param.location == "cookie" or _sensitive(param.name)
        ):
            param = replace(param, kind="credential", default_value=None)
        params.append(param)
    return replace(spec, params=tuple(params))


def has_embedded_secret(path: str) -> bool:
    parts = unquote(path).split("/")
    return any(
        value and not value.startswith("{") and (_sensitive(key) or is_secret_like_text(value))
        for key, value in zip(parts, parts[1:], strict=False)
    )


def _wire(fields: tuple[WireField, ...], hidden: set[int]) -> list[dict[str, Any]]:
    result = []
    for field in fields:
        item: dict[str, Any] = {"field_number": field.field_number, "wire_type": field.wire_type}
        text = field.interpretations.get("string")
        if field.field_number in hidden:
            item["value"] = _MASK
        elif field.children and not (isinstance(text, str) and text.isprintable()):
            item["children"] = _wire(field.children, set())
        elif isinstance(field.raw_value, bytes):
            # Without descriptors there is no reliable label for a string or bytes credential.
            item["value"] = _MASK
        else:
            value = field.raw_value
            item["value"] = str(value) if isinstance(value, int) and abs(value) >= 2**53 else value
        result.append(item)
    return result


def _decoded(body: BodyPayload, hidden: set[int]) -> Any:
    if body.graphql:
        op = body.graphql
        return {
            "operationName": op.operation_name,
            "type": op.operation_type,
            "variables": op.variables,
        }
    if body.grpc_frames:
        return [
            {"compressed": frame.compressed, "fields": _wire(frame.protobuf_fields, hidden)}
            if not frame.is_trailer
            else {"trailer": True, "names": list(frame.trailers)}
            for frame in body.grpc_frames
        ]
    if body.protobuf_fields:
        return _wire(body.protobuf_fields, hidden)
    if body.sse_events:
        return [
            {
                "event": event.event,
                "id": event.id,
                "data": event.parsed_json if event.parsed_json is not None else event.data,
            }
            for event in body.sse_events
        ]
    if body.form_fields:
        return dict(body.form_fields)
    return body.json_value


class _View:
    def __init__(self) -> None:
        self.secrets: set[str] = set()

    def _remember(self, value: Any, sensitive: bool = False) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                self._remember(
                    item, sensitive or _sensitive(key) or _is_credential_param(key, [item])
                )
        elif isinstance(value, (list, tuple)):
            for item in value:
                self._remember(item, sensitive)
        elif sensitive and type(value) in (int, float):
            self.secrets.add(str(value))
        elif isinstance(value, str) and value:
            prefix, token = split_credential_prefix(value.strip())
            if (
                sensitive
                or prefix
                or is_secret_like_text(value)
                or _is_credential_param("", [value])
            ):
                self.secrets.add(unquote(value))
                if token:
                    self.secrets.add(unquote(token))

    def collect(self, spec: EndpointSpec, cluster: EndpointCluster) -> None:
        confidential = {
            (p.location, p.name)
            for p in spec.params
            if p.kind in {"credential", "dynamic_signature"}
        }
        for flow in cluster.flows:
            req = flow.request
            for body in (req.body, flow.response.body if flow.response else None):
                if body:
                    self._remember_wire(body.protobuf_fields)
                    for frame in body.grpc_frames:
                        self._remember_wire(frame.protobuf_fields)
            for name, value in req.headers:
                if name.lower() == "cookie":
                    for _, cookie in parse_cookie_header(value):
                        self._remember(cookie, True)
            for location, name, value in _atoms(req):
                # A standard MIME type can look like a high-entropy credential.
                if (
                    location == "header"
                    and name in {"accept", "content-type"}
                    and re.fullmatch(r"(application|text)/[a-z.+-]+", value, re.I)
                ):
                    continue
                self._remember(
                    value,
                    location == "cookie" or (location, name) in confidential or _sensitive(name),
                )
            segments = unquote(req.path).split("/")
            for previous, segment in zip(segments, segments[1:], strict=False):
                if _sensitive(previous) or is_secret_like_text(segment):
                    self._remember(segment, True)
            for template, actual in zip(
                cluster.normalized_path.split("/"), req.path.split("/"), strict=False
            ):
                if ("path", template.strip("{}")) in confidential:
                    self._remember(unquote(actual), True)
            self._remember(req.body.json_value)
            body = req.body.graphql.variables if req.body.graphql else req.body.json_value
            if isinstance(body, dict):
                for name, item in body.items():
                    if ("body", name) in confidential:
                        self._remember(item, True)
            for name, value in req.body.form_fields:
                self._remember(value, _sensitive(name))
            if flow.response:
                response = flow.response
                self._remember(response.body.json_value)
                for event in response.body.sse_events:
                    self._remember(event.parsed_json)
                for name, value in (*response.headers, *response.trailers):
                    if name.lower() == "set-cookie":
                        self._remember(value.split(";", 1)[0].partition("=")[2], True)
                    elif _sensitive(name):
                        self._remember(value, True)

    def _remember_wire(self, fields: tuple[WireField, ...]) -> None:
        for field in fields:
            text = field.interpretations.get("string")
            if isinstance(text, str) and text.isprintable():
                self._remember(text, True)
            elif field.children:
                self._remember_wire(field.children)

    def text(self, value: str) -> str:
        decoded = unquote(value)
        if decoded in self.secrets or _INLINE.search(decoded):
            return _MASK
        if any(len(secret) >= 4 and secret in decoded for secret in self.secrets):
            return _MASK
        if is_secret_like_text(decoded):
            return scrub_secret_text(decoded)
        return value

    def clean(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                self.text(key): _MASK if _sensitive(key) else self.clean(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self.clean(item) for item in value]
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, float) and not math.isfinite(value):
            return None
        if type(value) in (int, float) and len(str(value)) >= 4 and str(value) in self.secrets:
            return _MASK
        return value

    def schema(self, node: SchemaNode | None) -> Any:
        if node is None:
            return None
        schema = node.to_json_schema()
        pending = [schema]
        while pending:
            current = pending.pop()
            if "enum" in current and self.clean(current["enum"]) != current["enum"]:
                del current["enum"]
            if "properties" in current:
                properties = current["properties"]
                current["properties"] = {self.text(k): v for k, v in properties.items()}
                pending.extend(properties.values())
            if "required" in current:
                current["required"] = self.clean(current["required"])
            if "items" in current:
                pending.append(current["items"])
            pending.extend(current.get("anyOf", []))
        return schema

    def endpoint(
        self,
        spec: EndpointSpec,
        cluster: EndpointCluster,
        bindings: dict[tuple[str, str], SecretBinding],
    ) -> dict[str, Any]:
        report = spec.ablation
        dropped = set(report.dropped_atoms)
        candidates = dropped.union(report.kept_atoms)
        rows = {}
        for flow in cluster.flows:
            for location, name, value in _atoms(flow.request):
                key = (location, name)
                if key in rows or name not in candidates:
                    continue
                binding = bindings.get(key)
                rows[key] = {
                    "name": self.text(name),
                    "location": location,
                    "value": _MASK
                    if binding or location == "cookie" or _sensitive(name)
                    else self.text(value),
                    "env": binding.env_var if binding and self.text(name) == name else None,
                    "dropped": name in dropped,
                }
        for (location, name), binding in bindings.items():
            if location == "body" and (location, name) not in rows:
                rows[location, name] = {
                    "name": self.text(name),
                    "location": location,
                    "value": _MASK,
                    "env": binding.env_var if self.text(name) == name else None,
                    "dropped": False,
                }
        rep = cluster.flows[0]
        path = "/".join(self.text(segment) for segment in spec.path_template.split("/"))
        return {
            "id": spec.endpoint_id,
            "tool_name": self.text(spec.tool_name)
            if path == spec.path_template
            else f"endpoint_{spec.endpoint_id}",
            "method": spec.method,
            "path": path,
            "protocol": spec.protocol,
            "base_url": self.text(spec.base_url),
            "samples": len(cluster.flows),
            "status": spec.sample_response_status,
            "auth": bool(bindings),
            "mutating": _mutating(cluster),
            "operation": self.clean(spec.graphql_operation),
            "rows": list(rows.values()),
            "ablation": {
                "ran_live": report.ran_live,
                "replay_verified": report.replay_verified,
                "probe_count": report.probe_count,
                "total_candidates": report.total_candidates,
                "kept_atoms": self.clean(list(report.kept_atoms)),
                "dropped_atoms": self.clean(list(report.dropped_atoms)),
                "tls": {
                    "requires_browser_tls": report.tls.requires_browser_tls,
                    "recommended_engine": report.tls.recommended_engine,
                    "reason": self.text(report.tls.reason),
                },
                "signature": {
                    "is_dynamic_signature": report.signature.is_dynamic_signature,
                    "reason": self.clean(report.signature.reason),
                },
                "notes": [
                    "baseline replay failed"
                    if note.startswith("baseline replay failed:")
                    else self.text(note)
                    for note in report.notes
                ],
            },
            "decoded": {
                "request": self.clean(
                    _decoded(rep.request.body, proto_credential_field_numbers(spec))
                ),
                "response": self.clean(_decoded(rep.response.body, set()))
                if rep.response
                else None,
            },
            "schema": {
                "request": self.schema(spec.request_schema),
                "response": self.schema(spec.response_schema),
            },
        }
