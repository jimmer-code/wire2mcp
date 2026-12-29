from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from wire2mcp.ir import SignatureDiagnosis
from wire2mcp.studio.analysis import Capture

_FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("suffix", ["har", "mitm"])
def test_capture_protocols_and_single_endpoint_update(suffix: str) -> None:
    capture = Capture.load(_FIXTURES / f"dirty_session.{suffix}")
    endpoints = capture.endpoints()
    assert len(endpoints) == 9
    assert [e["tool_name"] for e in endpoints] == [s.tool_name for s in capture.specs]
    assert all(not e["ablation"]["ran_live"] for e in endpoints)
    assert all(e["schema"]["response"] for e in endpoints)
    assert all(
        row["value"] == "<redacted>"
        for e in endpoints
        for row in e["rows"]
        if row["location"] == "cookie" or row["env"]
    )
    json.dumps(endpoints, allow_nan=False)
    protocols = {e["protocol"]: e for e in endpoints}
    assert endpoints[0]["samples"] == 2
    catalog = next(e for e in endpoints if e["path"] == "/api/v2/catalog/items")
    assert catalog["schema"]["response"]["properties"]["category"]["enum"] == [
        "books",
        "electronics",
        "hardware",
    ]
    assert protocols["json"]["decoded"]["request"]["amount_cents"] == 1500
    assert protocols["sse"]["decoded"]["response"][-1]["event"] == "done"
    operations = {e["operation"]: e for e in endpoints if e["operation"]}
    assert operations["GetProjectIssues"]["decoded"]["request"]["variables"]["limit"] == 5
    assert not operations["GetProjectIssues"]["mutating"]
    assert operations["CreateIssueComment"]["mutating"]
    for protocol in ("protobuf", "grpc-web", "grpc-web-text"):
        payload = protocols[protocol]["decoded"]["request"]
        fields = payload if protocol == "protobuf" else payload[0]["fields"]
        nested = next(field for field in fields if field["field_number"] == 5)
        assert nested["children"][0]["children"][0]["wire_type"] == 0
    updated = capture.analyze(
        endpoints[-1]["id"], live=False, base_url="https://example.org", allow_mutations=False
    )
    assert updated.specs[-1].base_url == "https://example.org"
    assert updated.specs[-1].tool_name == capture.specs[-1].tool_name
    assert updated.specs[-1].endpoint_id == capture.specs[-1].endpoint_id
    assert updated.specs[0] is capture.specs[0]
    assert updated.specs[-1] is not capture.specs[-1]


def test_capture_scrubs_all_samples_and_diagnostics(tmp_path: Path) -> None:
    entries = []
    for index in range(2):
        data = {"nested": [{"password": f"passcode{index}", "ok": True}], "score": float("inf")}
        echo = {
            "echo": ["passcode1", "cookie1", "auth1", "second1", "drop1", "pathvalue"],
            "status": "ok",
        }
        if index:
            echo["optional"] = "present"
        entries.append(
            {
                "request": {
                    "url": f"https://example.org/token/pathvalue?api_key=second{index}",
                    "method": "POST",
                    "headers": [
                        {"name": "Authorization", "value": f"Bearer auth{index}"},
                        {"name": "Cookie", "value": f"theme=cookie{index}"},
                        {"name": "User-Agent", "value": f"Bearer drop{index}"},
                    ],
                    "postData": {"mimeType": "application/json", "text": json.dumps(data)},
                },
                "response": {
                    "status": 200,
                    "content": {"mimeType": "application/json", "text": json.dumps(echo)},
                },
            }
        )
    path = tmp_path / "samples.har"
    path.write_text(json.dumps({"log": {"entries": entries}}))
    capture = Capture.load(path)
    spec = capture.specs[0]
    report = replace(
        spec.ablation,
        signature=SignatureDiagnosis(error_snippet="privatebody"),
        notes=("baseline replay failed: privateerror",),
    )
    capture = replace(capture, specs=(replace(spec, ablation=report),))
    (endpoint,) = capture.endpoints()
    serialized = json.dumps(endpoint, allow_nan=False)
    for secret in (
        "pathvalue",
        "privatebody",
        "privateerror",
        "error_snippet",
        *(
            f"{key}{i}"
            for key in ("auth", "passcode", "second", "cookie", "drop")
            for i in range(2)
        ),
    ):
        assert secret not in serialized
    assert endpoint["decoded"]["request"]["nested"][0]["ok"] is True
    assert endpoint["decoded"]["request"]["score"] is None
    assert "optional" in endpoint["schema"]["response"]["properties"]
    assert "optional" not in endpoint["schema"]["response"]["required"]
    assert any(row["name"] == "user-agent" and row["dropped"] for row in endpoint["rows"])


def test_live_permissions_and_paths() -> None:
    capture = Capture.load(_FIXTURES / "dirty_session.har")
    origin = "https://example.org"
    with pytest.raises(PermissionError):
        capture.analyze(
            capture.specs[0].endpoint_id, live=True, base_url=None, allow_mutations=True
        )
    mutation = next(
        spec for spec in capture.specs if spec.graphql_operation == "CreateIssueComment"
    )
    with pytest.raises(PermissionError):
        capture.analyze(mutation.endpoint_id, live=True, base_url=origin, allow_mutations=False)
    cluster = capture.clusters[0]
    first, last = cluster.flows
    for path in ("@elsewhere.invalid", "//elsewhere.invalid", "/%5Celsewhere.invalid"):
        unsafe = replace(last, request=replace(last.request, path=path))
        modified = replace(
            capture, clusters=(replace(cluster, flows=(first, unsafe)), *capture.clusters[1:])
        )
        with pytest.raises(PermissionError):
            modified.analyze(cluster.cluster_id, live=True, base_url=origin, allow_mutations=False)


def test_many_samples_and_empty_capture(tmp_path: Path) -> None:
    path = tmp_path / "samples.har"
    entry = {"request": {"url": "https://example.org/items"}}
    path.write_text(json.dumps({"log": {"entries": [entry] * 1000}}))
    assert Capture.load(path).endpoints()[0]["samples"] == 1000
    path.write_text(json.dumps({"log": {"entries": []}}))
    with pytest.raises(ValueError):
        Capture.load(path)


def test_nested_proto_credential_echoed_by_earlier_endpoint(tmp_path: Path) -> None:
    secret = "shortvalue"
    field = "\x0a\x0a" + secret
    nested = "\x12\x0c" + field
    entries = [
        {
            "request": {"url": "https://example.org/echo"},
            "response": {
                "status": 200,
                "content": {"mimeType": "application/json", "text": json.dumps({"echo": secret})},
            },
        },
        {
            "request": {
                "url": "https://example.org/rpc/Submit",
                "method": "POST",
                "postData": {"mimeType": "application/x-protobuf", "text": nested},
            }
        },
    ]
    path = tmp_path / "echo.har"
    path.write_text(json.dumps({"log": {"entries": entries}}))
    endpoints = Capture.load(path).endpoints()
    assert secret not in json.dumps(endpoints, allow_nan=False)
    assert endpoints[1]["decoded"]["request"][0]["children"][0]["value"] == "<redacted>"
