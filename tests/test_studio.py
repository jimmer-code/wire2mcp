from __future__ import annotations

import io
import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from zipfile import ZipFile

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wire2mcp.cli import main
from wire2mcp.license import PRODUCT_ID, encode_b64url, sign_license_token
from wire2mcp.studio import StudioServer

FIXTURES = Path(__file__).parent / "fixtures"
MITM = FIXTURES / "dirty_session.mitm"


@pytest.fixture(autouse=True)
def isolated_license(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WIRE2MCP_LICENSE", raising=False)
    monkeypatch.setenv("WIRE2MCP_LICENSE_FILE", str(tmp_path / "license.json"))


@contextmanager
def running(server: ThreadingHTTPServer) -> Iterator[None]:
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield
        finally:
            server.shutdown()
            thread.join(timeout=5)


@contextmanager
def studio(path: Path | None = None, **options: Any) -> Iterator[httpx.Client]:
    server = StudioServer(path, **options)
    with (
        running(server),
        httpx.Client(
            base_url=server.origin, headers={"X-Wire2MCP": "studio"}, trust_env=False, timeout=15
        ) as client,
    ):
        yield client


def test_demo_upload_replacement_and_stale_actions() -> None:
    with studio() as client:
        assert client.get("/api/state").json()["endpoints"] == []
        demo = client.post("/api/demo").json()
        assert len(demo["endpoints"]) == 9
        assert not demo["live"]
        assert all(not e["ablation"]["ran_live"] for e in demo["endpoints"])
        for suffix in ("har", "mitm"):
            path = FIXTURES / f"dirty_session.{suffix}"
            response = client.post(
                "/api/upload", params={"name": path.name}, content=path.read_bytes()
            )
            assert response.status_code == 200
            state = response.json()
            assert state["name"] == path.name
            assert {e["protocol"] for e in state["endpoints"]} >= {
                "json",
                "graphql",
                "protobuf",
                "grpc-web",
                "sse",
            }
        for name in ("capture.har", "bad.mitm", "capture.py"):
            assert (
                client.post("/api/upload", params={"name": name}, content=b"bad").status_code == 400
            )
        assert client.get("/api/state").json() == state
        stale = {"revision": demo["revision"], "ids": [demo["endpoints"][0]["id"]]}
        for action in ("analyze", "preview", "download"):
            assert client.post("/api/" + action, json=stale).status_code == 409


def test_loopback_and_same_origin_only() -> None:
    with pytest.raises(ValueError):
        StudioServer(host="0.0.0.0")
    for base in ("file:///etc/", "http://", "https://example.org/route", "http://user@example.org"):
        with pytest.raises(ValueError):
            StudioServer(base_url=base)
    with studio() as client:
        home = client.get("/")
        assert "wire2mcp Studio" in home.text
        assert "frame-ancestors 'none'" in home.headers["content-security-policy"]
        assert home.headers["cache-control"] == "no-store"
        assert client.get("/studio.js").status_code == client.get("/studio.css").status_code == 200
        assert client.get("/%2e%2e/license.py").status_code == 404
        assert client.get("/api/state", headers={"Host": "attacker.invalid"}).status_code == 403
        assert (
            client.post("/api/demo", headers={"Origin": "https://attacker.invalid"}).status_code
            == 403
        )
        assert client.post("/api/demo", content=b"[]").status_code == 400
        assert client.post("/api/demo", content=b"{").status_code == 400
        assert client.post("/api/preview", content=b"x" * 262145).status_code == 413
        client.headers.clear()
        assert client.get("/api/state").status_code == client.post("/api/demo").status_code == 403


def test_sensitive_inputs_never_reach_preview_or_archive() -> None:
    request = {
        "url": "https://example.org/items",
        "headers": [
            {"name": "Cookie", "value": "theme=privatecookie"},
            {"name": "X-Nonce", "value": "privatenonce"},
        ],
    }
    with studio() as client:
        for embedded in (False, True):
            if embedded:
                request["url"] = "https://example.org/token/privatepathvalue"
            state = client.post(
                "/api/upload?name=test.har", json={"log": {"entries": [{"request": request}]}}
            ).json()
            options = {"ids": [state["endpoints"][0]["id"]], "revision": state["revision"]}
            preview = client.post("/api/preview", json=options)
            download = client.post("/api/download", json=options)
            if embedded:
                assert preview.status_code == download.status_code == 422
                assert "privatepathvalue" not in preview.text + download.text + json.dumps(state)
                continue
            assert preview.status_code == download.status_code == 200
            assert "WIRE2MCP_COOKIE_THEME" in preview.json()["files"][".env.example"]
            with ZipFile(io.BytesIO(download.content)) as archive:
                content = "".join(archive.read(path).decode() for path in archive.namelist())
            for secret in ("privatecookie", "privatenonce"):
                assert secret not in json.dumps(state) + preview.text + content


def test_community_preview_and_zip_match() -> None:
    with studio(MITM) as client:
        state = client.get("/api/state").json()
        ids = [e["id"] for e in state["endpoints"][:2]]
        request = {
            "revision": state["revision"],
            "ids": ids,
            "prefix": "api_",
            "names": {ids[0]: "orders"},
            "lang": "ts",
        }
        preview = client.post("/api/preview", json=request).json()
        assert not preview["pro"]
        assert preview["leaks"] == 0
        files = preview["files"]
        assert {
            "client.py",
            "client.ts",
            "commands.sh",
            "mcp_server.py",
            "mcp_server.ts",
            ".env.example",
            "bundle/mcp_server.ts",
            "bundle/package.json",
            "spec/openapi.yaml",
            "spec/test_contract.py",
            "spec/postman_collection.json",
        } <= files.keys()
        assert "bundle/Dockerfile" not in files
        assert "api_orders" in files["mcp_server.ts"]
        assert "api_get_api_v2_catalog_items" in files["bundle/mcp_server.ts"]
        assert list(json.loads(files["spec/openapi.json"])["paths"]) == [
            "/api/v2/orders/{order_id}"
        ]
        response = client.post("/api/download", json=request)
        assert response.headers["content-type"] == "application/zip"
        with ZipFile(io.BytesIO(response.content)) as archive:
            assert archive.testzip() is None
            assert archive.getinfo("commands.sh").external_attr >> 16 & 0o111
            assert {name: archive.read(name).decode() for name in archive.namelist()} == files
        for invalid in (
            {"ids": []},
            {"ids": ["unknown"]},
            {"ids": ids * 2},
            {"names": dict.fromkeys(ids, "same")},
            {"prefix": "bad\n"},
            {"lang": "sh"},
            {"full_spec": "false"},
        ):
            assert client.post("/api/preview", json=request | invalid).status_code == 400


def test_license_checked_for_each_preview_and_download(monkeypatch: pytest.MonkeyPatch) -> None:
    private = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "WIRE2MCP_LICENSE_PUBLIC_KEY", encode_b64url(private.public_key().public_bytes_raw())
    )
    token = sign_license_token(
        {"product": PRODUCT_ID, "sub": "studio-test", "tier": "indie", "seats": 1, "iat": 1},
        private,
    )
    with studio(MITM) as client:
        state = client.get("/api/state").json()
        ids = [e["id"] for e in state["endpoints"][:3]]
        request = {"revision": state["revision"], "ids": ids, "pro": True}
        for route in ("/api/preview", "/api/download"):
            assert client.post(route, json=request).status_code == 403
            full = request | {"ids": ids[:1], "full_spec": True}
            assert client.post(route, json=full).status_code == 403

        assert main(["auth", "activate", token]) == 0
        response = client.get("/api/state")
        assert response.json()["pro"] and token not in response.text
        request["full_spec"] = True
        files = client.post("/api/preview", json=request).json()["files"]
        assert {
            "bundle/Dockerfile",
            "bundle/mcp-config.json",
            "bundle/openapi.json",
        } <= files.keys()
        assert len(json.loads(files["spec/openapi.json"])["paths"]) == 3
        assert "/tmp/" not in files["bundle/mcp-config.json"]
        assert token not in json.dumps(files)
        assert client.post("/api/download", json=request).status_code == 200
        assert main(["auth", "deactivate"]) == 0
        assert client.post("/api/download", json=request).status_code == 403


def test_live_replay_requires_cli_target_and_explicit_write_access() -> None:
    calls = []

    class Target(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            calls.append(self.path)
            self.send_response(200 if self.headers.get("x-required") == "yes" else 403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok": true}')

    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    origin = f"http://127.0.0.1:{target.server_port}"
    entry = {
        "request": {
            "url": "https://captured.invalid/write",
            "method": "POST",
            "headers": [
                {"name": "x-required", "value": "yes"},
                {"name": "x-extra", "value": "noise"},
            ],
        },
        "response": {
            "status": 200,
            "content": {"mimeType": "application/json", "text": '{"ok":true}'},
        },
    }
    with running(target):
        for options in (
            {},
            {"base_url": origin, "no_live": True, "allow_mutations": True},
            {"base_url": origin},
            {"base_url": origin, "allow_mutations": True},
        ):
            with studio(**options) as client:
                state = client.post(
                    "/api/upload?name=write.har", json={"log": {"entries": [entry]}}
                ).json()
                endpoint = state["endpoints"][0]
                assert endpoint["mutating"]
                assert not calls
                request = {
                    "revision": state["revision"],
                    "id": endpoint["id"],
                    "live": True,
                    "allow_mutations": True,
                    "base_url": origin,
                }
                response = client.post("/api/analyze", json=request)
                if not state["live"] or not state["allow_mutations"]:
                    assert response.status_code == 403
                    assert not calls
                    continue
                report = response.json()["endpoints"][0]["ablation"]
                assert len(calls) >= 2 and set(calls) == {"/write"}
                assert report["ran_live"] and report["replay_verified"]
                assert report["kept_atoms"] == ["x-required"]
                assert report["dropped_atoms"] == ["x-extra"]


def test_curl_append_is_atomic_and_revision_bound() -> None:
    with studio() as client:
        first = client.post(
            "/api/curl", json={"revision": 0, "text": "curl https://example.org/orders/1"}
        ).json()
        assert first["endpoints"][0]["samples"] == 1
        stale = {"revision": 0, "text": "curl https://example.org/orders/2"}
        assert client.post("/api/curl", json=stale).status_code == 409
        assert client.post("/api/doctor", json=stale).status_code == 409
        invalid = {"revision": 1, "text": "curl https://example.org/orders/3\ncurl -d @private"}
        result = client.post("/api/curl", json=invalid)
        assert result.status_code == 400 and "private" not in result.text
        assert client.get("/api/state").json()["endpoints"] == first["endpoints"]
        commands = "curl https://example.org/orders/2\ncurl https://example.org/other"
        state = client.post("/api/curl", json={"revision": 1, "text": commands}).json()
        assert [row["samples"] for row in state["endpoints"]] == [2, 1]
        assert state["added"][0] == first["added"][0]
        assert state["revision"] == 2
