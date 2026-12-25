from __future__ import annotations

import json
import os
import py_compile
import shutil
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from wire2mcp.cli import main as cli_main
from wire2mcp.export import (
    build_mcp_bundle,
    export_spec_bundle,
    extract_secret_bindings,
    load_endpoints_from_input,
    scan_for_leaked_secrets,
)
from wire2mcp.license import (
    PRODUCT_ID,
    STORE_URL,
    LicenseError,
    current_license,
    encode_b64url,
    license_file_path,
    sign_license_token,
    verify_license_token,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
DIRTY_MITM = FIXTURES / "dirty_session.mitm"
DIRTY_HAR = FIXTURES / "dirty_session.har"


def _gen_keypair() -> tuple[Ed25519PrivateKey, str, str]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    raw_b64 = encode_b64url(
        pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    )
    pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv, raw_b64, pem


def _make_token(
    priv: Ed25519PrivateKey,
    *,
    tier: str = "indie",
    seats: int = 1,
    sub: str = "lic_test_001",
    exp: int | None = None,
    product: str = PRODUCT_ID,
) -> str:
    payload: dict[str, Any] = {
        "product": product,
        "tier": tier,
        "seats": seats,
        "sub": sub,
        "iat": int(time.time()),
        "exp": exp,
    }
    return sign_license_token(payload, priv)


def _isolate_license_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, pub_b64: str | None = None
) -> Path:
    lic_file = tmp_path / "config" / "license.json"
    monkeypatch.setenv("WIRE2MCP_LICENSE_FILE", str(lic_file))
    monkeypatch.delenv("WIRE2MCP_LICENSE", raising=False)
    if pub_b64 is not None:
        monkeypatch.setenv("WIRE2MCP_LICENSE_PUBLIC_KEY", pub_b64)
    else:
        monkeypatch.delenv("WIRE2MCP_LICENSE_PUBLIC_KEY", raising=False)
    return lic_file


def test_ed25519_sign_verify_and_tamper_rejection() -> None:
    priv, raw_b64, pem = _gen_keypair()
    other_priv, other_b64, _ = _gen_keypair()
    assert other_priv is not priv

    indie_tok = _make_token(priv, tier="indie", seats=1, sub="lic_indie_1")
    team_tok = _make_token(priv, tier="team", seats=5, sub="lic_team_5")

    info_indie = verify_license_token(indie_tok, raw_b64)
    assert info_indie.tier == "indie"
    assert info_indie.seats == 1
    assert info_indie.license_id == "lic_indie_1"
    assert info_indie.expires_at is None
    assert info_indie.edition_label == "Pro Indie"

    info_team = verify_license_token(team_tok, pem)
    assert info_team.tier == "team"
    assert info_team.seats == 5
    assert info_team.edition_label == "Pro Team"

    # Wrong public key must fail
    with pytest.raises(LicenseError, match="signature verification failed"):
        verify_license_token(indie_tok, other_b64)

    # Tampered payload must fail
    payload_b64, sig_b64 = indie_tok[len("w2m_pro_") :].split(".")
    tampered_payload = encode_b64url(
        json.dumps(
            {
                "product": PRODUCT_ID,
                "tier": "team",
                "seats": 5,
                "sub": "lic_indie_1",
                "iat": int(time.time()),
                "exp": None,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    )
    with pytest.raises(LicenseError, match="signature verification failed"):
        verify_license_token(f"w2m_pro_{tampered_payload}.{sig_b64}", raw_b64)

    # Tampered signature must fail
    flipped = ("A" if sig_b64[0] != "A" else "B") + sig_b64[1:]
    with pytest.raises(LicenseError):
        verify_license_token(f"w2m_pro_{payload_b64}.{flipped}", raw_b64)

    # Bad prefix / shape
    with pytest.raises(LicenseError, match="w2m_pro_"):
        verify_license_token("bad_prefix_abc.def", raw_b64)
    with pytest.raises(LicenseError, match="Malformed"):
        verify_license_token("w2m_pro_onlyonepart", raw_b64)

    # Wrong product (signed directly so verify_license_token enforces product check)
    wrong_payload_b64 = encode_b64url(
        json.dumps(
            {
                "product": "other-product",
                "tier": "indie",
                "seats": 1,
                "sub": "lic_wrong_prod",
                "iat": int(time.time()),
                "exp": None,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    )
    wrong_sig = priv.sign(f"w2m_pro_{wrong_payload_b64}".encode("ascii"))
    wrong_prod = f"w2m_pro_{wrong_payload_b64}.{encode_b64url(wrong_sig)}"
    with pytest.raises(LicenseError, match="not valid for product"):
        verify_license_token(wrong_prod, raw_b64)

    # Expired token (signed directly so verify_license_token enforces expiration check)
    exp_payload_b64 = encode_b64url(
        json.dumps(
            {
                "product": PRODUCT_ID,
                "tier": "indie",
                "seats": 1,
                "sub": "lic_expired",
                "iat": int(time.time()) - 120,
                "exp": int(time.time()) - 60,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    )
    exp_sig = priv.sign(f"w2m_pro_{exp_payload_b64}".encode("ascii"))
    expired = f"w2m_pro_{exp_payload_b64}.{encode_b64url(exp_sig)}"
    with pytest.raises(LicenseError, match="expired"):
        verify_license_token(expired, raw_b64)


def test_cli_auth_activate_status_deactivate_and_env_override(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv, pub_b64, _ = _gen_keypair()
    lic_file = _isolate_license_env(monkeypatch, tmp_path, pub_b64)
    assert license_file_path() == lic_file

    # Community status initially
    rc = cli_main(["auth", "status", "--json"])
    assert rc == 0
    status = json.loads(capsys.readouterr().out)
    assert status["pro"] is False
    assert status["edition"] == "Community (MIT)"
    assert status["store_url"] == STORE_URL

    # Direct offline token activation
    token = _make_token(priv, tier="team", seats=5, sub="lic_cli_01")
    rc = cli_main(["auth", "activate", token])
    assert rc == 0
    assert lic_file.exists()
    mode = stat.S_IMODE(lic_file.stat().st_mode)
    assert mode == 0o600
    capsys.readouterr()

    rc = cli_main(["auth", "status", "--json"])
    assert rc == 0
    status = json.loads(capsys.readouterr().out)
    assert status["pro"] is True
    assert status["tier"] == "team"
    assert status["seats"] == 5
    assert status["license_id"] == "lic_cli_01"
    assert status["source"] == "file"
    assert set(status["unlocked_features"]) == {"export-spec", "bundle"}

    # Bad activation must fail without clobbering existing valid file
    rc = cli_main(["auth", "activate", "w2m_pro_bad.token"])
    assert rc == 1
    assert current_license() is not None
    assert current_license().license_id == "lic_cli_01"  # type: ignore[union-attr]
    capsys.readouterr()

    # WIRE2MCP_LICENSE env var takes precedence over file
    env_tok = _make_token(priv, tier="indie", seats=1, sub="lic_env_override")
    monkeypatch.setenv("WIRE2MCP_LICENSE", env_tok)
    rc = cli_main(["auth", "status", "--json"])
    assert rc == 0
    status = json.loads(capsys.readouterr().out)
    assert status["source"] == "env"
    assert status["license_id"] == "lic_env_override"

    # Deactivate removes local file cleanly
    monkeypatch.delenv("WIRE2MCP_LICENSE", raising=False)
    rc = cli_main(["auth", "deactivate"])
    assert rc == 0
    assert not lic_file.exists()


def test_cli_auth_activate_exchanges_short_code(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv, pub_b64, _ = _gen_keypair()
    lic_file = _isolate_license_env(monkeypatch, tmp_path, pub_b64)
    issued_token = _make_token(priv, tier="indie", seats=1, sub="lic_exchange_1")
    seen_codes: list[str] = []

    class _ExchangeHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            if self.path != "/store/wire2mcp/api/license/exchange":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("content-length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            seen_codes.append(body.get("code", ""))
            if body.get("code") != "W2M-ABCD-EFGH-2345":
                raw = json.dumps({"error": "license_not_found"}).encode("utf-8")
                self.send_response(404)
            else:
                raw = json.dumps({"token": issued_token, "tier": "indie", "seats": 1}).encode("utf-8")
                self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _ExchangeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        monkeypatch.setenv("WIRE2MCP_LICENSE_API", f"http://{host}:{port}/store/wire2mcp")

        rc = cli_main(["auth", "activate", "W2M-WRONG-CODE"])
        assert rc == 1
        assert not lic_file.exists()

        rc = cli_main(["auth", "activate", "W2M-ABCD-EFGH-2345"])
        assert rc == 0
        assert lic_file.exists()
        assert stat.S_IMODE(lic_file.stat().st_mode) == 0o600
        assert seen_codes == ["W2M-WRONG-CODE", "W2M-ABCD-EFGH-2345"]
        lic = current_license()
        assert lic is not None
        assert lic.license_id == "lic_exchange_1"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        capsys.readouterr()


def test_export_spec_gating_and_full_pro_outputs(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv, pub_b64, _ = _gen_keypair()
    _isolate_license_env(monkeypatch, tmp_path, pub_b64)

    # Free without --preview returns exit code 2 with upgrade URL
    blocked_dir = tmp_path / "blocked"
    rc = cli_main(["export-spec", str(DIRTY_MITM), "-o", str(blocked_dir), "--no-live"])
    assert rc == 2
    out = capsys.readouterr().out
    assert STORE_URL in out
    assert not blocked_dir.exists()

    # Free with --preview emits exactly 1 endpoint
    preview_dir = tmp_path / "preview"
    rc = cli_main(
        ["export-spec", str(DIRTY_MITM), "-o", str(preview_dir), "--no-live", "--preview"]
    )
    assert rc == 0
    preview_oa = json.loads((preview_dir / "openapi.json").read_text(encoding="utf-8"))
    preview_ops = sum(len(methods) for methods in preview_oa["paths"].values())
    assert preview_ops == 1
    assert "Community preview" in preview_oa["info"]["description"]
    capsys.readouterr()

    # Pro unlocks full multi-endpoint export (JSON + YAML + Postman v2.1 + pytest)
    monkeypatch.setenv("WIRE2MCP_LICENSE", _make_token(priv, tier="indie", seats=1))
    for capture in (DIRTY_MITM, DIRTY_HAR):
        out_dir = tmp_path / f"spec_{capture.suffix.lstrip('.')}"
        rc = cli_main(
            [
                "export-spec",
                str(capture),
                "-o",
                str(out_dir),
                "--no-live",
                "--format",
                "both",
                "--title",
                "Acme Demo API",
            ]
        )
        assert rc == 0
        capsys.readouterr()

        for filename in (
            "openapi.json",
            "openapi.yaml",
            "postman_collection.json",
            "test_contract.py",
        ):
            assert (out_dir / filename).exists(), filename

        openapi = json.loads((out_dir / "openapi.json").read_text(encoding="utf-8"))
        assert openapi["openapi"] == "3.1.0"
        assert openapi["info"]["title"] == "Acme Demo API"
        total_ops = sum(len(methods) for methods in openapi["paths"].values())
        assert total_ops >= 4
        assert "securitySchemes" in openapi["components"]

        yaml_text = (out_dir / "openapi.yaml").read_text(encoding="utf-8")
        assert 'openapi: "3.1.0"' in yaml_text
        assert "paths:" in yaml_text

        postman = json.loads((out_dir / "postman_collection.json").read_text(encoding="utf-8"))
        assert (
            postman["info"]["schema"]
            == "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
        )
        assert len(postman["item"]) == total_ops
        assert any(v["key"] == "base_url" for v in postman["variable"])
        assert all(
            v["value"] == "" for v in postman["variable"] if v.get("type") == "secret"
        )

        # Zero secret leaks in any spec output
        specs = load_endpoints_from_input(capture, live_ablate=False)
        bindings = extract_secret_bindings(specs)
        forbidden = [b.sample_value for b in bindings if len(b.sample_value) >= 6]
        for filename in (
            "openapi.json",
            "openapi.yaml",
            "postman_collection.json",
            "test_contract.py",
        ):
            content = (out_dir / filename).read_text(encoding="utf-8")
            assert scan_for_leaked_secrets(content, forbidden) == [], filename

        # Syntax check generated contract suite
        py_compile.compile(str(out_dir / "test_contract.py"), doraise=True)

    # Run generated pytest offline self-check
    mitm_spec_dir = tmp_path / "spec_mitm"
    res = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", str(mitm_spec_dir / "test_contract.py")],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr


def test_export_spec_live_contract_suite_and_ir_json_input(tmp_path: Path) -> None:
    class _ContractHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.headers.get("authorization") != "Bearer tok_contract_demo":
                self.send_response(401)
                self.end_headers()
                return
            payload = json.dumps({"item_id": "it_1", "price": 19.5, "in_stock": True}).encode(
                "utf-8"
            )
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _ContractHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        base_url = f"http://{host}:{port}"
        ir_path = tmp_path / "ir_bundle.json"
        ir_path.write_text(
            json.dumps(
                {
                    "endpoints": [
                        {
                            "tool_name": "get_item",
                            "method": "GET",
                            "base_url": base_url,
                            "path_template": "/v1/items/{item_id}",
                            "protocol": "json",
                            "params": [
                                {
                                    "name": "item_id",
                                    "location": "path",
                                    "kind": "variable",
                                    "required": True,
                                    "schema": {"type": "string"},
                                    "example": "it_1",
                                },
                                {
                                    "name": "authorization",
                                    "location": "header",
                                    "kind": "credential",
                                    "required": True,
                                    "schema": {"type": "string"},
                                    "env_var": "WIRE2MCP_AUTH_TOKEN",
                                    "example": "Bearer tok_contract_demo",
                                },
                            ],
                            "response_schema": {
                                "type": "object",
                                "required": ["item_id", "price", "in_stock"],
                                "properties": {
                                    "item_id": {"type": "string"},
                                    "price": {"type": "number"},
                                    "in_stock": {"type": "boolean"},
                                },
                            },
                            "sample_response_status": 200,
                            "sample_response_json": {
                                "item_id": "it_1",
                                "price": 19.5,
                                "in_stock": True,
                            },
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        specs = load_endpoints_from_input(ir_path)
        assert len(specs) == 1
        out_dir = tmp_path / "ir_spec"
        export_spec_bundle(specs, out_dir, title="IR API")

        env = dict(os.environ)
        env["WIRE2MCP_CONTRACT_LIVE"] = "1"
        env["WIRE2MCP_AUTH_TOKEN"] = "tok_contract_demo"
        res = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", str(out_dir / "test_contract.py")],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert res.returncode == 0, res.stdout + res.stderr
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("lang", ["python", "ts"])
async def test_bundle_free_vs_pro_and_mcp_stdio(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    lang: str,
) -> None:
    priv, pub_b64, _ = _gen_keypair()
    _isolate_license_env(monkeypatch, tmp_path, pub_b64)

    all_specs = load_endpoints_from_input(DIRTY_MITM, live_ablate=False)
    assert len(all_specs) > 2

    # Free bundle: capped at 2 endpoints, no Dockerfile / mcp-config.json / openapi.json
    free_dir = tmp_path / f"bundle_free_{lang}"
    rc = cli_main(
        [
            "bundle",
            str(DIRTY_MITM),
            "-o",
            str(free_dir),
            "--lang",
            lang,
            "--no-live",
        ]
    )
    assert rc == 0
    capsys.readouterr()
    assert not (free_dir / "Dockerfile").exists()
    assert not (free_dir / "mcp-config.json").exists()
    assert not (free_dir / "openapi.json").exists()
    assert (free_dir / ".env.example").exists()
    assert STORE_URL in (free_dir / "README.md").read_text(encoding="utf-8")

    # Pro bundle: all endpoints + Dockerfile + mcp-config.json + openapi.json
    monkeypatch.setenv("WIRE2MCP_LICENSE", _make_token(priv, tier="team", seats=5))
    pro_dir = tmp_path / f"bundle_pro_{lang}"
    rc = cli_main(
        [
            "bundle",
            str(DIRTY_MITM),
            "-o",
            str(pro_dir),
            "--lang",
            lang,
            "--name",
            "acme-demo-mcp",
            "--no-live",
        ]
    )
    assert rc == 0
    capsys.readouterr()

    for required in ("Dockerfile", "mcp-config.json", "openapi.json", ".env.example", "README.md"):
        assert (pro_dir / required).exists(), required

    mcp_cfg = json.loads((pro_dir / "mcp-config.json").read_text(encoding="utf-8"))
    assert "acme-demo-mcp" in mcp_cfg["mcpServers"]
    openapi = json.loads((pro_dir / "openapi.json").read_text(encoding="utf-8"))
    pro_ops = sum(len(methods) for methods in openapi["paths"].values())
    assert pro_ops == len(all_specs)

    if lang == "python":
        server_path = pro_dir / "mcp_server.py"
        assert (pro_dir / "pyproject.toml").exists()
        py_compile.compile(str(server_path), doraise=True)
        command = sys.executable
        args = [str(server_path)]
    else:
        server_path = pro_dir / "mcp_server.ts"
        assert (pro_dir / "package.json").exists()
        assert (pro_dir / "tsconfig.json").exists()
        node = shutil.which("node") or "node"
        tsc = shutil.which("tsc")
        assert tsc is not None, "tsc is required to type-check generated mcp_server.ts"
        chk = subprocess.run(
            [tsc, "-p", str(pro_dir / "tsconfig.json"), "--noEmit"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert chk.returncode == 0, chk.stdout + chk.stderr
        command = node
        args = [str(server_path)]

    # Boot generated MCP server over stdio and verify all tools are registered
    bindings = extract_secret_bindings(all_specs)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "")}
    for binding in bindings:
        env[binding.env_var] = "placeholder-secret-value"
    params = StdioServerParameters(command=command, args=args, env=env)
    async with (
        stdio_client(params) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        init_result = await session.initialize()
        assert init_result.server_info.name == "wire2mcp-mcp-server"
        listed = await session.list_tools()
        assert len(listed.tools) == len(all_specs)


def test_build_mcp_bundle_caps_skipped_count_for_free(tmp_path: Path) -> None:
    specs = load_endpoints_from_input(DIRTY_MITM, live_ablate=False)
    written, skipped = build_mcp_bundle(specs, tmp_path / "free_cap", lang="python", is_pro=False)
    assert skipped == len(specs) - 2
    assert "Dockerfile" not in written
    assert "mcp-config.json" not in written
