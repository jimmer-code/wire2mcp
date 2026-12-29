from __future__ import annotations

import base64
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from wire2mcp.cli import main
from wire2mcp.doctor import doctor
from wire2mcp.ingest import load_flows, parse_curl

CHROME = r"""curl 'https://api.example.org:8443/v1/items?q=iced+tea&q=coffee&empty=' \
  -H 'content-type: application/json; charset=UTF-8' \
  -H 'sec-ch-ua: "Chromium";v="130"' \
  -H 'Authorization: Bearer literal-private' \
  -H 'x-tag: one' -H "X-Tag: two" \
  -b 'sid=ab==; theme=hiddenvalue' \
  --data-raw '{"name":"O'\''Connor","password":"body-private","limit":2}' \
  --compressed"""


def test_chrome_curl_ir_and_cli(tmp_path, capsys, monkeypatch):
    path = tmp_path / "request.curl"
    path.write_bytes(CHROME.replace("\n", "\r\n").encode())
    (flow,) = load_flows(path)
    assert flow.source == "curl" and flow.response is None
    req = flow.request
    assert (req.method, req.host, req.port, req.path) == (
        "POST",
        "api.example.org",
        8443,
        "/v1/items",
    )
    assert req.query == (("q", "iced tea"), ("q", "coffee"), ("empty", ""))
    assert req.cookies == (("sid", "ab=="), ("theme", "hiddenvalue"))
    assert req.headers[3:5] == (("x-tag", "one"), ("X-Tag", "two"))
    assert req.header_map()["sec-ch-ua"] == '"Chromium";v="130"'
    assert req.body.json_value["name"] == "O'Connor"
    assert main(["inspect", str(path), "--json"]) == 0
    assert "literal-private" not in capsys.readouterr().out
    monkeypatch.setattr(sys, "stdin", io.StringIO(CHROME))
    out = tmp_path / "out"
    assert main(["export", "-", "-o", str(out)]) == 0
    generated = "".join(p.read_text() for p in out.iterdir())
    for secret in ("body-private", "literal-private", "hiddenvalue", "ab=="):
        assert secret not in generated
    assert "WIRE2MCP_PASSWORD=" in (out / ".env.example").read_text()


def test_safari_and_firefox_quoting_and_multiple_commands():
    first, second = parse_curl(r"""curl "https://api.example.org/notes" \
  -X 'PATCH' --header 'Cookie: lang=en; sid=private' \
  --header "X-Note: \"One\"" -u 'alice:p:a' \
  --data-binary $'\x00\xff\r\ncaf\xc3\xa9' -H 'Content-Type: application/octet-stream'

curl --request=PUT --url https://api.example.org/v1 --compressed \
  --user=dev:pass --cookie 'one=1' --json $'{"text":"L\'été \u2603"}'""")
    assert first.flow_id != second.flow_id
    req = first.request
    assert req.method == "PATCH" and req.cookies[1] == ("sid", "private")
    assert req.header_map()["x-note"] == '"One"'
    assert req.header_map()["authorization"] == "Basic " + base64.b64encode(b"alice:p:a").decode()
    assert req.body.raw == b"\x00\xff\r\ncaf\xc3\xa9"
    assert second.request.body.json_value == {"text": "L'été ☃"}
    assert second.request.header_map()["accept"] == "application/json"
    assert second.request.method == "PUT"


def test_repeated_data_and_form_encoding():
    (flow,) = parse_curl(
        "curl https://example.org -d'a=1' --data a=2 --data-urlencode 'q=茶 & milk' --data-raw '@literal'"
    )
    assert flow.request.body.raw == b"a=1&a=2&q=%E8%8C%B6+%26+milk&@literal"
    assert flow.request.body.form_fields[:3] == (("a", "1"), ("a", "2"), ("q", "茶 & milk"))


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "echo curl",
        "curl",
        "curl 'unfinished",
        "curl file:///etc/hosts",
        "curl https://private:credential@example.org",
        "curl https://example.org:99999",
        "curl https://example.org -H",
        "curl https://example.org -H 'malformed'",
        r"curl https://example.org -H $'X: a\r\nInjected: b'",
        "curl https://example.org --data-binary @private",
        "curl https://example.org --data-urlencode name@private",
        "curl https://example.org -b private",
        "curl https://example.org --config private",
        "curl https://example.org; echo private",
        "curl https://example.org | sh",
        'curl https://example.org -d "$(touch private)"',
        "curl https://example.org -d `touch private`",
        "curl https://example.org >private",
        "curl https://example.org\nrm private",
    ],
)
def test_reject_nonliteral_or_invalid_input(invalid, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError) as error:
        parse_curl(invalid)
    assert "private" not in str(error.value)
    assert not (tmp_path / "private").exists()


@pytest.fixture
def exported(tmp_path: Path, capsys):
    path = tmp_path / "source.curl"
    path.write_text(CHROME + "\ncurl https://example.org/ping")
    out = tmp_path / "export"
    assert main(["export", str(path), "-o", str(out), "--prefix", "web_"]) == 0
    capsys.readouterr()
    return out


def test_doctor_real_stdio(exported, capsys):
    assert main(["doctor", str(exported), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    checks = {c["target"]: c for c in report["checks"]}
    assert report["passed"]
    assert checks["mcp_server.py"]["status"] == "pass"
    assert "2 tools" in checks["mcp_server.py"]["detail"]
    node = shutil.which("node")
    has_node = node and subprocess.check_output([node, "--version"]).startswith(b"v24.")
    assert checks["mcp_server.ts"]["status"] == ("pass" if has_node else "skip")


def test_doctor_env_and_leak_reports_do_not_print_values(exported, capsys, monkeypatch):
    monkeypatch.setenv("PATH", os.defpath)
    (exported / ".env.example").write_text("WIRE2MCP_UNUSED=private\n")
    assert main(["doctor", str(exported), "--json"]) == 1
    output = capsys.readouterr().out
    assert "private" not in output and "WIRE2MCP_PASSWORD" in output and "WIRE2MCP_UNUSED" in output
    assert [c["status"] for c in json.loads(output)["checks"]][:2] == ["fail", "fail"]


@pytest.mark.parametrize(
    ("before", "after", "reason"),
    [
        ('"protocolVersion": protocol_version', '"protocolVersion": "invalid"', "initialize"),
        ('"tools": _mcp_tools()', '"tools": []', "no tools"),
        ('"tools": _mcp_tools()', '"tools": _mcp_tools()[:1]', "differs"),
        ('"tools": _mcp_tools()', '"tools": _mcp_tools() * 2', "duplicate"),
        (
            '"tools": _mcp_tools()',
            '"tools": [dict(t, inputSchema={"type":"object","properties":{},"required":["missing"]}) for t in _mcp_tools()]',
            "inputSchema",
        ),
        ('"tools": _mcp_tools()', '"tools": _mcp_tools(), "token": "secret-value"', "Leak Gate"),
        ('"id": message_id', '"id": 99', "JSON-RPC"),
    ],
)
def test_doctor_rejects_broken_stdio(exported, before, after, reason):
    path = exported / "mcp_server.py"
    source = path.read_text()
    assert before in source
    path.write_text(source.replace(before, after))
    report = doctor(exported)
    check = next(c for c in report["checks"] if c["target"] == path.name)
    assert not report["passed"] and check["status"] == "fail"
    assert reason in check["detail"]
    assert "secret-value" not in json.dumps(report)


def test_unlabelled_json_preserves_curl_mime():
    (flow,) = parse_curl("""curl https://example.org -d '{"password":"secret"}'""")
    assert flow.request.body.json_value == {"password": "secret"}
    assert flow.request.body.content_type == "application/x-www-form-urlencoded"


def test_doctor_requires_a_server_and_template(tmp_path):
    assert not doctor(tmp_path)["passed"]
    (tmp_path / ".env.example").touch()
    assert not doctor(tmp_path)["passed"]


def test_doctor_skips_missing_node_and_checks_server_references(exported, monkeypatch):
    monkeypatch.setenv("PATH", "")
    path = exported / "mcp_server.py"
    path.write_text(path.read_text() + '\noptional = os.getenv("WIRE2MCP_UNDECLARED")\n')
    report = doctor(exported)
    assert not report["passed"]
    assert report["checks"][-1]["status"] == "skip"
    assert "WIRE2MCP_UNDECLARED" in report["checks"][0]["detail"]


def test_doctor_scans_nested_files_without_capture(exported):
    nested = exported / "spec"
    nested.mkdir()
    (nested / "example.txt").write_text("Authorization: Bearer very-private")
    report = doctor(exported)
    assert not report["passed"]
    assert report["checks"][1]["status"] == "fail"
    assert "very-private" not in json.dumps(report)
