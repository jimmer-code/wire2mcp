"""Run with uv run --offline --with playwright python -m pytest tests/studio_playwright.py -q."""

from __future__ import annotations

import base64
import json
import os
import re
import select
import subprocess
from pathlib import Path
from zipfile import ZipFile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright.sync_api import Page, expect, sync_playwright

from test_acceptance_gates import FIXTURES, ServerPorts
from test_acceptance_gates import server as server
from wire2mcp.license import PRODUCT_ID, encode_b64url, sign_license_token

ORDER = "/api/v2/orders/{order_id}"
CATALOG = "/api/v2/catalog/items"


@pytest.fixture
def studio(server: ServerPorts, tmp_path: Path, request):
    private = Ed25519PrivateKey.generate()
    env = os.environ.copy()
    env.pop("WIRE2MCP_LICENSE", None)
    env["WIRE2MCP_LICENSE_FILE"] = str(tmp_path / "license.json")
    env["WIRE2MCP_LICENSE_PUBLIC_KEY"] = encode_b64url(private.public_key().public_bytes_raw())

    def activate():
        token = sign_license_token(
            {"product": PRODUCT_ID, "sub": "studio-test", "tier": "indie", "seats": 1, "iat": 1},
            private,
        )
        result = subprocess.run(
            ["wire2mcp", "auth", "activate", token], env=env, capture_output=True, timeout=10
        )
        assert result.returncode == 0

    target = f"http://127.0.0.1:{server.http_port}"
    args = [] if getattr(request, "param", None) == "offline" else ["--base-url", target]
    with subprocess.Popen(
        ["wire2mcp", "studio", "--no-open", *args],
        env=env,
        stdout=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            assert select.select([process.stdout], [], [], 15)[0]
            origin = process.stdout.readline().strip()
            assert origin.startswith("http://127.0.0.1:")
            yield origin, activate
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


def drop_capture(page: Page, path: Path) -> None:
    transfer = page.evaluate_handle(
        """([name, data]) => {
            const transfer = new DataTransfer();
            const bytes = Uint8Array.from(atob(data), c => c.charCodeAt(0));
            transfer.items.add(new File([bytes], name));
            return transfer;
        }""",
        [path.name, base64.b64encode(path.read_bytes()).decode()],
    )
    page.dispatch_event("body", "dragover", {"dataTransfer": transfer})
    expect(page.locator("#drop")).to_be_visible()
    page.dispatch_event("body", "drop", {"dataTransfer": transfer})
    transfer.dispose()


def inspect_capture(page: Page) -> None:
    find = page.locator
    buttons = find("#list button")
    buttons.filter(has_text="protobuf").click()
    find('[data-view="decoded"]').click()
    expect(find("#data > .wire")).to_have_count(2)
    expect(find("#data .wire .wire").first).to_contain_text("wire_type 0")
    expect(find("#data > .wire").last).to_contain_text("field_100")
    find('[data-view="schema"]').click()
    expect(find("#data pre").last).to_contain_text('"properties"')
    find('[data-view="diff"]').click()
    buttons.filter(has_text="/wallet/transfer").click()
    expect(find("#live")).to_be_disabled()
    expect(find("#lock")).to_contain_text("Write lock")

    buttons.filter(has_text=ORDER).click()
    for action, status in (("offline", "Offline"), ("live", "Verified")):
        with page.expect_response("**/api/analyze") as response:
            find("#" + action).click()
        assert response.value.ok
        endpoints = response.value.json()["endpoints"]
        report = next(item["ablation"] for item in endpoints if item["path"] == ORDER)
        assert report["ran_live"] == (action == "live")
        expect(find("main")).not_to_have_attribute("inert", "")
        expect(find("#verification")).to_have_text(status)
        expect(find("#rows tr.dropped").first).to_be_visible()
    assert {"x-app-client-id", "x-tenant-zone", "w2m_sess"} <= set(report["kept_atoms"])
    expect(find("#probes")).to_have_text(re.compile(r"[1-9]\d* probes"))
    for header in ("x-app-client-id", "x-tenant-zone"):
        expect(find("#rows tr.required").filter(has_text=header)).to_be_visible()
    expect(find("#rows tr.secret").filter(has_text="w2m_sess")).to_contain_text("<redacted>")


def check_download(page: Page) -> None:
    find = page.locator
    expect(find("#download")).to_be_enabled()
    expect(find("#leaks")).to_contain_text("0 leaks")
    paths = find("#files option").all_text_contents()
    assert {
        "client.py",
        "client.ts",
        "commands.sh",
        ".env.example",
        "mcp_server.py",
        "mcp_server.ts",
        "bundle/mcp_server.ts",
        "bundle/mcp-config.json",
        "bundle/Dockerfile",
        "spec/openapi.yaml",
        "spec/openapi.json",
    } <= set(paths)
    with page.expect_download() as download:
        find("#download").click()
    with ZipFile(download.value.path()) as archive:
        assert set(archive.namelist()) == set(paths)
        assert archive.testzip() is None
        assert set(json.loads(archive.read("spec/openapi.json"))["paths"]) == {
            ORDER,
            CATALOG,
            "/api/v2/events/stream",
        }
        for name in ("api_orders", "api_catalog"):
            assert name in archive.read("bundle/mcp_server.ts").decode()
        for path in paths:
            find("#files").select_option(path)
            lines = find("#code .source").all_text_contents()
            preview = "\n".join(lines) if lines else find("#code").text_content()
            assert preview == archive.read(path).decode(), path


def test_studio(studio) -> None:
    origin, activate = studio
    errors = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on(
            "request",
            lambda req: (
                errors.append("Nonlocal request") if not req.url.startswith(origin + "/") else None
            ),
        )
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        find = page.locator
        page.goto(origin)
        expect(find("#license")).to_have_text("Community")
        find("#sample").click()
        expect(find("#list button")).to_have_count(9)
        find("#group").select_option("protocol")
        expect(find("#list h3").filter(has_text="GraphQL")).to_have_count(1)
        find("#search").fill("GetProjectIssues")
        expect(find("#list button")).to_have_count(1)
        find("#search").clear()
        find("#group").select_option("")
        for method in ("choose", "drop"):
            for suffix in ("har", "mitm"):
                path = FIXTURES / f"dirty_session.{suffix}"
                with page.expect_response("**/api/upload?*") as response:
                    if method == "choose":
                        with page.expect_file_chooser() as chooser:
                            find("#import").click()
                        chooser.value.set_files(path)
                    else:
                        drop_capture(page, path)
                assert response.value.ok
                expect(find("#capture")).to_have_text(path.name)
                expect(find("#list button")).to_have_count(9)

        inspect_capture(page)
        find("#tool").fill("orders")
        catalog = find(".endpoint").filter(has_text=CATALOG)
        catalog.locator("input").check()
        catalog.locator("button").click()
        find("#tool").fill("catalog")
        find("#prefix").fill("api_")
        find("#lang").select_option("ts")
        expect(find("#code")).to_contain_text("api_orders")
        expect(find("#code")).to_contain_text("api_catalog")
        third = find(".endpoint").filter(has_text="/events/stream").locator("input")
        third.check()
        expect(find("#gate")).to_be_visible()
        third.uncheck()
        expect(find("#gate")).to_be_hidden()
        find("#full").check()
        expect(find("#gate")).to_contain_text("wire2mcp auth activate")
        expect(find("#download")).to_be_disabled()
        activate()
        with page.expect_response("**/api/preview") as preview:
            find("#refresh").click()
        assert preview.value.json()["leaks"] == 0
        expect(find("#license")).to_have_text("Pro")
        expect(find("#gate")).to_be_hidden()
        third.check()
        expect(find("#included")).to_have_text("3 selected")
        find("#theme").click()
        expect(find("html")).to_have_class("dark")
        find("#expand").click()
        expect(find("#inspect")).to_be_hidden()
        check_download(page)
        page.keyboard.press("Escape")
        expect(find("#inspect")).to_be_visible()

        fits = "document.documentElement.scrollWidth <= window.innerWidth"
        assert page.evaluate(fits)
        page.set_viewport_size({"width": 375, "height": 812})
        for panel in ("endpoints", "inspect", "export"):
            find(f'#workspace [data-panel="{panel}"]').click()
            expect(find("#" + panel)).to_be_visible()
            assert page.evaluate(fits), panel
        browser.close()
    assert not errors


@pytest.mark.parametrize("studio", ["offline"], indirect=True)
def test_paste_and_doctor(studio):
    origin, _ = studio
    errors = []
    command = r"""curl 'https://api.example.com/v1/orders?region=eu' \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer local-test-token' \
  -H 'Accept-Language: en-US' \
  -H 'Sec-Fetch-Mode: cors' \
  -b 'session=local-test-session' \
  --data-raw '{"sku":"linen","quantity":2,"password":"local-test-password"}' \
  --compressed"""
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(
            viewport={"width": 1440, "height": 900},
            permissions=["clipboard-read", "clipboard-write"],
        )
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on("request", lambda req: None if req.url.startswith(origin + "/") else errors.append(req.url))
        find = page.locator

        def inspect_view(filename=None):
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            if filename and os.getenv("WIRE2MCP_SCREENSHOTS"):
                page.screenshot(path=Path(os.environ["WIRE2MCP_SCREENSHOTS"]) / filename)

        page.goto(origin)
        find("#paste").click()
        find("#example").click()
        expect(find("#command")).to_have_value(re.compile("curl .*"))
        inspect_view("paste-light.png")
        page.keyboard.press("Escape")
        find("#paste").click()
        expect(find("#command")).to_have_value("")
        page.evaluate("command => navigator.clipboard.writeText(command)", command)
        with page.expect_response("**/api/curl") as response:
            find("#command").press("ControlOrMeta+v")
        assert response.value.ok
        expect(find("#list button")).to_have_count(1)
        expect(find("#path")).to_have_text("/v1/orders")
        expect(find("#download")).to_be_enabled()
        expect(find("#rows .dropped").first).to_be_visible()
        for key in ("AUTHORIZATION", "SESSION", "PASSWORD"):
            expect(find("#rows")).to_contain_text("WIRE2MCP_" + key)
        assert "local-test-" not in response.value.text() + page.content()
        inspect_view("parsed-light.png")
        for path in ("client.py", "client.ts", "mcp_server.py"):
            find("#files").select_option(path)
            expect(find("#code")).to_contain_text("WIRE2MCP_SESSION")

        find("#tool").fill("create_order")
        find("#paste").click()
        find("#command").fill("curl https://api.example.com/v1/catalog?limit=20")
        find("#add").click()
        expect(find("#list button")).to_have_count(2)
        expect(find("#included")).to_have_text("2 selected")
        find("#list button").filter(has_text="/v1/orders").click()
        expect(find("#tool")).to_have_value("create_order")
        find("#theme").click()
        with page.expect_response("**/api/doctor") as response:
            find("#doctor").click()
        report = response.value.json()
        assert report["passed"], report
        expect(find("#checks")).to_contain_text("initialize + tools/list")
        expect(find("#checks")).to_contain_text("2 tools")
        partial = any(check["status"] == "skip" for check in report["checks"])
        expect(find("#health")).to_have_text("Partial" if partial else "Passed")
        inspect_view("doctor-dark.png")
        with page.expect_download() as download:
            find("#download").click()
        with ZipFile(download.value.path()) as archive:
            assert "create_order" in archive.read("mcp_server.py").decode()
            assert all(b"local-test-" not in archive.read(name) for name in archive.namelist())

        for width in (375, 320):
            page.set_viewport_size({"width": width, "height": 812})
            for panel in ("endpoints", "inspect", "export"):
                find(f'#workspace [data-panel="{panel}"]').click()
                inspect_view("doctor-mobile.png" if width == 375 and panel == "export" else None)
            find("#paste").click()
            find("#example").click()
            inspect_view()
            page.keyboard.press("Escape")
        find("#prefix").fill("shop_")
        expect(find("#health")).to_be_empty()
        expect(find("#checks")).to_be_empty()
        browser.close()
    assert not errors
