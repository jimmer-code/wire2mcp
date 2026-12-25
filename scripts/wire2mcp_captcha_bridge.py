#!/usr/bin/env python3
"""Refresh HQEW browser-session credentials using ego-browser + captcha-omni.

Designed to be used either directly or as a ``WIRE2MCP_AUTH_REFRESH_CMD`` hook
for exported wire2mcp clients / MCP servers. It opens the login page in an
existing ego-browser profile, lets the browser autofill saved credentials (or
falls back to ``HQEW_USERNAME`` / ``HQEW_PASSWORD``), solves the 4-character
image validation code through the local captcha-omni HTTP service when shown,
logs in, and extracts the fresh session cookie + per-session Random-Str header.

Output on stdout is a single JSON object::

    {"env": {"WIRE2MCP_HQEW_UEN": "...", "WIRE2MCP_RANDOM_STR": "..."}}

The same values are written atomically to the target env file (0600), so a
long-lived wire2mcp MCP server can hot-reload them via WIRE2MCP_ENV_FILE.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SPACE_NAME = "wire2mcp-auth-bridge"
DEFAULT_LOGIN_URL = "https://passport.hqew.com/"
DEFAULT_TARGET_URL = "https://s.hqew.com/LM358.html"
DEFAULT_CAPTCHA_URL = "http://100.92.221.7:8790"
DEFAULT_COOKIE_NAME = "_hqew_uen"
DEFAULT_RANDOM_HEADER = "Random-Str"
DEFAULT_COOKIE_ENV = "WIRE2MCP_HQEW_UEN"
DEFAULT_RANDOM_ENV = "WIRE2MCP_RANDOM_STR"
DEFAULT_CAPTCHA_OPTIONS = {"length": 4, "preset": "alnum"}
RESULT_MARKER = "WIRE2MCP_BRIDGE_JSON:"


class BridgeError(RuntimeError):
    """Raised when the browser login or captcha step cannot complete."""


def _log(message: str) -> None:
    print(f"[hqew-bridge] {message}", file=sys.stderr, flush=True)


def _run_ego(script: str) -> dict[str, Any]:
    """Run a Node.js script through the ego-browser CLI and parse our marker."""
    ego = os.environ.get("EGO_BROWSER_BIN", "ego-browser")
    try:
        proc = subprocess.run(
            [ego, "nodejs"],
            input=script,
            text=True,
            capture_output=True,
            timeout=120,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BridgeError("ego-browser CLI is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise BridgeError("ego-browser script timed out") from exc
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    matches = re.findall(rf"^{re.escape(RESULT_MARKER)}(\{{.*\}})\s*$", combined, re.MULTILINE)
    if not matches:
        tail = combined.strip()[-1200:]
        raise BridgeError(f"ego-browser returned no bridge result: {tail}")
    try:
        parsed = json.loads(matches[-1])
    except json.JSONDecodeError as exc:
        raise BridgeError(f"invalid bridge JSON from ego-browser: {exc}") from exc
    if not isinstance(parsed, dict):
        raise BridgeError("bridge result is not a JSON object")
    return parsed


def _js_prelude(
    *,
    login_url: str,
    target_url: str,
    username: str,
    password: str,
) -> str:
    return f"""
const LOGIN_URL = {json.dumps(login_url)};
const TARGET_URL = {json.dumps(target_url)};
const USERNAME = {json.dumps(username)};
const PASSWORD = {json.dumps(password)};
const SPACE_NAME = {json.dumps(SPACE_NAME)};

async function openPage() {{
  const spaces = await listTaskSpaces();
  const existing = spaces.find((space) => space.name === SPACE_NAME);
  let task;
  if (!existing) {{
    task = await createTaskSpace(SPACE_NAME);
  }} else if (existing.ownership === "user") {{
    task = await claimTaskSpace(SPACE_NAME);
  }} else {{
    task = await useTaskSpace(SPACE_NAME);
  }}
  return {{ task, page: task.page("p1") }};
}}

async function inspectLoginState(page) {{
  return await page.evaluate(() => {{
    const validate = document.querySelector(".validate");
    const validateVisible = !!(
      validate &&
      getComputedStyle(validate).display !== "none" &&
      validate.offsetParent !== null
    );
    return {{
      url: location.href,
      onPassport: location.href.indexOf("passport.hqew.com") !== -1,
      validateVisible,
      tip: (document.querySelector("#J_loginTips")?.innerText || "").trim(),
      hasName: (document.querySelector("#J_loginName")?.value || "").length > 0,
      hasPassword: (document.querySelector("#J_loginPsw")?.value || "").length > 0,
    }};
  }});
}}

async function fetchCaptcha(page) {{
  return await page.evaluate(async () => {{
    const img = document.querySelector("#J_verifyImg");
    const base = img && img.src ? img.src : "/ValidationCode";
    const sep = base.indexOf("?") === -1 ? "?" : "&";
    const response = await fetch(base + sep + "v=" + Date.now(), {{ cache: "no-store" }});
    const buffer = new Uint8Array(await response.arrayBuffer());
    let binary = "";
    for (const byte of buffer) binary += String.fromCharCode(byte);
    return {{
      image: btoa(binary),
      mime: (response.headers.get("content-type") || "image/jpeg").split(";")[0],
    }};
  }});
}}

function emit(payload) {{
  console.log({json.dumps(RESULT_MARKER)} + JSON.stringify(payload));
}}
"""


def _js_prepare(login_url: str, target_url: str, username: str, password: str) -> str:
    prelude = _js_prelude(
        login_url=login_url,
        target_url=target_url,
        username=username,
        password=password,
    )
    return prelude + """
(async () => {
  try {
    const { page } = await openPage();
    await page.goto(LOGIN_URL);
    // Clicking the username field makes Chrome's password manager autofill saved credentials.
    try { await page.click("#J_loginName"); } catch {}
    try {
      await page.waitForFunction(
        () => (document.querySelector("#J_loginPsw")?.value || "").length > 0,
        undefined,
        { timeout: 2500 },
      );
    } catch {}
    let state = await inspectLoginState(page);
    if (!state.onPassport) {
      emit({ ok: true, state, alreadyLoggedIn: true });
      return;
    }
    if (!state.hasName && USERNAME) await page.fill("#J_loginName", USERNAME);
    if (!state.hasPassword && PASSWORD) await page.fill("#J_loginPsw", PASSWORD);
    const privacy = await page.evaluate(
      () => !!document.querySelector("#J_checkpripolicy_account")?.checked,
    );
    if (!privacy) await page.click("#J_checkpripolicy_account");
    state = await inspectLoginState(page);
    let captcha = null;
    if (state.validateVisible) captcha = await fetchCaptcha(page);
    emit({ ok: true, state, captcha });
  } catch (error) {
    emit({ ok: false, error: String(error && error.stack ? error.stack : error) });
  }
})();
"""


def _js_submit(
    login_url: str,
    target_url: str,
    username: str,
    password: str,
    code: str | None,
) -> str:
    prelude = _js_prelude(
        login_url=login_url,
        target_url=target_url,
        username=username,
        password=password,
    )
    return prelude + f"""
(async () => {{
  try {{
    const {{ page }} = await openPage();
    const code = {json.dumps(code or "")};
    if (code) await page.fill("#J_verifyCode", code);
    const before = await inspectLoginState(page);
    await page.click("#J_btnLogin");
    try {{
      await page.waitForFunction((hadValidate) => {{
        const onPassport = location.href.indexOf("passport.hqew.com") !== -1;
        const tip = (document.querySelector("#J_loginTips")?.innerText || "").trim();
        const validate = document.querySelector(".validate");
        const visible = !!(
          validate &&
          getComputedStyle(validate).display !== "none" &&
          validate.offsetParent !== null
        );
        return !onPassport || tip.length > 0 || (visible && !hadValidate);
      }}, before.validateVisible, {{ timeout: 12000 }});
    }} catch {{}}
    try {{
      await page.waitForFunction(() => document.readyState === "complete", undefined, {{ timeout: 5000 }});
    }} catch {{}}
    const state = await inspectLoginState(page);
    let captcha = null;
    if (state.onPassport && state.validateVisible) captcha = await fetchCaptcha(page);
    emit({{ ok: true, state, captcha }});
  }} catch (error) {{
    emit({{ ok: false, error: String(error && error.stack ? error.stack : error) }});
  }}
}})();
"""


def _js_collect(
    login_url: str,
    target_url: str,
    username: str,
    password: str,
    cookie_name: str,
    random_header: str,
) -> str:
    prelude = _js_prelude(
        login_url=login_url,
        target_url=target_url,
        username=username,
        password=password,
    )
    return prelude + f"""
(async () => {{
  try {{
    const {{ task, page }} = await openPage();
    await page.goto(TARGET_URL);
    try {{
      await page.waitForFunction(
        () => document.readyState === "complete",
        undefined,
        {{ timeout: 8000 }},
      );
    }} catch {{}}
    const info = await page.evaluate((names) => {{
      const cookies = {{}};
      for (const part of document.cookie.split(";")) {{
        const index = part.indexOf("=");
        if (index > 0) cookies[part.slice(0, index).trim()] = part.slice(index + 1).trim();
      }}
      const headers = (window.assignInit && window.assignInit.headers) || {{}};
      const randomValue = headers[names.randomHeader] || null;
      const loggedIn = !!(
        location.href.indexOf("passport.hqew.com") === -1 &&
        (randomValue || (window.assignInit && window.assignInit.curUserID))
      );
      return {{
        url: location.href,
        loggedIn,
        cookie: cookies[names.cookieName] || null,
        randomStr: randomValue,
      }};
    }}, {{ cookieName: {json.dumps(cookie_name)}, randomHeader: {json.dumps(random_header)} }});
    emit({{ ok: true, info }});
  }} catch (error) {{
    emit({{ ok: false, error: String(error && error.stack ? error.stack : error) }});
  }}
}})();
"""


def _js_finish(login_url: str, target_url: str, username: str, password: str) -> str:
    prelude = _js_prelude(
        login_url=login_url,
        target_url=target_url,
        username=username,
        password=password,
    )
    return prelude + """
(async () => {
  try {
    const spaces = await listTaskSpaces();
    const existing = spaces.find((space) => space.name === SPACE_NAME);
    if (existing) {
      const task = existing.ownership === "user"
        ? await claimTaskSpace(SPACE_NAME)
        : await useTaskSpace(SPACE_NAME);
      await task.finish({ keep: [] });
    }
    emit({ ok: true });
  } catch (error) {
    emit({ ok: false, error: String(error) });
  }
})();
"""


def _solve_captcha(
    captcha_url: str,
    image_b64: str,
    mime: str,
    captcha_type: str,
    options: dict[str, Any],
    timeout: float = 60.0,
) -> str:
    payload = {
        "type": captcha_type,
        "image": f"data:{mime};base64,{image_b64}",
        "options": options,
    }
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    token = os.environ.get("CAPTCHA_OMNI_API_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        f"{captcha_url.rstrip('/')}/v1/solve",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise BridgeError(f"captcha-omni HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise BridgeError(f"captcha-omni request failed: {exc.reason}") from exc
    try:
        result = json.loads(body)
    except json.JSONDecodeError as exc:
        raise BridgeError(f"captcha-omni returned invalid JSON: {body[:200]}") from exc
    if not isinstance(result, dict) or result.get("status") != "success":
        reason = result.get("reason") if isinstance(result, dict) else "unknown"
        raise BridgeError(f"captcha-omni could not solve the captcha: {reason}")
    answer = result.get("answer") or {}
    text = answer.get("text") if isinstance(answer, dict) else None
    if not isinstance(text, str) or not text.strip():
        token_value = result.get("token")
        text = token_value if isinstance(token_value, str) else ""
    text = text.strip()
    if not text:
        raise BridgeError("captcha-omni returned an empty answer")
    return text


def _format_env_value(value: str) -> str:
    if value and re.fullmatch(r"[A-Za-z0-9_./:@%+=,\-]+", value):
        return value
    if "'" not in value:
        return f"'{value}'"
    return shlex.quote(value)


def write_env_file(path: Path, updates: dict[str, str]) -> None:
    """Atomically update keys in an env file, preserving unrelated lines."""
    try:
        original = path.read_text(encoding="utf-8") if path.exists() else ""
    except OSError as exc:
        raise BridgeError(f"cannot read env file {path}: {exc}") from exc
    lines = original.splitlines()
    output: list[str] = []
    seen: set[str] = set()
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in updates:
                if key not in seen:
                    output.append(f"{key}={_format_env_value(updates[key])}")
                    seen.add(key)
                continue
        output.append(line)
    for key, value in updates.items():
        if key not in seen:
            output.append(f"{key}={_format_env_value(value)}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(output).rstrip("\n") + "\n")
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def _prepare_state(
    *,
    login_url: str,
    target_url: str,
    username: str,
    password: str,
) -> dict[str, Any]:
    result = _run_ego(_js_prepare(login_url, target_url, username, password))
    if not result.get("ok"):
        raise BridgeError(f"prepare step failed: {result.get('error')}")
    state = result.get("state")
    if not isinstance(state, dict):
        raise BridgeError("prepare step returned no login state")
    return result


def _submit_state(
    *,
    login_url: str,
    target_url: str,
    username: str,
    password: str,
    code: str | None,
) -> dict[str, Any]:
    result = _run_ego(_js_submit(login_url, target_url, username, password, code))
    if not result.get("ok"):
        raise BridgeError(f"submit step failed: {result.get('error')}")
    state = result.get("state")
    if not isinstance(state, dict):
        raise BridgeError("submit step returned no login state")
    return result


def _collect_credentials(
    *,
    login_url: str,
    target_url: str,
    username: str,
    password: str,
    cookie_name: str,
    random_header: str,
) -> dict[str, str]:
    result = _run_ego(
        _js_collect(login_url, target_url, username, password, cookie_name, random_header)
    )
    if not result.get("ok"):
        raise BridgeError(f"collect step failed: {result.get('error')}")
    info = result.get("info")
    if not isinstance(info, dict):
        raise BridgeError("collect step returned no session info")
    cookie = info.get("cookie")
    random_str = info.get("randomStr")
    if info.get("loggedIn") is not True or not isinstance(cookie, str) or not cookie:
        raise BridgeError(f"login did not yield a {cookie_name} cookie (url={info.get('url')})")
    if not isinstance(random_str, str) or not random_str:
        raise BridgeError("login page did not expose a Random-Str session header")
    return {"cookie": cookie, "random_str": random_str}


def refresh_session(args: argparse.Namespace, env_file: Path) -> dict[str, str]:
    username = os.environ.get(args.username_env, "").strip()
    password = os.environ.get(args.password_env, "").strip()
    captcha_options: dict[str, Any] = json.loads(args.captcha_options)

    prepared = _prepare_state(
        login_url=args.login_url,
        target_url=args.target_url,
        username=username,
        password=password,
    )
    state = prepared["state"]
    if prepared.get("alreadyLoggedIn") is True:
        _log("browser session already on target domain; reusing cookies")
    else:
        if not state.get("hasName") or not state.get("hasPassword"):
            raise BridgeError(
                "login fields are empty; sign in once in ego-browser or set "
                f"{args.username_env}/{args.password_env}"
            )
        captcha = prepared.get("captcha")
        code: str | None = None
        if state.get("validateVisible") and isinstance(captcha, dict):
            _log("image validation code is visible; asking captcha-omni")
            code = _solve_captcha(
                args.captcha_url,
                str(captcha.get("image") or ""),
                str(captcha.get("mime") or "image/jpeg"),
                args.captcha_type,
                captcha_options,
            )
            _log(f"captcha-omni answered {len(code)} characters")
        submitted = _submit_state(
            login_url=args.login_url,
            target_url=args.target_url,
            username=username,
            password=password,
            code=code,
        )
        attempts = 1
        while True:
            new_state = submitted["state"]
            if not new_state.get("onPassport"):
                _log(f"login succeeded at {new_state.get('url')}")
                break
            tip = str(new_state.get("tip") or "")
            if attempts >= args.max_attempts:
                raise BridgeError(f"login failed after {attempts} attempts: {tip or 'still on passport'}")
            if not new_state.get("validateVisible"):
                raise BridgeError(f"login failed: {tip or 'no captcha prompt'}")
            _log(f"login rejected ({tip or 'captcha required'}); retrying captcha")
            captcha = submitted.get("captcha")
            if not isinstance(captcha, dict):
                raise BridgeError("captcha prompt is visible but image is missing")
            code = _solve_captcha(
                args.captcha_url,
                str(captcha.get("image") or ""),
                str(captcha.get("mime") or "image/jpeg"),
                args.captcha_type,
                captcha_options,
            )
            submitted = _submit_state(
                login_url=args.login_url,
                target_url=args.target_url,
                username=username,
                password=password,
                code=code,
            )
            attempts += 1

    credentials = _collect_credentials(
        login_url=args.login_url,
        target_url=args.target_url,
        username=username,
        password=password,
        cookie_name=args.cookie_name,
        random_header=args.random_header,
    )
    updates = {
        args.cookie_env: credentials["cookie"],
        args.random_env: credentials["random_str"],
    }
    write_env_file(env_file, updates)
    return updates


def _read_hook_payload() -> dict[str, Any]:
    if sys.stdin.isatty():
        return {}
    try:
        raw = sys.stdin.read()
    except OSError:
        return {}
    raw = raw.strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", default="", help="Target .env file (overrides hook payload)")
    parser.add_argument("--login-url", default=DEFAULT_LOGIN_URL)
    parser.add_argument("--target-url", default=DEFAULT_TARGET_URL)
    parser.add_argument(
        "--captcha-url",
        default=os.environ.get("CAPTCHA_OMNI_URL") or DEFAULT_CAPTCHA_URL,
    )
    parser.add_argument("--captcha-type", default="text")
    parser.add_argument(
        "--captcha-options",
        default=json.dumps(DEFAULT_CAPTCHA_OPTIONS, separators=(",", ":")),
    )
    parser.add_argument("--username-env", default="HQEW_USERNAME")
    parser.add_argument("--password-env", default="HQEW_PASSWORD")
    parser.add_argument("--cookie-name", default=DEFAULT_COOKIE_NAME)
    parser.add_argument("--random-header", default=DEFAULT_RANDOM_HEADER)
    parser.add_argument("--cookie-env", default=DEFAULT_COOKIE_ENV)
    parser.add_argument("--random-env", default=DEFAULT_RANDOM_ENV)
    parser.add_argument("--max-attempts", type=int, default=3)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    payload = _read_hook_payload()
    env_value = (
        args.env_file
        or (payload.get("env_file") if isinstance(payload.get("env_file"), str) else "")
        or os.environ.get("WIRE2MCP_ENV_FILE", "")
    ).strip()
    if not env_value:
        print(
            "error: no env file given; pass --env-file, set WIRE2MCP_ENV_FILE, "
            "or invoke as a WIRE2MCP_AUTH_REFRESH_CMD hook",
            file=sys.stderr,
        )
        return 2
    try:
        updates = refresh_session(args, Path(env_value))
    except BridgeError as exc:
        _log(f"failed: {exc}")
        return 1
    finally:
        try:
            _run_ego(
                _js_finish(
                    args.login_url,
                    args.target_url,
                    os.environ.get(args.username_env, "").strip(),
                    os.environ.get(args.password_env, "").strip(),
                )
            )
        except BridgeError as exc:
            _log(f"cleanup warning: {exc}")
    print(json.dumps({"env": updates}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
