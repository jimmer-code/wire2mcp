# wire2mcp

[![CI](https://github.com/jimmer-code/wire2mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/jimmer-code/wire2mcp/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

[简体中文](README.zh-CN.md)

`wire2mcp` is a local command-line and terminal-UI instrument that turns captured HTTP traffic into minimal, verified Python clients, TypeScript clients, `curl` scripts, and stdio MCP servers.

Browser and mobile traffic is noisy. A single API call carries dozens of browser headers, tracking cookies, volatile response fields, binary Protobuf payloads, TLS fingerprint checks, or anti-replay signatures. `wire2mcp` runs empirical replay ablation to strip noise down to the exact required inputs, infers schemas across multiple samples, isolates credentials into environment variables, and verifies exported artifacts in clean subprocesses.

## Architecture

```mermaid
flowchart LR
    A["Capture (.har, .mitm, mitmdump)"] --> B["Canonical Flow IR"]
    B --> C["Noise Filter & Clustering"]
    C --> D["Empirical Ablation (QuickXplain + TLS JA3)"]
    D --> E["Param Classification & Multi-Sample Schema"]
    E --> F["Exporters (Python, TypeScript, curl, MCP)"]
    F --> G["Secret Leak Scan & Isolated Replay Verifier"]
```

- **Canonical Flow IR (`src/wire2mcp/ir.py`)**: Lossless immutable models holding raw request and response bytes, HTTP/2 pseudo-headers, cookies, decoded protocol payloads, and timing metadata.
- **Zero-dependency ingestion (`src/wire2mcp/ingest/`)**: Reads HAR 1.2 (preserving binary request payloads via `latin-1`), reads `.mitm` files directly through a pure-Python `tnetstring` parser without importing `mitmproxy`, and launches `mitmdump` as an external subprocess for live capture.
- **Protocol codecs (`src/wire2mcp/codecs/`)**: Decodes JSON, URL-encoded forms, GraphQL operations, Server-Sent Events (SSE), schema-less Protobuf wire format, and 5-byte length-prefixed gRPC / gRPC-Web / gRPC-Web-Text frames.
- **Empirical ablation (`src/wire2mcp/analysis/`)**: Discovers volatile response fields by comparing two live replays, drops universal browser noise in a single verified probe, and runs `QuickXplain` recursive bisection to find the minimal sufficient header, cookie, and query set in $O(K \log(N/K))$ probes.
- **Dual-stage TLS diagnosis**: Replays with `httpx` over HTTP/2 first, then probes once with `curl_cffi` (`impersonate="chrome"`) on TLS alerts or WAF 403 mismatches to flag JA3-protected endpoints and select the right client engine automatically.
- **Export and verification (`src/wire2mcp/export/`, `src/wire2mcp/verify.py`)**: Generates PEP 723 Python modules, zero-dependency strict TypeScript modules for Node 24, shell-injection-safe `commands.sh` scripts, and Python or TypeScript stdio MCP servers.

## Supported protocols

| Protocol | Request decoding | Response decoding | Notes |
| --- | --- | --- | --- |
| HTTP/1.1 & HTTP/2 JSON | Yes | Yes | Handles `gzip` and `deflate`, multi-sample optional, nullable, and enum schema merging |
| Form (`application/x-www-form-urlencoded`) | Yes | Yes | Preserves field lists and classifies sensitive fields into env vars |
| GraphQL POST | Yes | Yes | Splits distinct operations on the same URL by `operationName` and infers `readOnlyHint` |
| SSE (`text/event-stream`) | Any HTTP request | Yes | Parses `id`, `event`, multi-line `data`, `retry`, and JSON event payloads |
| Protobuf-over-HTTP (no `.proto`) | Yes | Yes | Lossless recursive wire codec with ambiguity notes and bit-exact unknown-field preservation |
| gRPC / gRPC-Web / gRPC-Web-Text | Yes | Yes | Handles 5-byte framing, gzip compression, trailer frames (`0x80`), and segmented base64 |

## Requirements

- Python 3.12 or newer and [uv](https://docs.astral.sh/uv/)
- Optional: Node.js 24 or newer and `tsc` to type-check and run exported TypeScript clients and MCP servers without `npm install`
- Optional: `mitmdump` on `PATH` only when running live proxy capture (`wire2mcp capture`)

## Installation

Clone the repository and sync the environment with `uv`:

```bash
git clone https://github.com/jimmer-code/wire2mcp.git
cd wire2mcp
uv sync --all-extras
```

## Quickstart

Inspect the bundled adversarial `.mitm` fixture offline (zero network requests):

```bash
uv run wire2mcp inspect tests/fixtures/dirty_session.mitm
```

Open Studio in your browser. Drop a HAR or mitmproxy file onto the page or choose **Try demo** to use the bundled sample.

```bash
uv run wire2mcp studio
uv run wire2mcp studio session.har --no-live --no-open
uv run wire2mcp studio session.mitm --base-url http://127.0.0.1:8080
```

Studio prints its loopback URL and starts with offline analysis. **Live replay** sends the selected request, including captured credentials, to the origin supplied with `--base-url`. Writes require `--allow-mutations`. Select endpoints to preview and download a ZIP containing clients, a `spec/` directory, and an MCP project in `bundle/`. Run the included MCP configuration from the extracted `bundle/` directory. After `wire2mcp auth activate`, click **Refresh license** to unlock Pro in the running session.

Choose **Paste cURL** to append DevTools requests to the session. Paste one or more shell-style commands, starting each on a new line. Studio parses literal arguments locally and rejects shell expansion and file inputs. **Export Doctor** checks the current selection before download.

```bash
uv run wire2mcp inspect requests.curl --json
uv run wire2mcp export - -o ./out < requests.curl
uv run wire2mcp doctor ./out --json
```

A `.curl` file or standard input (`-`) defaults to offline analysis unless you specify `--base-url`. Run Doctor on trusted exports only. It checks the environment template, scans for secrets and starts the generated servers to exchange `initialize` and `tools/list` over stdio. It skips TypeScript when Node 24 is unavailable and exits with status 1 if any check fails or no server can be tested.

Open the interactive terminal UI (TUI) to browse endpoints, parameter classifications, schemas, and generated code:

```bash
uv run wire2mcp tui tests/fixtures/dirty_session.mitm --no-live
```

Export Python, TypeScript, `curl`, and both MCP server runtimes from a HAR or `.mitm` capture:

```bash
uv run wire2mcp export session.har -o ./out --runtime both
```

Exported files in `./out`:

- `client.py`: Standalone PEP 723 Python client (`uv run ./out/client.py --call <tool> --args '{}'`)
- `client.ts`: Zero-dependency strict TypeScript client (`node ./out/client.ts --call <tool> --args '{}'`)
- `commands.sh`: Reproducible `curl` script with `${WIRE2MCP_*}` env placeholders
- `mcp_server.py`: Standard stdio JSON-RPC 2.0 MCP server (`uv run ./out/mcp_server.py`)
- `mcp_server.ts`: Zero-dependency Node 24 stdio JSON-RPC 2.0 MCP server (`node ./out/mcp_server.ts`)
- `.env.example`: Environment variable template for isolated credentials

## CLI reference

| Command | Purpose | Key flags |
| --- | --- | --- |
| `wire2mcp inspect <file>` | Offline clustering and endpoint summary (never sends HTTP requests) | `--json` |
| `wire2mcp ablate <file>` | Empirical header, cookie, and query ablation with TLS and signature diagnosis | `--base-url`, `--insecure`, `--no-live`, `--allow-mutations`, `--json` |
| `wire2mcp export <file> -o <dir>` | Analyze and export code and MCP servers with automatic secret-leak scanning | `--runtime python\|ts\|both`, `--engine auto\|httpx\|curl_cffi`, `--fields`, `--prefix`, `--verify`, `--allow-mutations`, `--no-live`, `--insecure` |
| `wire2mcp export-spec <file> -o <dir>` | Generate OpenAPI 3.1, Postman v2.1, and executable `pytest` contract tests (**Pro**; `--preview` emits 1 endpoint free) | `--format json\|yaml\|both`, `--title`, `--preview`, `--prefix`, `--base-url`, `--no-live`, `--insecure` |
| `wire2mcp bundle <file> -o <dir>` | Build a turnkey multi-endpoint MCP Server project directory (**Pro** unlocks 3+ endpoints, `Dockerfile`, `mcp-config.json`, `openapi.json`) | `--lang python\|ts`, `--name`, `--engine auto\|httpx\|curl_cffi`, `--fields`, `--prefix`, `--base-url`, `--no-live`, `--insecure` |
| `wire2mcp auth <status\|activate\|deactivate>` | Manage offline-verifiable Ed25519 Pro license keys (`w2m_pro_...` or `W2M-...` exchange) | `--api-url`, `--json` |
| `wire2mcp verify <file> <dir>` | Run `ruff`, `pyright`, `tsc --noEmit --strict`, leak scan, and isolated live replay checks | `--base-url`, `--insecure`, `--no-live`, `--allow-mutations`, `--json` |
| `wire2mcp capture` | Print mitmproxy CA instructions or start a local `mitmdump` JSONL capture session | `--cert-info`, `--host`, `--port`, `--out`, `--mitm`, `--insecure` |
| `wire2mcp tui <file>` | Launch the Textual terminal workbench (`q` quit, `e` export, `1`/`2`/`3` tabs) | `--base-url`, `--insecure`, `--no-live`, `--allow-mutations` |
| `wire2mcp doctor <exported_dir>` | Check a trusted export offline | `--json` |
| `wire2mcp studio [file]` | Open the local browser workbench on a free port | `--host`, `--port`, `--no-open`, `--base-url`, `--no-live`, `--allow-mutations` |

## Community (MIT) vs Pro

The core `wire2mcp` CLI stays MIT-licensed and genuinely useful forever. Optional Pro licenses are verified **100% offline** via Ed25519 signatures (zero telemetry, no phone-home).

| Feature | Community (MIT Free) | Pro Indie ($39 Lifetime) | Pro Team ($99 · 5 Seats) |
| --- | --- | --- | --- |
| HAR / `.mitm` / live capture & QuickXplain ablation | Yes | Yes | Yes |
| Python, TypeScript, `curl`, and stdio MCP export | Yes | Yes | Yes |
| Secret leak gate & replay verifier | Yes | Yes | Yes |
| `wire2mcp export-spec` (OpenAPI 3.1 + Postman v2.1 + `pytest` contract tests) | 1-endpoint `--preview` | Unlimited endpoints | Unlimited endpoints |
| `wire2mcp bundle` (multi-endpoint MCP Server project) | Up to 2 endpoints | Unlimited + `Dockerfile` + `mcp-config.json` + `openapi.json` | Unlimited + `Dockerfile` + `mcp-config.json` + `openapi.json` |
| Offline Ed25519 key & CI `WIRE2MCP_LICENSE` support | - | 1 seat | 5 seats |

Get a lifetime key at [https://br.acity.me/store/wire2mcp](https://br.acity.me/store/wire2mcp):

```bash
# Activate with a signed offline token or exchange a short order code
wire2mcp auth activate w2m_pro_<payload>.<signature>
wire2mcp auth status

# Generate OpenAPI 3.1, Postman v2.1, and pytest contract tests
wire2mcp export-spec session.har -o ./spec --format both --no-live

# Build a deployable multi-endpoint MCP server project (Python or Node 24 TypeScript)
wire2mcp bundle session.har -o ./my-mcp --lang ts --name my-api-mcp --no-live
```

For CI or headless environments, pass `WIRE2MCP_LICENSE=w2m_pro_...` instead of activating a local file (`~/.config/wire2mcp/license.json`, mode `0600`).

## Connecting exported MCP servers

Fill in the credentials listed in `.env.example` inside your MCP client environment configuration. Do not commit secrets.

Python MCP server (runs via `uv run` with PEP 723 inline dependencies):

```json
{
  "mcpServers": {
    "my-api": {
      "command": "uv",
      "args": ["run", "/absolute/path/to/out/mcp_server.py"],
      "env": {
        "WIRE2MCP_COOKIE_W2M_SESS": "your-session-token"
      }
    }
  }
}
```

TypeScript MCP server (zero dependencies on Node 24):

```json
{
  "mcpServers": {
    "my-api": {
      "command": "node",
      "args": ["/absolute/path/to/out/mcp_server.ts"],
      "env": {
        "WIRE2MCP_COOKIE_W2M_SESS": "your-session-token"
      }
    }
  }
}
```

To avoid sending oversized JSON payloads to an LLM context window, restrict response fields during export:

```bash
uv run wire2mcp export session.har -o ./out --fields order_id,status,items[].sku
```

## Dynamic signature hooks

When empirical replay detects anti-replay or dynamic-signature protection (such as timestamp drift, single-use nonce rejection, or HMAC mismatch), `wire2mcp` flags the endpoint explicitly and emits both an in-code `SignerHook` slot and an external command hook via `WIRE2MCP_SIGNER_CMD`.

```bash
export WIRE2MCP_SIGNER_CMD="python3 ./sign_request.py"
```

The generated client or MCP server writes a JSON object to the hook process's `stdin`:

```json
{
  "method": "POST",
  "url": "https://api.example.com/v2/wallet/transfer",
  "headers": {"content-type": "application/json"},
  "body": "{\"to_account\":\"acct_01\",\"amount_cents\":1500}",
  "body_base64": "eyJ0b19hY2NvdW50IjoiYWNjdF8wMSIsImFtb3VudF9jZW50cyI6MTUwMH0="
}
```

The hook prints updated `headers` (and optional `url` or `body` / `body_base64`) as JSON on `stdout` before the request is sent.

## Credential hot-reload and auth-refresh hooks

Generated Python and TypeScript clients and MCP servers support three optional environment variables for long-lived sessions:

- `WIRE2MCP_ENV_FILE`: path to a `.env` file (such as `.env.local`). Before each authenticated request, the client checks the file's modification time and reloads updated `WIRE2MCP_*` variables without restarting the MCP server.
- `WIRE2MCP_AUTH_REFRESH_CMD`: external command invoked once when an authenticated request returns `401`, `403`, or a login/passport redirect (`3xx` or redirected login URL).
- `WIRE2MCP_AUTH_FAILURE_REGEX`: optional regular expression matched against the response body. Use it for APIs that signal an expired session with HTTP `200` plus a business error code (for example `"code": 500`); a match triggers the same refresh-and-retry flow.

`WIRE2MCP_AUTH_REFRESH_CMD` receives request context on `stdin`:

```json
{
  "tool": "get_order",
  "status": 401,
  "url": "https://api.example.com/v2/orders/123",
  "location": "",
  "env_file": "/path/to/.env.local"
}
```

The command can either update `WIRE2MCP_ENV_FILE` in place (for example via an OAuth2 refresh flow, SSO CLI, or interactive login) or print `{"env": {"WIRE2MCP_...": "..."}}` to `stdout`. On exit code `0`, the client reloads credentials and retries the request once.

### Captcha-assisted browser refresh (captcha-omni bridge)

[`scripts/wire2mcp_captcha_bridge.py`](scripts/wire2mcp_captcha_bridge.py) is a reference refresher for sites whose session cookie expires and whose login asks for an image validation code. It drives the logged-in `ego-browser` profile to open the login page, asks the local `captcha-omni` HTTP service (`CAPTCHA_OMNI_URL`, default `http://100.92.221.7:8790`) to read the image captcha when shown, then extracts the fresh session cookie and per-session `Random-Str` header into `WIRE2MCP_ENV_FILE` and the hook protocol output.

```bash
export WIRE2MCP_ENV_FILE="$PWD/out/.env.local"
export WIRE2MCP_AUTH_FAILURE_REGEX='"code"[[:space:]]*:[[:space:]]*500'
export WIRE2MCP_AUTH_REFRESH_CMD="python3 /absolute/path/to/wire2mcp/scripts/wire2mcp_captcha_bridge.py"
```

The bridge relies on the browser's saved credentials, or on `HQEW_USERNAME` / `HQEW_PASSWORD` when the login form is empty. `--login-url`, `--target-url`, `--cookie-name`, header/env names, and captcha options are configurable; the form selectors are specific to the HQEW login page. The end-to-end agent workflow is captured in [`skills/wire2mcp-captcha/SKILL.md`](skills/wire2mcp-captcha/SKILL.md).

## Security and safety guarantees

- **Credential isolation**: Detected credentials in headers, cookies, URL paths, query parameters, JSON/form bodies, GraphQL variables/inline literals, and Protobuf wire fields are mapped to `WIRE2MCP_*` environment variables and excluded from MCP `inputSchema` and `enum` definitions.
- **Automated leak gate**: `export_bundle` and `verify` scan every generated file and live MCP `tools/list` output for plaintext secrets, URL-encoded values, base64 strings, hex escapes, and byte arrays before completing.
- **Mutation safety**: `wire2mcp inspect` is strictly offline. `ablate`, `export --verify`, and `verify` skip live replay for mutating HTTP methods (`DELETE`, `PUT`, `PATCH`, mutating `POST`, GraphQL `mutation`, and non-read gRPC methods) unless you pass `--allow-mutations`.
- **Shell safety**: `commands.sh` single-quotes untrusted captured literals, sanitizes comment lines, URL-encodes query credentials with `curl --url-query`, and JSON-escapes body credentials via an inline pure-bash helper.

## Development and testing

The test suite includes an adversarial local target server (`tests/target_server/server.py`) with 4 listeners (HTTP/1.1, HTTPS HTTP/2, TLS JA3 HTTP 403 gate, and TLS handshake-alert gate) and real `.har` and `.mitm` fixtures (`tests/fixtures/`).

```bash
uv run ruff check src/wire2mcp tests/
uv run pyright src/wire2mcp
uv run pytest -v
```

Run the Studio browser test with Playwright and its Chromium installation available locally.

```bash
uv run --with playwright python -m pytest tests/studio_playwright.py -q
```

To regenerate the `.har` and `.mitm` fixtures through a live local `mitmdump` session:

```bash
uv run python tests/fixtures/generate_fixtures.py
```

## License

MIT. See [LICENSE](LICENSE).
