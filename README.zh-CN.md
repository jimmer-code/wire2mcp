# wire2mcp

[![CI](https://github.com/jimmer-code/wire2mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/jimmer-code/wire2mcp/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

[English](README.md)

`wire2mcp` 是一款纯本地运行的抓包逆向命令行与终端 UI 仪器。它把捕获的原始 HTTP/1.1 与 HTTP/2 流量，自动提纯为最小可复现请求、结构化 Schema、干净的 Python / TypeScript / `curl` 代码以及安全的 stdio MCP Server。

## 核心架构

```mermaid
flowchart LR
    A["流量摄入 (.har, .mitm, mitmdump)"] --> B["Canonical Flow IR"]
    B --> C["噪音过滤与多样本聚类"]
    C --> D["实证消融 (QuickXplain + TLS JA3)"]
    D --> E["参数分类与多样本 Schema"]
    E --> F["导出 (Python, TypeScript, curl, MCP)"]
    F --> G["凭据泄漏扫描与隔离回放验证"]
```

- **统一无损 IR（`src/wire2mcp/ir.py`）**：保留原始字节、HTTP/2 伪头、Cookie、时序与协议解码视图，解耦上游摄入与下游导出。
- **零重依赖摄入（`src/wire2mcp/ingest/`）**：支持 HAR 1.2（按 `latin-1` 无损还原二进制请求体）、零依赖纯 Python `tnetstring` 读取 `.mitm`，以及子进程调用 `mitmdump` 实时抓包。
- **实证消融引擎（`src/wire2mcp/analysis/`）**：通过两次相同 live 回放自动发现响应易变字段（如 `trace_id`/`server_time`），先做 1 次通用浏览器噪音实证预筛，再用 `QuickXplain` 二分在 $O(K \log(N/K))$ 次探测内求得极小必需参数集。
- **TLS 指纹自动诊断**：默认用 `httpx`（HTTP/2）回放，遇到 TLS 握手拒连或 WAF 403 拦截时自动用 `curl_cffi`（`impersonate="chrome"`）复测诊断，并在导出时自动选择正确引擎。
- **无 `.proto` Protobuf 与 gRPC-Web**：内置纯 Python Wire Format 递归编解码器，保留未知字段实现比特级无损重编码，并标注类型歧义；支持 5 字节帧、`gzip` 与分段 base64 trailer。
- **双运行时 MCP 导出与安全门禁**：同时支持导出 Python（PEP 723 `uv run`）与零依赖 TypeScript（Node 24 / `tsx`）标准 MCP Server，所有凭据仅从环境变量注入，导出前自动执行全编码凭据泄漏扫描。

## 支持协议

| 协议 | 请求解码 | 响应解码 | 说明 |
| --- | --- | --- | --- |
| HTTP/1.1 & HTTP/2 JSON | 支持 | 支持 | 自动解压 `gzip`/`deflate`，多样本合并可选、可空与枚举字段 |
| Form 表单 | 支持 | 支持 | 保留字段并隔离敏感参数 |
| GraphQL POST | 支持 | 支持 | 同路径按 `operationName` 自动拆分，推断 `readOnlyHint` |
| SSE (`text/event-stream`) | 任意 HTTP 请求 | 支持 | 解析 `id`、`event`、多行 `data`、`retry` 与 JSON 帧 |
| 无 `.proto` Protobuf | 支持 | 支持 | 递归解码、歧义标注、未知字段无损保留 |
| gRPC / gRPC-Web / gRPC-Web-Text | 支持 | 支持 | 5 字节长度前缀帧、gzip、`0x80` trailer 与分段 base64 |

## 安装与快速开始

环境要求：Python 3.12+ 与 [uv](https://docs.astral.sh/uv/)；如需校验并运行导出的 TypeScript 产物，另需 Node.js 24+ 与 `tsc`。

```bash
git clone https://github.com/jimmer-code/wire2mcp.git
cd wire2mcp
uv sync --all-extras
```

### 本地浏览器工作台

```bash
uv run wire2mcp studio
uv run wire2mcp studio session.har --no-live --no-open
uv run wire2mcp studio session.mitm --base-url http://127.0.0.1:8080
```

Studio 默认监听 `127.0.0.1`，自动选择空闲端口并打印本地地址。可用 `--host` 指定回环地址，用 `--port` 指定端口。拖入 HAR 或 mitmproxy 文件，或点击 **Try demo** 加载内置示例。导入时仅做离线分析。点击 **Live replay** 会将当前接口的请求和捕获的凭据发送到 `--base-url` 指定的目标，回放写操作还需显式传入 `--allow-mutations`。

勾选接口后可预览并下载 ZIP，根目录包含客户端，`spec/` 包含接口规范，`bundle/` 包含 MCP 工程。使用附带的 MCP 配置时，以解压后的 `bundle/` 为工作目录。运行 `wire2mcp auth activate` 后，点击 **Refresh license** 即可刷新授权。

点击 **Paste cURL**，粘贴 DevTools 复制的命令即可追加到当前会话。多条命令各起一行，支持反斜杠续行。解析器只处理字面量，拒绝 Shell 展开和文件引用。点击 **Export Doctor** 可在下载前体检当前选中的接口。

```bash
uv run wire2mcp inspect requests.curl --json
uv run wire2mcp export - -o ./out < requests.curl
uv run wire2mcp doctor ./out --json
```

`.curl` 文件与标准输入（`-`）默认离线分析，传入 `--base-url` 可指定回放目标。Doctor 会检查环境变量模板、扫描凭据，并实际启动导出的服务器，通过 stdio 发送 `initialize` 和 `tools/list`，请仅对可信工程运行。缺少 Node 24 时跳过 TypeScript。检查失败或没有可实测的服务器时退出码为 1。

### 终端工作流

1. 离线查看抓包中的接口（绝不向目标发请求）：

```bash
uv run wire2mcp inspect tests/fixtures/dirty_session.mitm
```

2. 打开终端交互工作台（TUI）检视参数分类、Schema 与导出预览：

```bash
uv run wire2mcp tui tests/fixtures/dirty_session.mitm --no-live
```

3. 导出 Python、TypeScript、`curl` 与双运行时 MCP Server：

```bash
uv run wire2mcp export session.har -o ./out --runtime both
```

4. 在 AI 客户端中接入导出的 MCP Server（凭据通过 `.env.example` 对应的环境变量注入）：

```json
{
  "mcpServers": {
    "my-api": {
      "command": "uv",
      "args": ["run", "/绝对路径/out/mcp_server.py"],
      "env": {
        "WIRE2MCP_COOKIE_W2M_SESS": "你的会话凭据"
      }
    }
  }
}
```

## 动态签名钩子

当实证回放识别到防重放或动态签名保护（时间戳过期、单次 nonce、HMAC 校验失败）时，导出代码会显式标注原因并暴露代码内 `SignerHook` 与外部命令钩子：

```bash
export WIRE2MCP_SIGNER_CMD="python3 ./sign_request.py"
```

每次请求前，客户端会把包含 `method`、`url`、`headers`、`body`、`body_base64` 的 JSON 写入脚本的 `stdin`，并读取脚本 `stdout` 返回的签名后字段。

## 安全与写操作保护

- `wire2mcp inspect` 强制离线运行，不发送任何网络请求。
- `ablate`、`export --verify`、`verify` 默认跳过 `DELETE`/`PUT`/`PATCH`、变更型 `POST`、GraphQL `mutation` 与写操作 gRPC 方法的实时回放，除非显式传入 `--allow-mutations`。
- 凭据覆盖 Header、Cookie、URL Path、Query、JSON/Form Body、GraphQL 内联字面量与 Protobuf 字段，绝不写入源码或 MCP `tools/list` Schema。
- `commands.sh` 对捕获字面量做单引号防注入隔离，Query 凭据走 `curl --url-query`，JSON 凭据通过内置纯 bash 转义函数安全编码。

## 凭据热加载与过期刷新钩子

生成的 Python / TypeScript 客户端和 MCP Server 支持三个可选环境变量，方便长驻会话更新凭据：

- `WIRE2MCP_ENV_FILE`：指向 `.env` 文件（例如 `.env.local`）。每次带凭据请求前按文件修改时间（mtime）热加载最新 `WIRE2MCP_*` 变量，无需重启 MCP Server。
- `WIRE2MCP_AUTH_REFRESH_CMD`：当带凭据请求返回 `401`、`403` 或跳转到登录/passport 页面时触发一次外部刷新命令。
- `WIRE2MCP_AUTH_FAILURE_REGEX`：可选正则，用于匹配响应体。适用于 HTTP `200` 但业务体返回登录失效码（例如 `"code": 500`）的接口，命中后同样触发刷新并重试一次。

命令从 `stdin` 接收 `{"tool", "status", "url", "location", "env_file"}` JSON，可以直接回写 `WIRE2MCP_ENV_FILE`（例如对接 OAuth2 refresh、SSO CLI 或人工登录刷新），或在 `stdout` 输出 `{"env": {"WIRE2MCP_...": "..."}}`；退出码为 `0` 时客户端自动重载凭据并重试一次。

### 结合 captcha-omni 的验证码登录桥

[`scripts/wire2mcp_captcha_bridge.py`](scripts/wire2mcp_captcha_bridge.py) 是给「会话 Cookie 过期 + 登录带图形验证码」站点的参考刷新器：它驱动已有 `ego-browser` 配置打开登录页，遇到图片验证码时调用本地 `captcha-omni` HTTP 服务（`CAPTCHA_OMNI_URL`，默认 `http://100.92.221.7:8790`）识别，随后把新的会话 Cookie 与会话级 `Random-Str` 请求头原子写入 `WIRE2MCP_ENV_FILE` 并按钩子协议输出。

```bash
export WIRE2MCP_ENV_FILE="$PWD/out/.env.local"
export WIRE2MCP_AUTH_FAILURE_REGEX='"code"[[:space:]]*:[[:space:]]*500'
export WIRE2MCP_AUTH_REFRESH_CMD="python3 /绝对路径/wire2mcp/scripts/wire2mcp_captcha_bridge.py"
```

桥接脚本优先使用浏览器里保存的登录凭据；表单为空时读取 `HQEW_USERNAME` / `HQEW_PASSWORD`。`--login-url`、`--target-url`、`--cookie-name`、请求头/环境变量名与验证码选项均可配置；表单选择器针对华强电子网登录页。 完整 Agent 工作流见 [`skills/wire2mcp-captcha/SKILL.md`](skills/wire2mcp-captcha/SKILL.md)。

## 开发与测试

仓库内置 4 端口对抗性测试靶场（`tests/target_server/server.py`）与真实脏流量样本（`tests/fixtures/`）：

```bash
uv run ruff check src/wire2mcp tests/
uv run pyright src/wire2mcp
uv run pytest -v
```

## 开源协议

MIT，详见 [LICENSE](LICENSE)。
