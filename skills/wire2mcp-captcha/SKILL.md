---
name: wire2mcp-captcha
description: "把需要登录且带图形验证码的网站接口，从抓包一路做成可回放、可自动续期的干净客户端 / MCP Server。组合 wire2mcp（HAR/.mitm 摄入、实证消融、Schema、Python/TS/curl/MCP 导出）与 captcha-omni（滑块/点选/字符/网格/旋转验证码识别）：验证码登录 → 抓取流量 → 消融去噪 → 导出与凭据隔离 → Cookie/会话头过期后自动重新登录并热加载重试。用户说抓包逆向、把网站接口接给 AI/MCP、自动处理登录验证码、wire2mcp、captcha-omni、梦幻 combo、Cookie 过期自动续期时触发。"
---

# wire2mcp × captcha-omni — 验证码登录 + 抓包逆向 → MCP 梦幻 combo

这是一条从「网站只有浏览器能用、登录还有验证码」到「脚本 / AI Agent 有干净 API 和自动续期的 MCP Tool」的完整流水线。

- **captcha-omni 管进门**：识别并辅助完成登录页的图形验证码（滑块、点选、字符、网格、旋转），拿回会话 Cookie。
- **wire2mcp 管进门之后**：把浏览器抓到的脏流量提纯成最小请求、Schema、Python/TypeScript/`curl` 代码和安全的 stdio MCP Server。
- **两者用「环境变量文件 + 刷新钩子」粘合**：`WIRE2MCP_ENV_FILE` 热加载、`WIRE2MCP_AUTH_REFRESH_CMD` 过期自动重登、`WIRE2MCP_AUTH_FAILURE_REGEX` 识破 HTTP 200 业务码失效。验证码登录桥接脚本已内置：`/Users/jimmymacmini/workspace/wire2mcp/scripts/wire2mcp_captcha_bridge.py`（华强电子网实测通过）。

> 单独识别一个验证码时用 `captcha-omni` skill；做完整抓包逆向闭环时用本 skill。浏览器交互细节（DOM 取图、humanize 轨迹）见 `captcha-omni` 与 `ego-browser` skill。

## 0. 固定路径与探活

- `wire2mcp` 仓库：`/Users/jimmymacmini/workspace/wire2mcp`（所有命令用 `uv run wire2mcp ...`）
- 验证码登录桥：`/Users/jimmymacmini/workspace/wire2mcp/scripts/wire2mcp_captcha_bridge.py`
- `captcha-omni` 服务：`http://100.92.221.7:8790`（`CAPTCHA_OMNI_URL` 可覆盖）
- 开工前确认服务和工具可用：

```bash
curl -s http://100.92.221.7:8790/v1/healthz
cd /Users/jimmymacmini/workspace/wire2mcp && uv run wire2mcp --help | head
```

注意：**不要绕过登录，不要猜账号密码，不要把 Cookie/Token 打印到对话或写进源码**。账号密码只留在浏览器或用户提供的环境变量里，凭据只进 `chmod 600` 的 `.env.local`。

## 1. 标准流程（按顺序做）

### 第 1 步：过登录门（captcha-omni + 浏览器）

1. 用 `ego-browser`（或用户已登录的浏览器）打开登录页；优先复用已保存的登录态。
2. 表单为空时，先点一下用户名输入框触发浏览器密码管理器自动填充；仍为空再用用户提供的 `USERNAME/PASSWORD` 环境变量，缺凭据就问用户。
3. 页面出现图形验证码时按 `captcha-omni` skill 处理：
   - 优先从 DOM / 网络拿**原始验证码图**（背景图 + 拼图块 / 字符图 / 网格图），不要截整窗；
   - `POST http://100.92.221.7:8790/v1/solve`：`{"type":"slider|click-order|image-grid|text|rotate|auto","image":"data:image/...;base64,...","prompt":"...","options":{...}}`；
   - 用返回的坐标 / 位移 / 文本，按 `captcha-omni/scripts/humanize.py` 的轨迹与停顿完成点击或拖拽；
   - `status=="success"` 后检查页面真实通过信号（跳离登录页、出现用户名、拿到会话 Cookie）。
4. 滑块 / 点选类站点直接按 `captcha-omni` skill 的标准题型操作；华强电子网可直接用桥接脚本一键完成（见第 4 步）。
5. 需要短信/邮箱验证码或风控人工确认时，停下来交给用户，不要反复试错把账号锁了。

### 第 2 步：抓真实流量（多样本、别用玩具接口）

**方式 A（最省事，推荐）—— Chrome DevTools 导出 HAR**

1. 登录后打开目标页面，DevTools → **Network**，勾选 **Preserve log** 和 **Disable cache**。
2. 正常操作 2–3 次：搜索不同关键词、翻页、切换筛选条件、打开详情；让同一个接口产生多个样本。
3. 右键请求列表 → **Save all as HAR with content**，保存为 `session.har`。
4. 顺带记下这个页面上 JS 里的会话级请求头（例如 `window.assignInit.headers["Random-Str"]` 这类一次登录一个值的东西）——它和 Cookie 一样需要进环境变量。

**方式 B —— 实时代理（浏览器或系统代理指向 127.0.0.1:8080）**

```bash
uv run wire2mcp capture --cert-info    # 查看并安装/信任 mitmproxy CA 证书
uv run wire2mcp capture --port 8080 --out capture.jsonl --mitm capture.mitm
# 浏览器操作完目标页面后 Ctrl+C
```

**注意**：HAR 里必须保留真实 Cookie 与自定义请求头；敏感字段随后会被 `wire2mcp` 自动抽成 `WIRE2MCP_*`。

### 第 3 步：离线 inspect，先看清接口

```bash
uv run wire2mcp inspect session.har
```

- 只读离线，绝不发请求；会过滤 JS/CSS/图片与埋点，按 `METHOD + 归一化路径` 归组。
- 检查每个接口的协议（JSON / GraphQL / SSE / Protobuf / gRPC-Web）与只读标记。
- 可选：`uv run wire2mcp tui session.har --no-live` 在终端查看参数分类、Schema 与预览。

### 第 4 步：实证消融并导出，填好凭据

```bash
# 只读接口（GET 等）
uv run wire2mcp export session.har -o /abs/path/out --runtime both

# 需要实证回放的 POST/写操作接口（确认安全或本地靶场时）
uv run wire2mcp export session.har -o /abs/path/out --runtime both --allow-mutations

# 可选：响应 JSON 太大时只给 LLM 保留关键字段
uv run wire2mcp export session.har -o /abs/path/out --runtime both --fields id,status,items[].sku
```

- 先 `ablate` / 看 TUI 更稳：它会实证判断哪些 Header/Cookie/Query 是必需的、哪些是噪音、有没有动态签名或 TLS 指纹问题。
- **慎用 `--no-live`**：离线静态兜底可能把 WAF 强依赖的 `user-agent` 或会话级 Header 当噪音删掉，导出客户端之后会 403。能联网时优先跑真实消融。
- 导出目录包含：`client.py`、`client.ts`、`commands.sh`、`mcp_server.py`、`mcp_server.ts`、`.env.example`。

创建 `/abs/path/out/.env.local`（权限 `0600`），把 `.env.example` 里的变量填成当前登录态的值。例如华强电子网：

```bash
chmod 600 /abs/path/out/.env.local
# 内容形如（值从当前浏览器会话取）：
# WIRE2MCP_HQEW_UEN=<_hqew_uen cookie>
# WIRE2MCP_RANDOM_STR=<window.assignInit.headers["Random-Str"]>
```

验证当前凭据能跑：

```bash
env -i PATH="$PATH" HOME="$HOME" WIRE2MCP_ENV_FILE=/abs/path/out/.env.local \
  python3 /abs/path/out/client.py --call <tool_name> --args '{...}'
```

> `<tool_name>` 来自 `wire2mcp inspect` 的 Tool 列（如 `post_api_replace_model_display`）。

### 第 5 步：接上「过期自动续期」钩子（组合核心）

先用过期/错误凭据确认这个站点的失效信号长什么样：

- 返回 `401` / `403` 或 3xx 跳到 `login`/`passport`：不需要额外配置。
- 返回 **HTTP 200 + 业务失败码**（如 `{"code":500,"msg":"操作失败"}`）：必须配 `WIRE2MCP_AUTH_FAILURE_REGEX`。
- 同时让 `/abs/path/out` 的客户端/ MCP Server 环境带上：

```bash
export WIRE2MCP_ENV_FILE=/abs/path/out/.env.local
export WIRE2MCP_AUTH_FAILURE_REGEX='"code"\s*:\s*500'   # 按站点实际失效响应体调整；无业务码失效可省略
export WIRE2MCP_AUTH_REFRESH_CMD="python3 /Users/jimmymacmini/workspace/wire2mcp/scripts/wire2mcp_captcha_bridge.py"
```

钩子协议（任何外部刷新脚本/CLI 都遵守）：

- 客户端从 `stdin` 传 JSON：`{"tool","status","url","location","env_file"}`；
- 脚本退出码 `0`，直接原子回写 `env_file`，或在 `stdout` 输出 `{"env":{"WIRE2MCP_...":"..."}}`；
- 客户端自动热加载最新变量并**重试请求一次**；长驻 MCP Server 无需重启。

**华强电子网桥接脚本的行为**（`wire2mcp_captcha_bridge.py`）：

1. `ego-browser` 打开 `https://passport.hqew.com/`，点用户名框触发密码管理器自动填充（空时用 `HQEW_USERNAME` / `HQEW_PASSWORD`）；
2. 遇到 4 位字符验证码时抓 `/ValidationCode` 图片，POST 到 `captcha-omni` 的 `text` 题（`{"length":4,"preset":"alnum"}`）并填入；
3. 登录成功跳转后打开 `https://s.hqew.com/LM358.html`，取新的 `_hqew_uen` 和 `Random-Str`；
4. 原子更新 `WIRE2MCP_ENV_FILE`（保留其他键和注释，权限 `0600`），stdout 输出 `{"env":{...}}`；
5. 结束时自动关闭自己的 ego-browser tab，不残留常驻进程。

**其他站点**：复制桥接脚本改常量/参数即可（`--login-url`、`--target-url`、`--cookie-name`、`--cookie-env`、`--random-header`、`--random-env`、`--captcha-type`、`--captcha-options`；页面表单选择器目前针对华强登录页，其他站点按实际 DOM 调整）。如果站点不是字符验证码而是滑块/点选/网格，把 `/v1/solve` 的 `type/options` 和浏览器交互换成 `captcha-omni` skill 对应题型。

### 第 6 步：机械 E2E 验证（必须做）

1. **制造过期**：备份 `.env.local`，把它改成过期 Cookie / 错误会话头，再跑一次导出客户端，确认得到预期的登录失效（`401`/`403`/`code=500` 等）。
2. **自动续期**：在带 `WIRE2MCP_ENV_FILE` + `WIRE2MCP_AUTH_FAILURE_REGEX` + `WIRE2MCP_AUTH_REFRESH_CMD` 的**干净环境**里跑：
   - `python3 /abs/path/out/client.py --call <tool> --args '{...}'`
   - `node /abs/path/out/client.ts --call <tool> --args '{...}'`
   - MCP：`python3 /abs/path/out/mcp_server.py` 发 `initialize` → `tools/call`
   预期：钩子自动跑完 → `.env.local` 热更新 → 重试成功（如 `code=200` 且返回真实业务数据）。
3. **凭据零泄漏**：`grep -R` 当前 Cookie/Token 明文，确认 `out/` 源码与 MCP `tools/list` Schema 中没有；`.env.local` 权限 `0600` 且不提交 Git。
4. **回放等价（可选但推荐）**：
   ```bash
   uv run wire2mcp verify session.har /abs/path/out --allow-mutations
   ```
5. **收尾**：删除测试临时文件（含 Cookie 的 `.env.local` 备份）、关闭本会话创建的浏览器 tab；需要用户继续用的页面另行说明。

## 2. 已实测配方：华强电子网（2026-12-25）

- 入口：`https://s.hqew.com/LM358.html`，未登录 302 到 `passport.hqew.com`；登录表单 `#J_loginName` / `#J_loginPsw` / `#J_btnLogin`，隐私框 `#J_checkpripolicy_account`。
- 关键接口：`POST https://s.hqew.com/api/replaceModelDisplay`，body `{"model":"STM32F103C8T6"}`，成功返回 `{"msg":"操作成功","code":200,"data":{"list":[...]}}`（实测 6 条替代料）；会话失效返回 HTTP 200 `{"msg":"操作失败","code":500}`。
- 必需凭据：
  - Cookie `_hqew_uen` → `WIRE2MCP_HQEW_UEN`
  - Header `Random-Str`（值在页面 `window.assignInit.headers["Random-Str"]`）→ `WIRE2MCP_RANDOM_STR`
  - 固定浏览器 `user-agent` + `content-type: application/json;charset=UTF-8`（由消融保留，不是环境变量）
- 实测坑：
  - `--no-live` 导出会丢 `user-agent`，请求变 403；要用真实消融（`--allow-mutations`）。
  - 只换 `_hqew_uen` 不换 `Random-Str` 也会 200 + `code:500`，桥接脚本必须同时刷新两者。
  - 强制模拟验证码分支：在 `passport.hqew.com` 执行 `document.cookie="LoginCount=4; path=/"` 后刷新，会出现 4 位字符验证码（`/ValidationCode`，JPEG，124×30）；`captcha-omni` `text` 可识别。桥接脚本已实测识别并登录成功。
  - 实测结果：Python 客户端、TypeScript 客户端、Python MCP Server 均在 stale 后自动触发桥接、识别验证码、更新 `.env.local`、重试返回 `code=200` 与 6 条替代料。

## 3. 常见问题速查

| 现象 | 处理 |
| --- | --- |
| 导出客户端请求返回 `403 Forbidden` | 少了站点必需的浏览器头/会话头；跑 live 消融（`--allow-mutations`），检查生成代码里的 `_headers`，把会话头接进环境变量 |
| 会话过期但客户端不触发刷新 | 站点用 HTTP 200 + 业务码；探测响应体并设置 `WIRE2MCP_AUTH_FAILURE_REGEX`，用错误凭据复现确认 |
| 登录页账号/密码为空 | `ego-browser` 里先 `click("#J_loginName")` 触发自动填充；仍空就设置 `HQEW_USERNAME` / `HQEW_PASSWORD` 或问用户 |
| 验证码识别失败 | 先 `curl /v1/healthz`；确认传的是原始验证码图而非整窗截图；字符题按长度/preset 传参；刷新换一张图最多重试 3 次 |
| 刷新后仍然失效 | 检查是否还有其它会话级 Header/CSRF Token 需要一起刷新；桥接脚本需要同时写回所有对应 `WIRE2MCP_*` 变量 |
| 桥接脚本残留浏览器窗口 | 每个分支结束都会调用 `task.finish({keep:[]})`；若中途异常，用 `ego-browser` 关闭 `wire2mcp-auth-bridge` 空间后重跑 |
| 需要浏览器操作但不想手动点 | 按 `ego-browser` skill 操作；验证码坐标点击/拖拽用 `captcha-omni` skill 的 `humanize.py` 轨迹与停顿 |

## 4. 边界（不夸大）

- 只处理**可见图形验证码**；短信/邮箱/2FA 仍需用户介入。
- 不能自动破解 JS 混淆的请求签名（`timestamp + HMAC` 等）：那是 `WIRE2MCP_SIGNER_CMD` / `SignerHook` 的职责；两者可同时存在（签名负责每请求防重放，验证码桥负责登录会话续期）。
- 纯服务端 HTML 表格仍需额外解析器；本 combo 直接产出的是 JSON/GraphQL/SSE/Protobuf/gRPC-Web 接口。
- Cookie/Token 天然会过期；桥接脚本解决的是「有图形验证码时自动重登并热更新」，如果对方强制短信验证码、风险控制流或账号掉线，仍要人配合一次。
