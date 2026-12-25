# wire2mcp

Local traffic capture (HAR / mitmproxy / HTTP/2 / Protobuf / gRPC-Web / GraphQL / SSE) to clean Python, TypeScript, curl, OpenAPI 3.1, and MCP server generator, with MIT open-source CLI and offline-verifiable Ed25519 Pro licenses.

## 运维登记

- 登记真理源：`~/ops-hub/portfolio.yaml`（项目名 `wire2mcp-store`）
- 服务器：首尔 `tencent`
- 商城与发卡入口：`https://br.acity.me/store/wire2mcp`（Caddy `/store/wire2mcp*` 反代至 `127.0.0.1:4375`）
- 运行形态：systemd `wire2mcp-store.service`（`/opt/node24/bin/node /opt/wire2mcp-store/server.ts`），SQLite `/var/lib/wire2mcp-store/store.sqlite`，密钥 `/etc/wire2mcp-store.env`（`0600`）
- GitHub：`https://github.com/jimmer-code/wire2mcp`
