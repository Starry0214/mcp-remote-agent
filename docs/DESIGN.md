# 系统设计与架构决策记录（DESIGN.md）

## 1. 组件边界

- **远程网关 (`server/mcp-gateway`)**：薄网关，仅监听 `127.0.0.1:18085`，由既有 Nginx 443 转发 `/agent-mcp/`。负责健康检查、配对、鉴权、设备在线状态、并发请求隔离路由、超时/离线错误返回、限流与最小化审计元数据。不保存命令正文、stdout/stderr 或文件内容。
- **Windows 桌面端 (`windows/McpAgent`)**：独立 `.NET 8 WPF` 原生桌面程序，托盘常驻、普通用户权限运行、仅主动出站 WSS 443。
- **Python 无 GUI 参考核心 (`windows/agent-core-py`)**：与 C# 核心保持同一工具规格与桥接协议，用于在无 .NET 8 SDK / 无 GUI 的 Linux 沙盒内执行完整端到端测试与联调。

## 2. 决策记录（ADR）

| 编号 | 决策 | 原因与权衡 |
|---|---|---|
| D1 | 远程网关采用 **纯 Python 3.10+ 标准库**（asyncio + 自实现 RFC 6455 WebSocket + SQLite） | 零第三方 pip 依赖、零 venv 故障风险、零供应链暴露；网关部署只需系统 python3。 |
| D2 | Windows 桌面端采用 **C# / .NET 8 WPF（非单文件自解压）** | 原生 Windows GUI、无 UPX/PyInstaller 自解压误报特征，直接调用 Windows DPAPI、Job Object 与 WinForms NotifyIcon。 |
| D3 | 令牌哈希使用 **HMAC-SHA256 + 服务端 32 字节随机密钥（0600 权限）** | 107 数据库仅存哈希与掩码前缀（`mcp_dev_xx...yyyy`），即使 DB 泄露也无法还原明文令牌。 |
| D4 | 桥接鉴权仅接受 `Authorization: Bearer <token>` 请求头 | 避免把令牌放在 URL query 参数中导致 Nginx access_log 泄露敏感信息。 |
| D5 | 同时支持 **静态 Bearer Token** 与 **OAuth 2.1 授权码 + PKCE**，参考 `dsh-mcp` 的发现/注册/审批/刷新实现 | Gemini Web 自定义 MCP 连接器只提供 URL 与 OAuth 入口；网关以 RFC 9728/8414/7591 + 审批口令页 + PKCE + 刷新轮换提供 OAuth，同时保留原有 `mcp_cli_` Bearer 供脚本和普通 MCP 客户端使用。OAuth 状态持久化在网关 SQLite，详见 `docs/OAUTH_2_1.md`。 |
| D6 | `apply_patch` 采用 **有序 exact search-and-replace `edits` 数组** | 相比自由文本 unified diff，无模糊行号漂移问题，匹配次数 ≠ 1 时严格拒绝并保持原子性。 |
| D7 | 网关端 `request_id` 与内部 `bridge_req_id` 解耦 | 防止多个并发 MCP 客户端发送相同 `id`（如 `1`）时响应串包。 |
| D8 | TLS 证书校验永不禁用 | `BridgeClient` 仅在回调中读取颁发者与到期时间用于 UI 展示，校验结果严格返回 `errors == SslPolicyErrors.None`。 |

## 3. 通信协议

- **外部 MCP 入口**：`POST /agent-mcp/mcp`（Streamable HTTP，兼容 `2025-03-26` 与 `2025-06-18`），支持 `application/json` 与 `Accept: text/event-stream`（SSE）两种响应形态；`DELETE /agent-mcp/mcp` 关闭会话。
- **配对入口**：`POST /agent-mcp/pair`，输入 `{pairing_code, device_name, agent_version, protocol_version}`，一次性换取 `{device_id, device_token, token_prefix, expires_at, ws_url}`。
- **桥接入口**：`GET /agent-mcp/bridge/ws`（WebSocket Upgrade），消息类型包括 `bridge.welcome`、`bridge.hello`、`bridge.ping`、`bridge.pong`、`bridge.status`、`bridge.rpc_request`、`bridge.rpc_result`。
- **错误码约定**：`-32000` 网关等待 PC 响应超时；`-32001` PC 连接中断；`-32002` PC 离线；`-32003` 设备已吊销；`-32004` 并发或限流超限；`-32005` PC 端已暂停；`-32010/-32011` 鉴权缺失或无效。

## 4. 独立性与零冲突保证

- 不引用、不转发、不修改 DSH、`/dsh/`、`/app-auth/`、`/dsh-mcp/` 或 `frps`。
- 环回端口固定为 `127.0.0.1:18085`，避开已占用的 `18080/18083/18084`。
