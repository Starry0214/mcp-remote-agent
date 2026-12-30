# Gemini Web 接入指南（GEMINI_WEB_CONNECTOR.md）

## 1. 接入端点与鉴权信息

- **MCP Streamable HTTP 端点（Gemini 添加用）**：`https://your-mcp.example.com/mcp`
  - 原 `https://your-gateway.example.com/agent-mcp/mcp` 仍可用于静态 Bearer；但 Gemini 的自定义 MCP 按 host 去重，`your-gateway.example.com` 已被 `dsh-mcp` 占用，在该 host 下加 `/agent-mcp/mcp` 会被判为“已关联此 MCP 服务器”。
- **支持协议版本**：`2025-03-26`、`2025-06-18`（支持 JSON 与 SSE 响应）
- **OAuth 2.1**（Gemini 个人版自定义 MCP 连接器首选，主入口）：
  - 受保护资源元数据：`https://your-mcp.example.com/.well-known/oauth-protected-resource/mcp`
  - 授权服务器 issuer：`https://your-mcp.example.com`
  - 授权服务器元数据：`https://your-mcp.example.com/.well-known/oauth-authorization-server`
  - 支持动态客户端注册（DCR）、授权码 + PKCE（S256）、刷新令牌与撤销；详见 `docs/OAUTH_2_1.md`。
- **静态 Bearer**（适用于支持自定义请求头的 MCP 客户端/脚本）：`Authorization: Bearer <client_token>`，令牌由 网关服务器上 `cli.py create-client` 生成。

## 2. Gemini Web 自定义 MCP 连接器（OAuth 2.1，推荐）

1. 在 Gemini Web 的设置中进入“已连接的应用/自定义 MCP 连接器”，选择添加自定义应用/连接到 MCP 服务器。
2. **MCP 服务器网址**：`https://your-mcp.example.com/mcp`；传输方式为 Streamable HTTP。
3. “其他设置”里的“OAuth 客户端 ID / 客户端密钥”留空；Gemini 会读取 OAuth 元数据并自动动态注册。
4. Gemini 打开浏览器到网关的“授权 McpAgent 访问”页面后，核对应用与回调地址，输入审批口令并点击“批准授权”。
   - 审批口令：网关服务器上 `/var/lib/mcp-gateway/oauth-approval-password.txt`（仅 root / `mcp-gateway` 可读）；本机受限副本：`<your-local-secrets-dir>\oauth_approval_password.txt`。
5. 授权完成跳回 Gemini 后，连接器应显示已连接，并列出 8 个工具：`run_command`、`job_status`、`job_output`、`job_cancel`、`list_dir`、`read_file`、`write_file`、`apply_patch`。

> 若界面出现红色“已关联此 MCP 服务器。”：Gemini 按 host 去重，`your-gateway.example.com` 已被 `dsh-mcp` 占用，因此同一 host 换路径仍会被拒。请改用独立 host 入口 `https://your-mcp.example.com/mcp`；`your-mcp.example.com` 的原有 Cloudreve 服务不受影响（仅新增 `/agent-mcp/` 与 OAuth 发现路径）。

## 3. 方式二：支持静态 Bearer 的客户端

若客户端支持自定义请求头（非 OAuth），可配置：
- URL：`https://your-gateway.example.com/agent-mcp/mcp`
- 传输：Streamable HTTP
- 请求头：`Authorization: Bearer <client_token>`（令牌文件：`<your-local-secrets-dir>\client_token.txt`，勿外传）。

## 4. 可选客户端桥（`gemini-web-bridge/`）

如果某个客户端仅支持本地 `stdio` MCP 或需要从云端 VM 独立冒烟验证，可使用包内零依赖脚本 `gemini-web-bridge/mcp_bridge_client.py`：

```bash
export MCP_ENDPOINT="https://your-gateway.example.com/agent-mcp/mcp"
export MCP_TOKEN="mcp_cli_your_token_here"

# 1. 端到端冒烟验证（initialize + tools/list）
python3 gemini-web-bridge/mcp_bridge_client.py --smoke

# 2. 作为 stdio -> Streamable HTTP 桥接代理运行
python3 gemini-web-bridge/mcp_bridge_client.py --stdio
```

## 5. 端到端验收示例提示词

连接成功后，可在 Gemini Web 中按顺序执行以下验证：

1. **工具发现**：“列出当前 Windows 工作区可用的 MCP 工具。”
   - 预期：返回 8 个工具名称与用途。
2. **写入并读回**：“使用 `write_file` 在工作区创建 `mcp_smoke.txt`，内容为 `hello v1`，再用 `read_file` 读回确认。”
3. **补丁修改**：“使用 `apply_patch` 将 `mcp_smoke.txt` 中的 `hello v1` 改为 `hello v2`。”
4. **命令执行**：“使用 `run_command` 执行 `git status` 或 `echo OK`。”
5. **长任务与取消**：“以后台模式运行一个持续 30 秒的命令，用 `job_output` 读取首段输出，然后调用 `job_cancel` 取消并确认状态为 `cancelled`。”

## 6. 注意事项

- 如果 Gemini 页面不提供自定义远程 MCP 入口，可使用支持 Streamable HTTP Bearer 或 OAuth 的 MCP 客户端。
- OAuth 授权页和审批口令不会经过 Google；网关直接在本机 107 完成口令校验与授权码签发。
- 不要把 `client_token.txt`、`oauth_approval_password.txt` 或 `client_secret` 贴到聊天、仓库或交付 zip 中。
