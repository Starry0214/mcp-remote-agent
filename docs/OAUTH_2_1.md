# mcp-gateway OAuth 2.1 接入说明（参考 dsh-mcp 实现）

日期：2026-12-28

Gemini Web 的“自定义 MCP 连接器/添加自定义应用”只提供服务器 URL 与 OAuth 客户端凭据入口，不会发送静态 Bearer 头。为此网关实现了与 `dsh-mcp` 同形的 OAuth 2.1 授权服务器，静态 Bearer 继续兼容。

## 端点与发现

- MCP 资源：`https://your-gateway.example.com/agent-mcp/mcp`
- 受保护资源元数据：`https://your-gateway.example.com/.well-known/oauth-protected-resource/agent-mcp/mcp`（另兼容 `/agent-mcp/.well-known/oauth-protected-resource`）
- 授权服务器 issuer：`https://your-gateway.example.com/agent-mcp`
- 授权服务器元数据：`https://your-gateway.example.com/.well-known/oauth-authorization-server/agent-mcp`（另兼容 `/agent-mcp/.well-known/oauth-authorization-server`、`/.well-known/openid-configuration/agent-mcp`）
- 授权页：`GET/POST https://your-gateway.example.com/agent-mcp/oauth/authorize`
- 动态客户端注册：`POST https://your-gateway.example.com/agent-mcp/oauth/register`（RFC 7591）
- 令牌：`POST https://your-gateway.example.com/agent-mcp/oauth/token`
- 撤销：`POST https://your-gateway.example.com/agent-mcp/oauth/revoke`（RFC 7009）

## 流程与算法

- 授权码模式 + PKCE（强制 `S256`），支持 `client_secret_basic`、`client_secret_post` 与公共客户端 `none`。
- Gemini 会以 `client_secret_basic` 发起动态注册；网关生成 `client_id`（`mcpgw_...`）与 `client_secret`（`mcp_ocs_...`），回调地址允许 Google OAuth relay 的 HTTPS 地址。
- 访问令牌前缀 `mcp_oat_`（默认 TTL 7 天），刷新令牌前缀 `mcp_ort_`（默认 TTL 90 天，刷新时轮换，旧刷新令牌立即失效）。
- 授权码前缀 `mcp_oac_`（300 秒有效，单次使用，绑定 client/redirect_uri/PKCE challenge）。
- 令牌与密钥在 SQLite 中只存 HMAC-SHA256 哈希（密钥复用网关 `hmac.key`）；客户端、授权码、访问/刷新令牌均持久化，网关重启不掉线。
- MCP 401 响应头返回 `WWW-Authenticate: Bearer realm="mcp-gateway", resource_metadata="...", scope="mcp"`；静态 Bearer 与 OAuth 访问令牌走同一执行链路。
- 作用域仅声明 `mcp`；客户端回显 `offline_access` 等标记时兼容接受并仍签发单一 `mcp` 作用域。

## 审批口令

- 首次安装或首次部署时由 `install-gateway.sh` 自动生成 32 字符随机口令：`/var/lib/mcp-gateway/oauth-approval-password.txt`（owner `mcp-gateway`，mode 600）。
- 本机安全副本：`<your-local-secrets-dir>\oauth_approval_password.txt`（仅当前用户/管理员/SYSTEM 可读）。
- 修改该文件即可轮换口令，无需重启服务；只有从头开始一次新的 OAuth 授权时才需要输入。
- 授权页由网关直接渲染，无外部脚本/样式资源；口令不会发送给 Google。

## Gemini 使用步骤

1. 打开 Gemini 的自定义 MCP 连接器/已连接应用设置。
2. 如果 URL 已存在（提示“已关联此 MCP 服务器”），先移除旧条目或选择重新连接，确保 Gemini 重新做一次 OAuth 发现。
3. 添加 MCP 服务器：URL 填 `https://your-gateway.example.com/agent-mcp/mcp`，传输 Streamable HTTP；“OAuth 客户端 ID/密钥”留空（Gemini 会自动动态注册）。
4. 浏览器跳转到“授权 McpAgent 访问”页面后，核对应用与回调地址，输入审批口令并点击“批准授权”。
5. 返回 Gemini 后连接器应显示已连接，可列出 8 个工具。

## 日志与审计

- 每次动态注册记录 client_id、名称、认证方式与回调数量（不记录 client_secret）。
- 每次令牌签发记录 grant_type 与 client_id（不记录 token）。
- MCP 工具调用的审计 actor_id 为 `oauth:<client_id>`，client_name 为注册时的 `client_name`（如 Gemini）。


## 独立主机入口（解决 Gemini 按域名去重）

Gemini 的个人版自定义 MCP 连接器对同一 host 只允许一个 MCP 服务器；`your-gateway.example.com` 已被 `dsh-mcp` 占用，因此网关增加了按请求 `Host` 生成 OAuth 元数据的能力，并挂在已有稳定子域 `your-mcp.example.com` 的 `/agent-mcp/` 路径下：

- 资源：`https://your-mcp.example.com/mcp`
- issuer：`https://your-mcp.example.com`
- 受保护资源元数据：`https://your-mcp.example.com/.well-known/oauth-protected-resource/mcp`
- 授权服务器元数据：`https://your-mcp.example.com/.well-known/oauth-authorization-server`
- OAuth 端：`https://your-mcp.example.com/oauth/{authorize,token,register,revoke}`

启用方式：在 `mcp-gateway.env` 增加 `MCP_GATEWAY_OAUTH_EXTRA_BASES=https://your-mcp.example.com`，并将 `server/deploy/nginx-agent-mcp-alt-host.conf` 片段插入 `your-mcp.example.com` 的 Nginx server 块；原 `your-gateway.example.com/agent-mcp` 入口继续可用。

公网验证（2026-12-28 16:45）：cloud 主机发现、DCR、授权页 302、PKCE 换令牌、MCP initialize、8 工具、刷新轮换、撤销后 401 全通过；Cloudreve 原站首页 200 正常。

## 盲区与限制

- 当前无管理 UI/CLI 列出/吊销 OAuth 客户端；可在 107 的 SQLite `oauth_clients` / `oauth_access_tokens` / `oauth_refresh_tokens` 表处理，或后续增加 CLI。
- 审批口令是唯一的人机授权因子，请保存在受限文件与密码管理器中，不放入聊天、交付 zip 或公开仓库。
