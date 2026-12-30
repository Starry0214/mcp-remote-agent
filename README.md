# Mcp Remote Agent（mcp-gateway + McpAgent Windows 桌面端）

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

一个自托管的远程 MCP（Model Context Protocol）系统，让 Gemini Web 或任意标准 MCP Streamable HTTP 客户端通过你的 Linux 网关服务器（仅 443 HTTPS/WSS 中转）安全访问 Windows 11 x64 桌面端工作区。

## 核心特性

- **双模鉴权**：支持 **OAuth 2.1**（动态客户端注册 DCR、授权码 + PKCE、审批口令页、刷新/撤销）和静态 **Bearer Token**，详情见 [docs/OAUTH_2_1.md](docs/OAUTH_2_1.md)。
- **多租户隔离（Multi-Owner）**：支持按 owner 隔离设备、客户端、配对码与 OAuth 会话，离线设备不跨账号回退。
- **零依赖网关**：`server/mcp-gateway` 使用纯 Python 3.10+ 标准库（asyncio + RFC 6455 WebSocket + SQLite），无第三方 pip 依赖。
- **Windows 桌面端（.NET 8 WPF）**：
  - 支持托盘常驻、深色模式、实时任务列表与耗时监控、文件传输视图；
  - 支持四种权限档位：`ReadOnly`、`WorkspaceAuto`、`ConfirmEvery`、`FullAccess`；
  - 内置便携 Git Bash（`shell:"bash"`），针对 PowerShell / cmd / Git Bash 做了 UTF-8 中文编码兼容；
  - 使用 Windows Job Object 级联终止进程树、DPAPI 加密存储设备凭据、脱敏轮转审计日志；
  - 支持可选 Filebox 直传/直下载（文件字节不经过 MCP 或模型上下文）。

## 架构概览

```text
Gemini Web / MCP 客户端
  │ HTTPS 443 · MCP Streamable HTTP (2025-03-26 / 2025-06-18) · OAuth 2.1 / Bearer
  ▼
https://your-gateway.example.com/agent-mcp/mcp
  │ Nginx :443 反向代理
  ▼
127.0.0.1:18085  mcp-gateway (纯 Python 3.10+ 标准库)
  ▲ WSS 443（PC 主动出站 /agent-mcp/bridge/ws）
  │
Windows McpAgent 桌面端 (.NET 8 WPF 托盘 + 状态控制台)
  ├─ MCP 工具执行器 + 工作区守卫（支持 ReadOnly / WorkspaceAuto / ConfirmEvery / FullAccess）
  ├─ 内置便携 Git Bash + UTF-8 兼容层
  ├─ Windows Job Object 进程树取消
  └─ DPAPI 凭据存储 + 脱敏轮转审计日志
```

## 快速开始

预编译包可在 [GitHub Releases](https://github.com/Starry0214/mcp-remote-agent/releases) 下载（含 `windows-agent-x64.zip`、`mcp-gateway-server.zip` 与 `SHA256SUMS`）。

### 1. 在 Linux 服务器部署网关

参阅 [docs/DEPLOY_SERVER.md](docs/DEPLOY_SERVER.md)：

```bash
sudo bash server/deploy/install-gateway.sh --dry-run
sudo bash server/deploy/install-gateway.sh --nginx-conf /etc/nginx/sites-enabled/your-gateway.example.com.conf
curl -fsS http://127.0.0.1:18085/agent-mcp/healthz
```

### 2. 创建配对码与客户端令牌

在网关服务器上使用 CLI 创建一次性配对码（供 Windows 桌面端配对）和 Bearer Token（或直接配置 OAuth 2.1 接入 Gemini Web）。

### 3. 安装 Windows 桌面端

解压 `windows-agent-x64.zip` 后，执行：

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\deploy\install-windows.ps1 -SourceDir .\dist\windows-agent-x64
```

如需自行构建，运行 `windows/scripts/build-windows.ps1`（可选先用 `windows/scripts/sign-windows.ps1` 进行 Authenticode 签名），详见 [docs/DEPLOY_WINDOWS.md](docs/DEPLOY_WINDOWS.md)。

启动桌面端后，在设置中填入你的网关公网地址（`PublicEndpoint`，如 `https://your-gateway.example.com`），如需文件直传功能再填入你的 Filebox 服务地址（`FileboxBaseUrl`）。

### 4. 连接 Gemini Web / MCP 客户端

参阅 [docs/GEMINI_WEB_CONNECTOR.md](docs/GEMINI_WEB_CONNECTOR.md) 与可选客户端桥脚本 `gemini-web-bridge/mcp_bridge_client.py`。

## 目录索引

- `docs/`：设计说明、工具 Schema、服务端与 Windows 部署指南、OAuth 2.1 与 Gemini Web 接入文档。
- `server/`：`mcp-gateway` 纯标准库源码、systemd/nginx 部署脚本与测试。
- `windows/McpAgent/`：.NET 8 WPF 桌面端与 `McpAgent.Core` 类库源码及 xUnit 单元测试。
- `windows/agent-core-py/`：无 GUI 的等价 Python 核心与联调代理。
- `windows/deploy/` & `windows/scripts/`：普通用户安装/卸载脚本、构建、便携 Git Bash 打包与签名脚本。
- `gemini-web-bridge/`：可选标准库 Streamable HTTP MCP 冒烟测试与 stdio 桥接脚本。
- `preview/`：桌面端界面静态预览页。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
