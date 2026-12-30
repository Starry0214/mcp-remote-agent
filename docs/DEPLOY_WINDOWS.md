# Windows 桌面端构建、签名与部署指南（DEPLOY_WINDOWS.md）

> **交付状态**：本修复包已在 Windows 构建环境生成未签名的目录版发布物 `dist/windows-agent-x64/`（含 `McpAgent.App.exe`，目标 `net8.0-windows`，运行时需要 .NET 8 Desktop Runtime）及归档 `dist/windows-agent-x64.zip`。发布前请在 Windows 上用用户证书执行 `windows/scripts/sign-windows.ps1` 完成 Authenticode 签名；WPF 实机逐项验收与 SmartScreen 测试仍未完成。如果要从源码重建，按下面步骤执行。

## 1. 环境准备

- Windows 11 x64
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)（仅构建机需要；安装后运行仅需 .NET 8 Desktop Runtime）
- Windows 10/11 SDK（仅签名时需要 `signtool.exe`）

## 2. 一键构建（非单文件自解压形态）

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\windows\scripts\build-windows.ps1 -Configuration Release -OutputDir .\dist\windows-agent-x64
```

脚本会先执行 `dotnet test` 运行 `McpAgent.Core.Tests` 单元测试，再发布 `win-x64` 目录版产物（`PublishSingleFile=false`，避免触发杀软自解压启发性误报）。

## 3. Authenticode 签名与验签（强烈建议）

```powershell
$env:MCP_SIGN_PFX_PATH = "C:\path\to\your-codesign.pfx"
$env:MCP_SIGN_PFX_PASSWORD = "your-pfx-password"
.\windows\scripts\sign-windows.ps1 -TargetExe .\dist\windows-agent-x64\McpAgent.App.exe
```

只验签：`.\windows\scripts\sign-windows.ps1 -TargetExe ... -VerifyOnly`。脚本中绝不硬编码证书或密码。

## 4. 普通用户安装与卸载

```powershell
# 安装到 %LOCALAPPDATA%\Programs\McpAgent，无需管理员权限、不修改 Defender 或防火墙
.\windows\deploy\install-windows.ps1 -SourceDir .\dist\windows-agent-x64

# 可选：同时启用登录可见的开机自启（HKCU\...\Run）
.\windows\deploy\install-windows.ps1 -SourceDir .\dist\windows-agent-x64 -AutoStart

# 卸载（默认保留脱敏审计日志与备份）
.\windows\deploy\uninstall-windows.ps1
```

## 5. 首次配对

1. 启动桌面端 `McpAgent 控制台`。
2. 切换到“**会话与凭证**”分页。
3. 输入 网关服务器上生成的 12 位一次性配对码（格式 `XXXX-XXXX-XXXX`），点击“**执行配对**”。
4. 配对成功后凭证经 **Windows DPAPI (CurrentUser)** 加密保存于 `%LOCALAPPDATA%\McpAgent\device.cred.dpapi`，程序自动通过 WSS 443 连接 `wss://your-gateway.example.com/agent-mcp/bridge/ws`。
