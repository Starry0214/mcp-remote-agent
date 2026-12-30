# 低误报设计依据与验证说明（FALSE_POSITIVE_NOTES.md）

本工具定位为透明的远程开发辅助桌面程序，而非隐藏远程控制软件。所有设计决策均以降低 Windows Defender、SmartScreen 与企业网关误报为硬性约束。

## 1. 可执行文件与安装约束

- **原生 GUI 架构**：选用 `.NET 8 WPF`（目录版框架依赖发布，`PublishSingleFile=false`、`PublishReadyToRun=false`），**不使用** PyInstaller 单文件自解压、UPX、加壳、混淆、内存/反射加载或 DLL 注入。
- **完整 PE 元数据**：固定产品名 `McpAgent 远程 MCP 桌面端`、发布者 `Starry0214`、版本 `1.0.0` 与版权信息。
- **Authenticode 签名**：提供参数化脚本 `windows/scripts/sign-windows.ps1`（SHA-256 + DigiCert 时间戳），不硬编码证书或密码。**当前交付包未签名**（沙盒无用户代码签名证书），不得宣称已通过 SmartScreen。
- **普通用户安装**：安装于 `%LOCALAPPDATA%\Programs\McpAgent`，不申请管理员/SYSTEM 权限，不创建隐藏计划任务或隐藏 VBS；开机自启采用用户可见的 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`。
- **零防护篡改**：绝不关闭或修改 Windows Defender、AMSI、Windows 防火墙，也不把“添加排除目录”作为部署前提。

## 2. 命令执行与行为透明

- 所有子进程仅通过 `ProcessStartInfo.ArgumentList` 参数数组启动（`CreateNoWindow=true`、`UseShellExecute=false`），**绝不**使用 `powershell -EncodedCommand`、`iex` 或下载执行模式。
- 高危命令（格式化、删除系统目录、关机/重启、注册表修改、提权、Defender 篡改、`-EncodedCommand`、`iex` 等）在默认 `WorkspaceAuto` 档位下被拦截或弹出桌面确认框。
- 所有请求、被拦截调用与任务状态在桌面 UI 与脱敏审计日志中完全可见，用户随时可一键“暂停接收任务”或“取消任务”。
- 不内置反向 Shell、键盘记录、屏幕采集、摄像头/麦克风、浏览器 Cookie/密码读取。

## 3. 网络透明性与企业 TLS 审计

- PC 仅主动出站连接 `https://your-gateway.example.com` 的 **443 端口**（HTTPS/WSS），使用系统公信 CA 校验，不连接其他远端，不使用 raw TCP、自定义端口、Tor 或 DNS 隧道。
- 心跳频率温和（默认 20 秒），断线采用指数退避 + 抖动（1s → 60s），避免高频信标特征。
- 若企业网络开启 TLS 审计，代理可见内容为**标准 MCP JSON-RPC 请求**，本设计不做任何隐写或隐蔽通道。

## 4. Windows 实机验证清单

在 Windows 11 实机签名发布后，需由用户执行：
1. `.\windows\scripts\sign-windows.ps1 -TargetExe <exe> -VerifyOnly` 确认签名链有效。
2. Windows Defender 快速与全盘扫描（不加任何排除目录），确认零告警。
3. 在新环境双击安装与启动，验证 SmartScreen 提示符合预期。
4. 运行 24 小时连接观察，检查内存稳定性与审计日志轮转。
