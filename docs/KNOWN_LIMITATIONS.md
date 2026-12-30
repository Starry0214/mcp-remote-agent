# 已知限制与未实测项（KNOWN_LIMITATIONS.md）

更新时间：2026-12-28（实际部署验收后）

1. **个人自用采用未签名构建**：windows-agent-x64/McpAgent.App.exe（SHA-256 A079070F32202CAF78B6E30E4CC8AC295904CEEAD489F5BFE09962BFC9FF718F）为未签名目录版，需 .NET 8 Desktop Runtime。个人本机使用已可运行；要对外分发时再购买 OV/EV 代码签名证书并运行 windows/scripts/sign-windows.ps1。SmartScreen 未验证。
2. **Windows GUI 已做首轮实机验收，但未逐项覆盖**：已验证实际启动、配对、DPAPI 凭证、已连接状态、TLS 信息、RTT/心跳、网络页速率与统计、任务页任务行与 STDOUT、后台任务取消。尚未逐项覆盖 6 个分页全部控件、托盘菜单交互、暂停/恢复、危险命令确认弹窗、重启后自恢复、24 小时稳定性；这些仍需实机确认。
3. **远程网关已部署并通过基础回归**：/opt/mcp-gateway，systemd mcp-gateway.service active，仅监听 127.0.0.1:18085；公网 /agent-mcp/healthz 200；既有 /dsh/、/app-auth/、/dsh-mcp/ 与旧 410 路由回归通过。回滚入口：bash server/deploy/uninstall-gateway.sh --nginx-conf /etc/nginx/sites-enabled/your-gateway.example.com.conf；nginx 备份见部署记录。
4. **Gemini Web 连接器使用独立主机入口并需浏览器完成一次授权**：Gemini 按 host 去重，`your-gateway.example.com` 已被 `dsh-mcp` 占用；请在 Gemini 添加 `https://your-mcp.example.com/mcp`（cloud 原 Cloudreve 站点仅新增 `/agent-mcp/` 路径）。网关已支持按 Host 生成 OAuth 元数据并完成公网全流程冒烟（发现、DCR、审批页、PKCE、MCP initialize、8 工具、刷新、撤销），仍需在 Gemini 界面完成一次浏览器授权并输入审批口令。
5. **OAuth 审批口令与令牌管理**：审批口令保存在 107 的 `/var/lib/mcp-gateway/oauth-approval-password.txt`（0600，仅 `mcp-gateway` 可读；本机 secrets 目录有受限副本）；修改该文件即轮换口令，无需重启。OAuth 客户端/令牌持久化在网关 SQLite，重启不掉线；当前暂无独立的 OAuth 客户端管理 CLI/UI，需通过 SQLite 查看或吊销。
6. **设备吊销的旧 WSS 连接非毫秒级**：吊销会立即阻断后续重连和请求；内存中的旧长连接在下一次心跳或网关重启时断开。
7. **范围外功能**：远程桌面、键鼠注入、摄像头/麦克风、屏幕采集、键盘记录、浏览器 Cookie/密码读取、管理员/SYSTEM 运行、多租户、macOS/Linux 桌面端、自动更新均未实现。
