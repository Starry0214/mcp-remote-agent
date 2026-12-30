# Linux 网关服务器部署指南（DEPLOY_SERVER.md）

## 1. 环境前提

- Ubuntu / Debian + `systemd` + `nginx`（既有 `your-gateway.example.com` 443 TLS 证书有效）。
- Python `3.10+`（无需安装任何第三方 pip 包）。网关实测为 Python 3.10.12。
- 网关实测 Nginx 为 1.28.0（`/usr/bin/nginx -> /usr/sbin/nginx`），vhost 配置 `/etc/nginx/sites-enabled/your-gateway.example.com.conf`；安装器需传入该路径。
- 环回端口 `18085` 未被占用（不触碰 `18080/18083/18084`）。

## 2. 安装步骤（支持 `--dry-run` 预览）

```bash
# 1. 解压交付包后进入目录，先预览变更
sudo bash server/deploy/install-gateway.sh --nginx-conf /etc/nginx/sites-enabled/your-gateway.example.com.conf --dry-run

# 2. 正式安装（自动备份 nginx 配置、插入带标记的 /agent-mcp/ 块、nginx -t 通过后 reload，失败自动回滚）
sudo bash server/deploy/install-gateway.sh --nginx-conf /etc/nginx/sites-enabled/your-gateway.example.com.conf
```

## 3. 验证与初始化凭证

```bash
# 本地健康检查（无鉴权）
curl -fsS http://127.0.0.1:18085/agent-mcp/healthz
# 公网入口检查
curl -fsS https://your-gateway.example.com/agent-mcp/healthz

# 为 Windows 桌面端生成一次性配对码（默认 10 分钟有效）
sudo -u mcp-gateway env PYTHONPATH=/opt/mcp-gateway \
  python3 -m mcp_gateway.cli --config /etc/mcp-gateway/gateway.json \
  create-pairing-code --label my-win11

# 为 Gemini Web / MCP 客户端创建 Bearer Token
sudo -u mcp-gateway env PYTHONPATH=/opt/mcp-gateway \
  python3 -m mcp_gateway.cli --config /etc/mcp-gateway/gateway.json \
  create-client --name gemini-web --days 90
```

## 4. 设备与客户端吊销

```bash
sudo -u mcp-gateway env PYTHONPATH=/opt/mcp-gateway python3 -m mcp_gateway.cli --config /etc/mcp-gateway/gateway.json list-devices
sudo -u mcp-gateway env PYTHONPATH=/opt/mcp-gateway python3 -m mcp_gateway.cli --config /etc/mcp-gateway/gateway.json list-clients
sudo -u mcp-gateway env PYTHONPATH=/opt/mcp-gateway python3 -m mcp_gateway.cli --config /etc/mcp-gateway/gateway.json revoke-device <device_id>
sudo -u mcp-gateway env PYTHONPATH=/opt/mcp-gateway python3 -m mcp_gateway.cli --config /etc/mcp-gateway/gateway.json revoke-client <client_id>
```

> 说明：吊销后，客户端下一次请求立即返回 `401`。如需立即踢下线已建立 WSS 的旧设备连接，可执行 `sudo systemctl restart mcp-gateway.service`（或通过路由层断开）。

## 5. 卸载与回滚

```bash
sudo bash server/deploy/uninstall-gateway.sh --nginx-conf /etc/nginx/sites-enabled/your-gateway.example.com.conf
```

卸载脚本仅移除 `mcp-gateway` 服务与带标记的 nginx 块，并自动备份 `/var/lib/mcp-gateway` 与 `/var/log/mcp-gateway` 到 `/tmp/`。现有 `/dsh/`、`/app-auth/`、`/dsh-mcp/` 与 `frps` 不受任何影响。
