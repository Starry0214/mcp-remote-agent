#!/usr/bin/env bash
set -euo pipefail

# Idempotent installer for mcp-gateway on Linux (107 server).
# Usage:
#   sudo bash install-gateway.sh [--nginx-conf /etc/nginx/sites-enabled/your-gateway.example.com] [--dry-run]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(cd "${SCRIPT_DIR}/../mcp-gateway" && pwd)"
INSTALL_DIR="/opt/mcp-gateway"
ETC_DIR="/etc/mcp-gateway"
DATA_DIR="/var/lib/mcp-gateway"
LOG_DIR="/var/log/mcp-gateway"
SERVICE_USER="mcp-gateway"
SERVICE_UNIT="/etc/systemd/system/mcp-gateway.service"
NGINX_CONF=""
DRY_RUN=0
MARKER_BEGIN="# >>> BEGIN mcp-gateway (/agent-mcp/) >>>"
MARKER_END="# <<< END mcp-gateway (/agent-mcp/) <<<"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --nginx-conf)
      NGINX_CONF="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      echo "Usage: sudo bash install-gateway.sh [--nginx-conf PATH] [--dry-run]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] $*"
  else
    "$@"
  fi
}

if [[ "$DRY_RUN" -eq 0 && "${EUID}" -ne 0 ]]; then
  echo "Error: Please run as root (or use --dry-run to preview)." >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required (3.10+)." >&2
  exit 1
fi

echo "==> Checking Python version..."
python3 - << 'PY'
import sys
assert sys.version_info >= (3, 10), f"Python 3.10+ required, got {sys.version}"
print(f"Python {sys.version.split()[0]} OK")
PY

if [[ "$DRY_RUN" -eq 0 ]]; then
  if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
  fi
else
  echo "[DRY-RUN] Ensure system user ${SERVICE_USER} exists"
fi

echo "==> Installing gateway files to ${INSTALL_DIR}"
run mkdir -p "$INSTALL_DIR" "$ETC_DIR" "$DATA_DIR" "$LOG_DIR"
if [[ "$DRY_RUN" -eq 0 ]]; then
  if [[ -d "${INSTALL_DIR}/mcp_gateway" ]]; then
    GW_BACKUP="${INSTALL_DIR}/mcp_gateway.bak.$(date +%Y%m%d%H%M%S)"
    echo "==> Backing up existing ${INSTALL_DIR}/mcp_gateway -> ${GW_BACKUP}"
    cp -a "${INSTALL_DIR}/mcp_gateway" "${GW_BACKUP}"
  fi
  rm -rf "${INSTALL_DIR}/mcp_gateway"
  cp -r "${SRC_DIR}/mcp_gateway" "${INSTALL_DIR}/mcp_gateway"
  cp "${SRC_DIR}/run_gateway.py" "${INSTALL_DIR}/run_gateway.py"
  chmod 755 "${INSTALL_DIR}/run_gateway.py"
  chown -R "${SERVICE_USER}:${SERVICE_USER}" "$DATA_DIR" "$LOG_DIR"
  chmod 750 "$DATA_DIR" "$LOG_DIR"
else
  echo "[DRY-RUN] Copy ${SRC_DIR} -> ${INSTALL_DIR}"
fi

if [[ ! -f "${ETC_DIR}/gateway.json" ]]; then
  echo "==> Installing default config to ${ETC_DIR}/gateway.json"
  run cp "${SCRIPT_DIR}/gateway.example.json" "${ETC_DIR}/gateway.json"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    chmod 640 "${ETC_DIR}/gateway.json"
    chown root:"${SERVICE_USER}" "${ETC_DIR}/gateway.json"
  fi
fi

if [[ ! -f "${ETC_DIR}/mcp-gateway.env" ]]; then
  run cp "${SCRIPT_DIR}/.env.example" "${ETC_DIR}/mcp-gateway.env"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    chmod 640 "${ETC_DIR}/mcp-gateway.env"
    chown root:"${SERVICE_USER}" "${ETC_DIR}/mcp-gateway.env"
  fi
fi

echo "==> Initializing SQLite store & HMAC secret key"
if [[ "$DRY_RUN" -eq 0 ]]; then
  su -s /bin/sh "$SERVICE_USER" -c "PYTHONPATH=${INSTALL_DIR} python3 -m mcp_gateway.cli --config ${ETC_DIR}/gateway.json init"
else
  echo "[DRY-RUN] python3 -m mcp_gateway.cli --config ${ETC_DIR}/gateway.json init"
fi

OAUTH_PASSWORD_FILE="${DATA_DIR}/oauth-approval-password.txt"
if [[ ! -s "$OAUTH_PASSWORD_FILE" ]]; then
  echo "==> Generating OAuth approval password at ${OAUTH_PASSWORD_FILE}"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] Generate random OAuth approval password (mode 600, owner ${SERVICE_USER})"
  else
    (umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$OAUTH_PASSWORD_FILE")
    chown "${SERVICE_USER}:${SERVICE_USER}" "$OAUTH_PASSWORD_FILE"
    chmod 600 "$OAUTH_PASSWORD_FILE"
  fi
fi

echo "==> Installing systemd unit"
run cp "${SCRIPT_DIR}/mcp-gateway.service" "$SERVICE_UNIT"
run systemctl daemon-reload
run systemctl enable mcp-gateway.service
run systemctl restart mcp-gateway.service

# Optional nginx integration (never overwrites existing files without backup)
if [[ -n "$NGINX_CONF" ]]; then
  if [[ ! -f "$NGINX_CONF" ]]; then
    echo "Error: nginx config file not found: $NGINX_CONF" >&2
    exit 1
  fi
  TIMESTAMP="$(date +%Y%m%d%H%M%S)"
  BACKUP="${NGINX_CONF}.bak.mcp-gateway.${TIMESTAMP}"
  echo "==> Backing up ${NGINX_CONF} -> ${BACKUP}"
  run cp -a "$NGINX_CONF" "$BACKUP"

  if [[ "$DRY_RUN" -eq 0 ]]; then
    python3 - "$NGINX_CONF" "${SCRIPT_DIR}/nginx-agent-mcp.conf" "$MARKER_BEGIN" "$MARKER_END" << 'PY'
import sys
from pathlib import Path

conf_path = Path(sys.argv[1])
snippet_path = Path(sys.argv[2])
begin_m = sys.argv[3]
end_m = sys.argv[4]

content = conf_path.read_text(encoding="utf-8")
snippet = snippet_path.read_text(encoding="utf-8").strip()

if begin_m in content and end_m in content:
    start = content.index(begin_m)
    end = content.index(end_m) + len(end_m)
    updated = content[:start] + snippet + content[end:]
else:
    idx = content.rfind("}")
    if idx == -1:
        raise RuntimeError("No closing '}' found in nginx server block")
    updated = content[:idx] + "\n" + snippet + "\n" + content[idx:]

conf_path.write_text(updated, encoding="utf-8")
PY
    if nginx -t; then
      systemctl reload nginx
      echo "==> Nginx config verified and reloaded."
    else
      echo "Error: nginx -t failed! Rolling back ${NGINX_CONF}" >&2
      cp -a "$BACKUP" "$NGINX_CONF"
      exit 1
    fi
  else
    echo "[DRY-RUN] Insert marked /agent-mcp/ block into ${NGINX_CONF}, run nginx -t, reload nginx"
  fi
else
  echo "==> Skipping nginx edit (pass --nginx-conf PATH to auto-insert /agent-mcp/ block)."
fi

echo ""
echo "Installation complete!"
echo "Next steps (run as root on 107):"
echo "  1. Verify local health:"
echo "     curl -fsS http://127.0.0.1:18085/agent-mcp/healthz"
echo "  2. Create a one-time pairing code for Windows McpAgent:"
echo "     su -s /bin/sh ${SERVICE_USER} -c 'PYTHONPATH=${INSTALL_DIR} python3 -m mcp_gateway.cli --config ${ETC_DIR}/gateway.json create-pairing-code --label my-win11'"
echo "  3. Create a Bearer token for Gemini Web / MCP client:"
echo "     su -s /bin/sh ${SERVICE_USER} -c 'PYTHONPATH=${INSTALL_DIR} python3 -m mcp_gateway.cli --config ${ETC_DIR}/gateway.json create-client --name gemini-web'"
echo "  4. OAuth approval password for the Gemini consent page:"
echo "     sudo cat ${OAUTH_PASSWORD_FILE}"
