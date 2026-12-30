#!/usr/bin/env bash
set -euo pipefail

# Uninstall mcp-gateway cleanly while keeping data/logs backup.
# Usage:
#   sudo bash uninstall-gateway.sh [--nginx-conf PATH] [--dry-run]

SERVICE_UNIT="/etc/systemd/system/mcp-gateway.service"
INSTALL_DIR="/opt/mcp-gateway"
DATA_DIR="/var/lib/mcp-gateway"
LOG_DIR="/var/log/mcp-gateway"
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
  echo "Error: Please run as root (or use --dry-run)." >&2
  exit 1
fi

run systemctl disable --now mcp-gateway.service || true
run rm -f "$SERVICE_UNIT"
run systemctl daemon-reload

if [[ -n "$NGINX_CONF" && -f "$NGINX_CONF" ]]; then
  BACKUP="${NGINX_CONF}.bak.mcp-uninstall.$(date +%Y%m%d%H%M%S)"
  run cp -a "$NGINX_CONF" "$BACKUP"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    python3 - "$NGINX_CONF" "$MARKER_BEGIN" "$MARKER_END" << 'PY'
import sys
from pathlib import Path

conf_path = Path(sys.argv[1])
begin_m = sys.argv[2]
end_m = sys.argv[3]
content = conf_path.read_text(encoding="utf-8")
if begin_m in content and end_m in content:
    start = content.index(begin_m)
    end = content.index(end_m) + len(end_m)
    updated = content[:start].rstrip() + "\n" + content[end:].lstrip()
    conf_path.write_text(updated, encoding="utf-8")
    print("Removed marked mcp-gateway nginx block.")
else:
    print("No marked mcp-gateway nginx block found.")
PY
    if nginx -t; then
      systemctl reload nginx
    else
      echo "Warning: nginx -t failed after removal, restoring backup." >&2
      cp -a "$BACKUP" "$NGINX_CONF"
      exit 1
    fi
  else
    echo "[DRY-RUN] Remove marked block from ${NGINX_CONF} and reload nginx"
  fi
fi

if [[ -d "$DATA_DIR" || -d "$LOG_DIR" ]]; then
  ARCHIVE="/tmp/mcp-gateway-backup-$(date +%Y%m%d%H%M%S).tar.gz"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    tar -czf "$ARCHIVE" "$DATA_DIR" "$LOG_DIR" 2>/dev/null || true
    echo "Data/logs backed up to: ${ARCHIVE}"
  else
    echo "[DRY-RUN] Backup ${DATA_DIR} and ${LOG_DIR} to ${ARCHIVE}"
  fi
fi

run rm -rf "$INSTALL_DIR"
echo "Uninstall complete. Existing /dsh/, /app-auth/, /dsh-mcp/, and frps were not touched."
