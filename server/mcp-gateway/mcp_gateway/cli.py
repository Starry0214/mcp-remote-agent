"""Local management CLI for mcp-gateway.

Used by the server administrator on 107 via SSH (never exposed publicly):
  python3 -m mcp_gateway.cli create-pairing-code --label my-win11
  python3 -m mcp_gateway.cli create-client --name gemini-web
  python3 -m mcp_gateway.cli list-devices
  python3 -m mcp_gateway.cli list-clients
  python3 -m mcp_gateway.cli revoke-device <device_id>
  python3 -m mcp_gateway.cli revoke-client <client_id>
  python3 -m mcp_gateway.cli audit-tail --limit 50
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

from .config import load_config
from .security import load_or_create_secret
from .store import GatewayStore


def _fmt_ts(ts: int | None) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-gateway-cli")
    parser.add_argument("--config", help="Path to gateway JSON config", default=None)
    parser.add_argument("--json", action="store_true", help="Output JSON")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="Initialize database and HMAC secret key")

    p_pair = sub.add_parser("create-pairing-code", help="Generate one-time pairing code")
    p_pair.add_argument("--label", default="windows-pc")
    p_pair.add_argument("--ttl", type=int, default=600, help="TTL seconds (default 600)")

    p_cli = sub.add_parser("create-client", help="Create MCP client Bearer token")
    p_cli.add_argument("--name", default="gemini-web")
    p_cli.add_argument("--scope", default="workspace-auto")
    p_cli.add_argument("--days", type=int, default=90)

    sub.add_parser("list-devices", help="List paired devices")
    sub.add_parser("list-clients", help="List MCP clients")

    p_rd = sub.add_parser("revoke-device", help="Revoke a paired device")
    p_rd.add_argument("device_id")

    p_rc = sub.add_parser("revoke-client", help="Revoke an MCP client")
    p_rc.add_argument("client_id")

    p_aud = sub.add_parser("audit-tail", help="Show recent minimized audit metadata")
    p_aud.add_argument("--limit", type=int, default=30)

    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    secret_key = load_or_create_secret(cfg.secret_key_path)
    store = GatewayStore(cfg.db_path, secret_key)

    try:
        if args.cmd == "init":
            out = {"status": "ok", "db_path": cfg.db_path, "secret_key_path": cfg.secret_key_path}
            print(json.dumps(out, ensure_ascii=False, indent=2) if args.json else f"Initialized {cfg.db_path}")
            return 0

        if args.cmd == "create-pairing-code":
            res = store.create_pairing_code(label=args.label, ttl_sec=args.ttl)
            res["public_pair_url"] = f"{cfg.public_base_url}{cfg.path_prefix}/pair"
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(f"Pairing Code : {res['pairing_code']}")
                print(f"Expires At   : {_fmt_ts(res['expires_at'])}")
                print(f"Pair URL     : {res['public_pair_url']}")
                print("Note         : One-time use only. Enter it in the Windows McpAgent UI.")
            return 0

        if args.cmd == "create-client":
            res = store.create_client(name=args.name, scope=args.scope, ttl_days=args.days)
            res["public_mcp_url"] = cfg.public_mcp_url
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(f"Client ID    : {res['client_id']}")
                print(f"Client Token : {res['client_token']}")
                print(f"Scope        : {res['scope']}")
                print(f"Expires At   : {_fmt_ts(res['expires_at'])}")
                print(f"MCP Endpoint : {res['public_mcp_url']}")
                print("Note         : Save this token securely now; the server stores ONLY its HMAC hash.")
            return 0

        if args.cmd == "list-devices":
            rows = store.list_devices()
            if args.json:
                print(json.dumps(rows, ensure_ascii=False, indent=2))
            elif not rows:
                print("(no devices)")
            else:
                for r in rows:
                    status = "REVOKED" if r["revoked_at"] else "ACTIVE"
                    print(f"{r['device_id']}  {status:7s}  {r['name']}  token={r['token_prefix']}  last_seen={_fmt_ts(r['last_seen_at'])}")
            return 0

        if args.cmd == "list-clients":
            rows = store.list_clients()
            if args.json:
                print(json.dumps(rows, ensure_ascii=False, indent=2))
            elif not rows:
                print("(no clients)")
            else:
                for r in rows:
                    status = "REVOKED" if r["revoked_at"] else "ACTIVE"
                    print(f"{r['client_id']}  {status:7s}  {r['name']}  scope={r['scope']}  token={r['token_prefix']}  last_seen={_fmt_ts(r['last_seen_at'])}")
            return 0

        if args.cmd == "revoke-device":
            ok = store.revoke_device(args.device_id)
            print("Revoked" if ok else "Not found or already revoked")
            return 0 if ok else 1

        if args.cmd == "revoke-client":
            ok = store.revoke_client(args.client_id)
            print("Revoked" if ok else "Not found or already revoked")
            return 0 if ok else 1

        if args.cmd == "audit-tail":
            rows = store.tail_audit(limit=args.limit)
            if args.json:
                print(json.dumps(rows, ensure_ascii=False, indent=2))
            else:
                for r in rows:
                    print(
                        f"{_fmt_ts(r['ts'])} [{r['level']}] {r['category']} "
                        f"actor={r['actor_type']}:{r['actor_id']} method={r['method']} "
                        f"tool={r['tool_name']} status={r['status']} {r['duration_ms']}ms {r['detail_summary']}"
                    )
            return 0
    finally:
        store.close()
    return 1


if __name__ == "__main__":
    sys.exit(main())
