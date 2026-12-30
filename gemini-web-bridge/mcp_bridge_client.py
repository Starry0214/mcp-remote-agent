#!/usr/bin/env python3
"""Optional stdlib-only MCP Streamable HTTP client / stdio bridge.

Usage:
  1. Smoke-test remote MCP endpoint:
     export MCP_ENDPOINT="https://your-gateway.example.com/agent-mcp/mcp"
     export MCP_TOKEN="mcp_cli_..."
     python3 mcp_bridge_client.py --smoke

  2. Run as stdio MCP proxy (for clients that prefer stdio over Streamable HTTP):
     python3 mcp_bridge_client.py --stdio
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request


def post_jsonrpc(endpoint: str, token: str, payload: dict, session_id: str = "") -> tuple[int, dict, str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {token}",
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=65) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            sid = resp.headers.get("Mcp-Session-Id", session_id)
            ctype = resp.headers.get("Content-Type", "")
            if not raw.strip():
                return resp.status, {}, sid
            if "text/event-stream" in ctype:
                for line in raw.splitlines():
                    if line.startswith("data:"):
                        return resp.status, json.loads(line[5:].strip()), sid
                return resp.status, {}, sid
            return resp.status, json.loads(raw), sid
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            return err.code, json.loads(raw), session_id
        except Exception:
            return err.code, {"error": {"code": -32000, "message": raw}}, session_id


def run_smoke(endpoint: str, token: str) -> int:
    status, init_resp, sid = post_jsonrpc(
        endpoint,
        token,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "smoke-bridge"}},
        },
    )
    print(f"initialize ({status}) sid={sid}: {json.dumps(init_resp, ensure_ascii=False)}")
    post_jsonrpc(endpoint, token, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
    status, tools_resp, _ = post_jsonrpc(endpoint, token, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sid)
    tools = [t["name"] for t in tools_resp.get("result", {}).get("tools", [])]
    print(f"tools/list ({status}): {tools}")
    return 0 if status == 200 and len(tools) == 8 else 1


def run_stdio_proxy(endpoint: str, token: str) -> int:
    sid = ""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        _, resp, sid = post_jsonrpc(endpoint, token, msg, sid)
        if resp:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--endpoint", default=os.environ.get("MCP_ENDPOINT", "https://your-gateway.example.com/agent-mcp/mcp"))
    parser.add_argument("--token", default=os.environ.get("MCP_TOKEN", ""))
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--stdio", action="store_true")
    args = parser.parse_args()

    if not args.token:
        print("Error: set MCP_TOKEN env var or pass --token", file=sys.stderr)
        return 2
    if args.smoke:
        return run_smoke(args.endpoint, args.token)
    if args.stdio:
        return run_stdio_proxy(args.endpoint, args.token)
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
