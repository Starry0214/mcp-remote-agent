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
import logging
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

_LOGGER = logging.getLogger("mcp_bridge_client")

# Strictly whitelisted read-only operations eligible for bounded transient retry.
READONLY_METHODS = frozenset({"initialize", "ping", "tools/list"})
READONLY_TOOLS = frozenset(
    {
        "list_dir",
        "read_file",
        "job_status",
        "job_output",
        "job_wait",
        "list_jobs",
        "list_skills",
        "read_skill",
    }
)
TRANSIENT_HTTP_STATUSES = frozenset({502, 503, 504})

DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_BACKOFF_SEC = 0.5
DEFAULT_MAX_BACKOFF_SEC = 2.0


def extract_method_and_tool(payload: dict[str, Any]) -> tuple[str, str]:
    method = str(payload.get("method", "") or "")
    tool_name = ""
    if method == "tools/call":
        params = payload.get("params")
        if isinstance(params, dict):
            tool_name = str(params.get("name", "") or "")
    return method, tool_name


def is_retryable_request(payload: dict[str, Any]) -> bool:
    """Return True only for strictly whitelisted read-only MCP methods/tools."""
    if not isinstance(payload, dict):
        return False
    method, tool_name = extract_method_and_tool(payload)
    if method in READONLY_METHODS:
        return True
    if method == "tools/call" and tool_name in READONLY_TOOLS:
        return True
    return False


def is_transient_http_status(status: int) -> bool:
    return status in TRANSIENT_HTTP_STATUSES


def compute_retry_delay(
    attempt: int,
    base_backoff_sec: float = DEFAULT_BASE_BACKOFF_SEC,
    max_backoff_sec: float = DEFAULT_MAX_BACKOFF_SEC,
) -> float:
    base = max(0.0, float(base_backoff_sec))
    cap = max(base, float(max_backoff_sec))
    return min(cap, base * (2 ** max(0, int(attempt))))


def _decode_response_body(raw: str, status: int, sid: str) -> tuple[int, dict[str, Any], str]:
    if not raw.strip():
        return status, {}, sid
    return status, json.loads(raw), sid


def post_jsonrpc(
    endpoint: str,
    token: str,
    payload: dict[str, Any],
    session_id: str = "",
    *,
    max_retries: int = DEFAULT_MAX_RETRIES,
    base_backoff_sec: float = DEFAULT_BASE_BACKOFF_SEC,
    max_backoff_sec: float = DEFAULT_MAX_BACKOFF_SEC,
    timeout_sec: float = 65.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    opener: Optional[Callable[..., Any]] = None,
) -> tuple[int, dict[str, Any], str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {token}",
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id

    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    method, tool_name = extract_method_and_tool(payload)
    can_retry = is_retryable_request(payload)
    retries_allowed = max(0, int(max_retries)) if can_retry else 0
    open_fn = opener or urllib.request.urlopen

    for attempt in range(retries_allowed + 1):
        req = urllib.request.Request(
            endpoint,
            data=body_bytes,
            headers=headers,
            method="POST",
        )
        try:
            with open_fn(req, timeout=timeout_sec) as resp:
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
                return _decode_response_body(raw, resp.status, sid)
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = {"error": {"code": -32000, "message": raw}}

            if can_retry and is_transient_http_status(err.code) and attempt < retries_allowed:
                delay = compute_retry_delay(attempt, base_backoff_sec, max_backoff_sec)
                _LOGGER.warning(
                    "bridge_retry method=%s tool=%s status=%d attempt=%d/%d delay_sec=%.2f",
                    method,
                    tool_name or "-",
                    err.code,
                    attempt + 1,
                    retries_allowed,
                    delay,
                )
                sleep_fn(delay)
                continue
            return err.code, parsed, session_id
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if can_retry and attempt < retries_allowed:
                delay = compute_retry_delay(attempt, base_backoff_sec, max_backoff_sec)
                _LOGGER.warning(
                    "bridge_retry method=%s tool=%s error=%s attempt=%d/%d delay_sec=%.2f",
                    method,
                    tool_name or "-",
                    type(exc).__name__,
                    attempt + 1,
                    retries_allowed,
                    delay,
                )
                sleep_fn(delay)
                continue
            return 503, {"error": {"code": -32001, "message": str(exc)}}, session_id

    return 503, {"error": {"code": -32001, "message": "Retry loop exhausted"}}, session_id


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
