"""Outbound WebSocket bridge client, reconnect backoff, and runtime metrics for McpAgent core."""

from __future__ import annotations

import asyncio
import json
import random
import ssl
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

# Reuse stdlib RFC 6455 codec from server package if available on sys.path,
# or provide minimal inline WebSocket client helper.
try:
    from mcp_gateway.ws_codec import (
        WebSocketClosed,
        WebSocketConnection,
        WebSocketProtocolError,
    )
except ImportError:
    _srv = Path(__file__).resolve().parents[3] / "server" / "mcp-gateway"
    if _srv.is_dir():
        sys.path.insert(0, str(_srv))
    from mcp_gateway.ws_codec import (  # type: ignore
        WebSocketClosed,
        WebSocketConnection,
        WebSocketProtocolError,
    )

import base64
import os

from . import __version__
from .tools import ToolExecutor


def compute_backoff_seconds(attempt: int, base: float = 1.0, cap: float = 60.0, jitter: float = 0.25) -> float:
    """Exponential backoff with symmetric jitter."""
    exp = min(cap, base * (2 ** max(0, attempt)))
    spread = exp * jitter
    return max(0.5, exp + random.uniform(-spread, spread))


class RuntimeMetrics:
    def __init__(self) -> None:
        self.started_at = time.time()
        self.bytes_sent = 0
        self.bytes_received = 0
        self.requests_total = 0
        self.requests_succeeded = 0
        self.requests_failed = 0
        self.reconnect_count = 0
        self.last_rtt_ms: Optional[float] = None
        self.last_error: str = ""
        self.state: str = "disconnected"  # disconnected/connecting/connected/reconnecting/paused

    def snapshot(self) -> Dict[str, Any]:
        return {
            "state": self.state,
            "uptime_sec": int(time.time() - self.started_at),
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "requests_total": self.requests_total,
            "requests_succeeded": self.requests_succeeded,
            "requests_failed": self.requests_failed,
            "reconnect_count": self.reconnect_count,
            "last_rtt_ms": self.last_rtt_ms,
            "last_error": self.last_error,
        }


class AgentBridgeClient:
    def __init__(
        self,
        ws_url: str,
        device_token: str,
        executor: ToolExecutor,
        heartbeat_interval_sec: int = 20,
        protocol_version: str = "2025-03-26",
    ) -> None:
        self.ws_url = ws_url
        self.device_token = device_token
        self.executor = executor
        self.heartbeat_interval_sec = heartbeat_interval_sec
        self.protocol_version = protocol_version
        self.metrics = RuntimeMetrics()
        self._stop_event = asyncio.Event()
        self._ws: Optional[WebSocketConnection] = None

    def stop(self) -> None:
        self._stop_event.set()
        if self._ws is not None and not self._ws.closed:
            asyncio.create_task(self._ws.close(1000, "Agent shutting down"))

    def set_paused(self, paused: bool) -> None:
        self.executor.paused = paused
        self.metrics.state = "paused" if paused else ("connected" if self._ws and not self._ws.closed else "disconnected")

    async def _connect_once(self) -> WebSocketConnection:
        parsed = urlsplit(self.ws_url)
        use_tls = parsed.scheme == "wss"
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if use_tls else 80)
        path = parsed.path or "/agent-mcp/bridge/ws"
        ssl_ctx = ssl.create_default_context() if use_tls else None

        reader, writer = await asyncio.open_connection(host=host, port=port, ssl=ssl_ctx, limit=4 * 1024 * 1024)
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {parsed.netloc}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Authorization: Bearer {self.device_token}\r\n"
            f"\r\n"
        ).encode("latin-1")
        writer.write(req)
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if " 101 " not in status_line:
            writer.close()
            await writer.wait_closed()
            raise ConnectionError(f"Bridge WS handshake failed: {status_line}")
        return WebSocketConnection(reader, writer, is_client=True, max_frame_bytes=4 * 1024 * 1024)

    async def _send_json(self, ws: WebSocketConnection, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False)
        self.metrics.bytes_sent += len(raw.encode("utf-8"))
        await ws.send_text(raw)

    async def run_session_once(self) -> None:
        self.metrics.state = "connecting"
        ws = await self._connect_once()
        self._ws = ws
        self.metrics.state = "paused" if self.executor.paused else "connected"
        self.metrics.last_error = ""

        await self._send_json(
            ws,
            {
                "type": "bridge.hello",
                "agent_version": __version__,
                "protocol_version": self.protocol_version,
                "paused": self.executor.paused,
            },
        )

        hb_task = asyncio.create_task(self._heartbeat_loop(ws))
        try:
            while not self._stop_event.is_set() and not ws.closed:
                raw = await ws.recv_text()
                if raw is None:
                    break
                self.metrics.bytes_received += len(raw.encode("utf-8"))
                msg = json.loads(raw)
                if not isinstance(msg, dict):
                    continue
                mtype = msg.get("type", "")
                if mtype == "bridge.pong":
                    sent_ts = msg.get("client_ts_ms")
                    if isinstance(sent_ts, (int, float)):
                        self.metrics.last_rtt_ms = round(time.time() * 1000 - sent_ts, 2)
                elif mtype == "bridge.rpc_request":
                    asyncio.create_task(self._handle_rpc(ws, msg))
        finally:
            hb_task.cancel()
            try:
                await hb_task
            except asyncio.CancelledError:
                pass
            await ws.close(1000, "session ended")
            self._ws = None
            if not self._stop_event.is_set():
                self.metrics.state = "reconnecting"

    async def _heartbeat_loop(self, ws: WebSocketConnection) -> None:
        while not self._stop_event.is_set() and not ws.closed:
            await asyncio.sleep(self.heartbeat_interval_sec)
            if ws.closed:
                break
            await self._send_json(ws, {"type": "bridge.ping", "client_ts_ms": int(time.time() * 1000)})
            await self._send_json(
                ws,
                {
                    "type": "bridge.status",
                    "paused": self.executor.paused,
                    "active_jobs": self.executor.jobs.active_count(),
                    "queued_jobs": self.executor.jobs.queued_count(),
                },
            )

    async def _handle_rpc(self, ws: WebSocketConnection, msg: Dict[str, Any]) -> None:
        bridge_req_id = str(msg.get("bridge_req_id", ""))
        method = str(msg.get("method", ""))
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        client = msg.get("client") if isinstance(msg.get("client"), dict) else {}
        client_name = str(client.get("name", "unknown"))
        session_id = str(client.get("session_id", "") or "")

        self.metrics.requests_total += 1
        try:
            if method == "tools/list":
                result = self.executor.list_tools()
            elif method == "tools/call":
                tool_name = str(params.get("name", ""))
                arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                result = await asyncio.to_thread(self.executor.call_tool, tool_name, arguments, client_name, session_id)
            else:
                await self._send_json(
                    ws,
                    {
                        "type": "bridge.rpc_result",
                        "bridge_req_id": bridge_req_id,
                        "error": {"code": -32601, "message": f"Method not found: {method}"},
                    },
                )
                self.metrics.requests_failed += 1
                return

            self.metrics.requests_succeeded += 1
            await self._send_json(
                ws,
                {
                    "type": "bridge.rpc_result",
                    "bridge_req_id": bridge_req_id,
                    "result": result,
                },
            )
        except WebSocketClosed:
            self.metrics.requests_failed += 1
        except Exception as exc:
            self.metrics.requests_failed += 1
            if not ws.closed:
                try:
                    await self._send_json(
                        ws,
                        {
                            "type": "bridge.rpc_result",
                            "bridge_req_id": bridge_req_id,
                            "error": {"code": -32000, "message": str(exc)},
                        },
                    )
                except WebSocketClosed:
                    pass

    async def run_forever(self) -> None:
        attempt = 0
        while not self._stop_event.is_set():
            try:
                await self.run_session_once()
                attempt = 0
            except (WebSocketClosed, WebSocketProtocolError, ConnectionError, OSError) as exc:
                self.metrics.last_error = str(exc)
                self.metrics.reconnect_count += 1
                self.metrics.state = "reconnecting"
                delay = compute_backoff_seconds(attempt)
                attempt += 1
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=delay)
                except asyncio.TimeoutError:
                    pass
