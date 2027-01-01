"""Outbound WebSocket bridge client, reconnect backoff, and runtime metrics for McpAgent core."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import ssl
import sys
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional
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

_LOGGER = logging.getLogger("mcp_agent_core.bridge_client")

DEFAULT_IDEMPOTENCY_CAPACITY = 256
DEFAULT_IDEMPOTENCY_TTL_SEC = 120.0
DEFAULT_REPLAY_TTL_SEC = 60.0
MAX_REPLAY_PAYLOAD_BYTES = 1024 * 1024
OVERSIZED_REPLAY_ERROR_MESSAGE = "result exceeded replay limit"


def compute_backoff_seconds(attempt: int, base: float = 1.0, cap: float = 60.0, jitter: float = 0.25) -> float:
    """Exponential backoff with symmetric jitter."""
    exp = min(cap, base * (2 ** max(0, attempt)))
    spread = exp * jitter
    return max(0.5, exp + random.uniform(-spread, spread))


def compute_watchdog_interval(heartbeat_interval_sec: float) -> float:
    """Watchdog check interval: min(heartbeat_interval_sec, 10s), bounded above 0.02s."""
    return max(0.02, min(float(heartbeat_interval_sec), 10.0))


async def await_background_task_quietly(task: asyncio.Task[Any]) -> None:
    """Await a cancelled background task, suppressing only CancelledError."""
    try:
        await task
    except asyncio.CancelledError:
        pass


def build_oversized_replay_error_json(bridge_req_id: str) -> str:
    return json.dumps(
        {
            "type": "bridge.rpc_result",
            "bridge_req_id": bridge_req_id,
            "error": {"code": -32000, "message": OVERSIZED_REPLAY_ERROR_MESSAGE},
        },
        ensure_ascii=False,
    )


def rewrite_bridge_req_id(raw_json: str, bridge_req_id: str) -> str:
    try:
        data = json.loads(raw_json)
        if isinstance(data, dict):
            data["bridge_req_id"] = bridge_req_id
            return json.dumps(data, ensure_ascii=False)
    except Exception:
        pass
    return raw_json


def extract_idempotency_key(msg: Dict[str, Any], params: Dict[str, Any]) -> Optional[str]:
    top = msg.get("idempotency_key")
    if isinstance(top, str) and top.strip():
        return top.strip()
    pk = params.get("idempotency_key")
    if isinstance(pk, str) and pk.strip():
        return pk.strip()
    args = params.get("arguments")
    if isinstance(args, dict):
        ak = args.get("idempotency_key")
        if isinstance(ak, str) and ak.strip():
            return ak.strip()
    return None


@dataclass
class _IdempotencyEntry:
    key: str
    future: asyncio.Future[str]
    expires_at: float
    completed: bool = False
    oversized: bool = False
    cached_json: Optional[str] = None


@dataclass
class _ReplayItem:
    bridge_req_id: str
    payload_json: str
    expires_at: float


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
        heartbeat_interval_sec: float = 20,
        heartbeat_timeout_sec: float = 60.0,
        send_timeout_sec: float = 10.0,
        protocol_version: str = "2025-03-26",
        idempotency_capacity: int = DEFAULT_IDEMPOTENCY_CAPACITY,
        idempotency_ttl_sec: float = DEFAULT_IDEMPOTENCY_TTL_SEC,
        replay_ttl_sec: float = DEFAULT_REPLAY_TTL_SEC,
    ) -> None:
        self.ws_url = ws_url
        self.device_token = device_token
        self.executor = executor
        self.heartbeat_interval_sec = float(heartbeat_interval_sec)
        self.heartbeat_timeout_sec = float(heartbeat_timeout_sec)
        self.send_timeout_sec = float(send_timeout_sec)
        self.protocol_version = protocol_version
        self.idempotency_capacity = max(1, int(idempotency_capacity))
        self.idempotency_ttl_sec = float(idempotency_ttl_sec)
        self.replay_ttl_sec = float(replay_ttl_sec)
        self.metrics = RuntimeMetrics()
        self._stop_event = asyncio.Event()
        self._ws: Optional[WebSocketConnection] = None
        self.last_rx_at: float = 0.0
        self.last_pong_at: float = 0.0
        self._idempotency_cache: "OrderedDict[str, _IdempotencyEntry]" = OrderedDict()
        self._replay_queue: list[_ReplayItem] = []
        self._rpc_tasks: set[asyncio.Task[Any]] = set()
        self.idempotency_hit_count: int = 0

    def stop(self) -> None:
        self._stop_event.set()
        if self._ws is not None and not self._ws.closed:
            asyncio.create_task(self._ws.close(1000, "Agent shutting down"))

    def set_paused(self, paused: bool) -> None:
        self.executor.paused = paused
        self.metrics.state = "paused" if paused else ("connected" if self._ws and not self._ws.closed else "disconnected")

    def mark_activity(self, *, is_pong: bool = False, now: Optional[float] = None) -> None:
        ts = time.monotonic() if now is None else now
        self.last_rx_at = ts
        if is_pong:
            self.last_pong_at = ts

    def get_heartbeat_timeout_reason(self, *, now: Optional[float] = None) -> Optional[str]:
        cur = time.monotonic() if now is None else now
        if self.last_pong_at > 0.0 and (cur - self.last_pong_at) > self.heartbeat_timeout_sec:
            return f"heartbeat pong timeout ({cur - self.last_pong_at:.1f}s > {self.heartbeat_timeout_sec:.1f}s)"
        if self.last_rx_at > 0.0 and (cur - self.last_rx_at) > self.heartbeat_timeout_sec:
            return f"heartbeat rx timeout ({cur - self.last_rx_at:.1f}s > {self.heartbeat_timeout_sec:.1f}s)"
        return None

    def is_heartbeat_timed_out(self, *, now: Optional[float] = None) -> bool:
        return self.get_heartbeat_timeout_reason(now=now) is not None

    def _prune_idempotency_cache(self, now: float) -> None:
        expired = [k for k, v in self._idempotency_cache.items() if v.completed and now >= v.expires_at]
        for k in expired:
            self._idempotency_cache.pop(k, None)
        # First pass: prefer evicting completed entries to protect InProgress requests.
        if len(self._idempotency_cache) > self.idempotency_capacity:
            completed_keys = [k for k, v in self._idempotency_cache.items() if v.completed]
            for k in completed_keys:
                if len(self._idempotency_cache) <= self.idempotency_capacity:
                    break
                self._idempotency_cache.pop(k, None)
        # Fallback: if all entries are InProgress at hard capacity, evict oldest to bound memory.
        while len(self._idempotency_cache) > self.idempotency_capacity:
            self._idempotency_cache.popitem(last=False)

    async def execute_with_idempotency(
        self,
        bridge_req_id: str,
        idempotency_key: Optional[str],
        coro_factory: Callable[[], Awaitable[str]],
        *,
        now: Optional[float] = None,
    ) -> str:
        key = idempotency_key.strip() if (isinstance(idempotency_key, str) and idempotency_key.strip()) else bridge_req_id
        cur = time.monotonic() if now is None else now
        self._prune_idempotency_cache(cur)

        existing = self._idempotency_cache.get(key)
        if existing is not None:
            self._idempotency_cache.move_to_end(key)
            self.idempotency_hit_count += 1
            _LOGGER.info("idempotency_hit key=%s req_id=%s completed=%s", key, bridge_req_id, existing.completed)
            if existing.completed:
                if existing.oversized or existing.cached_json is None:
                    return build_oversized_replay_error_json(bridge_req_id)
                return rewrite_bridge_req_id(existing.cached_json, bridge_req_id)
            shared_json = await existing.future
            return rewrite_bridge_req_id(shared_json, bridge_req_id)

        loop = asyncio.get_running_loop()
        entry = _IdempotencyEntry(
            key=key,
            future=loop.create_future(),
            expires_at=cur + self.idempotency_ttl_sec,
        )
        self._idempotency_cache[key] = entry
        self._prune_idempotency_cache(cur)

        try:
            produced_json = await coro_factory()
        except asyncio.CancelledError as exc:
            if self._idempotency_cache.get(key) is entry:
                self._idempotency_cache.pop(key, None)
            if not entry.future.done():
                entry.future.set_exception(exc)
            raise
        except Exception as exc:
            produced_json = json.dumps(
                {
                    "type": "bridge.rpc_result",
                    "bridge_req_id": bridge_req_id,
                    "error": {"code": -32000, "message": str(exc)},
                },
                ensure_ascii=False,
            )

        oversized = len(produced_json.encode("utf-8")) > MAX_REPLAY_PAYLOAD_BYTES
        replay_safe_json = build_oversized_replay_error_json(bridge_req_id) if oversized else produced_json
        entry.completed = True
        entry.oversized = oversized
        entry.cached_json = None if oversized else produced_json
        entry.expires_at = (time.monotonic() if now is None else now) + self.idempotency_ttl_sec
        if not entry.future.done():
            entry.future.set_result(replay_safe_json)
        return produced_json

    @property
    def replay_queue_size(self) -> int:
        return len(self._replay_queue)

    def enqueue_replay_result(self, bridge_req_id: str, raw_json: str, *, now: Optional[float] = None) -> None:
        cur = time.monotonic() if now is None else now
        safe_json = (
            build_oversized_replay_error_json(bridge_req_id)
            if len(raw_json.encode("utf-8")) > MAX_REPLAY_PAYLOAD_BYTES
            else raw_json
        )
        self._replay_queue = [
            item for item in self._replay_queue if cur < item.expires_at and item.bridge_req_id != bridge_req_id
        ]
        self._replay_queue.append(
            _ReplayItem(
                bridge_req_id=bridge_req_id,
                payload_json=safe_json,
                expires_at=cur + self.replay_ttl_sec,
            )
        )
        if len(self._replay_queue) > self.idempotency_capacity:
            self._replay_queue.pop(0)

    async def flush_replay_queue(
        self,
        send_raw_fn: Callable[[str], Awaitable[None]],
        *,
        now: Optional[float] = None,
    ) -> int:
        cur = time.monotonic() if now is None else now
        pending = [item for item in self._replay_queue if cur < item.expires_at]
        self._replay_queue.clear()
        flushed = 0
        for idx, item in enumerate(pending):
            check_now = time.monotonic() if now is None else now
            if check_now >= item.expires_at:
                continue
            try:
                await send_raw_fn(item.payload_json)
                flushed += 1
            except Exception:
                remaining = [p for p in pending[idx:] if (time.monotonic() if now is None else now) < p.expires_at]
                self._replay_queue = remaining + self._replay_queue
                break
        return flushed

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

    async def _send_raw_json(self, ws: WebSocketConnection, raw: str) -> None:
        self.metrics.bytes_sent += len(raw.encode("utf-8"))
        await ws.send_text(raw)

    async def _send_json(self, ws: WebSocketConnection, payload: Dict[str, Any]) -> None:
        await self._send_raw_json(ws, json.dumps(payload, ensure_ascii=False))

    async def _force_close_ws(self, ws: WebSocketConnection) -> None:
        try:
            await asyncio.wait_for(ws.close(1001, "heartbeat failure"), timeout=1.0)
        except Exception:
            try:
                writer = getattr(ws, "writer", None) or getattr(ws, "_writer", None)
                if writer is not None:
                    writer.close()
            except Exception:
                pass

    async def run_session_once(self) -> None:
        self.metrics.state = "connecting"
        ws = await self._connect_once()
        self._ws = ws
        self.metrics.state = "paused" if self.executor.paused else "connected"
        self.metrics.last_error = ""
        self.mark_activity(is_pong=True)

        await self._send_json(
            ws,
            {
                "type": "bridge.hello",
                "agent_version": __version__,
                "protocol_version": self.protocol_version,
                "paused": self.executor.paused,
            },
        )
        # Flush any results queued while disconnected through the new active ws.
        await self.flush_replay_queue(lambda raw: self._send_raw_json(ws, raw))

        session_stop = asyncio.Event()
        abort_reason: list[str] = []

        def on_abort(reason: str) -> None:
            if not abort_reason:
                abort_reason.append(reason)
                self.metrics.last_error = reason
            session_stop.set()

        hb_task = asyncio.create_task(self._heartbeat_loop(ws, session_stop, on_abort))
        wd_task = asyncio.create_task(self._watchdog_loop(ws, session_stop, on_abort))
        try:
            while not self._stop_event.is_set() and not session_stop.is_set() and not ws.closed:
                raw = await ws.recv_text()
                if raw is None:
                    break
                self.mark_activity(is_pong=False)
                self.metrics.bytes_received += len(raw.encode("utf-8"))
                msg = json.loads(raw)
                if not isinstance(msg, dict):
                    continue
                mtype = msg.get("type", "")
                if mtype == "bridge.pong":
                    self.mark_activity(is_pong=True)
                    sent_ts = msg.get("client_ts_ms")
                    if isinstance(sent_ts, (int, float)):
                        self.metrics.last_rtt_ms = round(time.time() * 1000 - sent_ts, 2)
                elif mtype == "bridge.rpc_request":
                    task = asyncio.create_task(self._handle_rpc(ws, msg))
                    self._rpc_tasks.add(task)
                    task.add_done_callback(self._rpc_tasks.discard)
        finally:
            session_stop.set()
            for task in (hb_task, wd_task):
                task.cancel()
                await await_background_task_quietly(task)
            await ws.close(1000, "session ended")
            self._ws = None
            if not self._stop_event.is_set():
                self.metrics.state = "reconnecting"

        if abort_reason and not self._stop_event.is_set():
            raise ConnectionError(abort_reason[0])

    async def _heartbeat_loop(
        self,
        ws: WebSocketConnection,
        session_stop: Optional[asyncio.Event] = None,
        on_abort: Optional[Any] = None,
    ) -> None:
        while not self._stop_event.is_set() and not ws.closed:
            if session_stop is not None and session_stop.is_set():
                break
            try:
                if session_stop is not None:
                    try:
                        await asyncio.wait_for(session_stop.wait(), timeout=self.heartbeat_interval_sec)
                        break
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(self.heartbeat_interval_sec)
            except asyncio.CancelledError:
                break

            if self._stop_event.is_set() or ws.closed or (session_stop is not None and session_stop.is_set()):
                break

            try:
                await asyncio.wait_for(
                    self._send_json(ws, {"type": "bridge.ping", "client_ts_ms": int(time.time() * 1000)}),
                    timeout=self.send_timeout_sec,
                )
                await asyncio.wait_for(
                    self._send_json(
                        ws,
                        {
                            "type": "bridge.status",
                            "paused": self.executor.paused,
                            "active_jobs": self.executor.jobs.active_count(),
                            "queued_jobs": self.executor.jobs.queued_count(),
                        },
                    ),
                    timeout=self.send_timeout_sec,
                )
            except asyncio.CancelledError:
                break
            except asyncio.TimeoutError:
                reason = f"heartbeat send timeout (>{self.send_timeout_sec:.1f}s)"
                if on_abort is not None:
                    on_abort(reason)
                else:
                    self.metrics.last_error = reason
                await self._force_close_ws(ws)
                break
            except Exception as exc:
                reason = f"heartbeat send failed: {exc}"
                if on_abort is not None:
                    on_abort(reason)
                else:
                    self.metrics.last_error = reason
                await self._force_close_ws(ws)
                break

    async def _watchdog_loop(
        self,
        ws: WebSocketConnection,
        session_stop: asyncio.Event,
        on_abort: Any,
    ) -> None:
        check_interval = compute_watchdog_interval(self.heartbeat_interval_sec)
        while not self._stop_event.is_set() and not session_stop.is_set() and not ws.closed:
            try:
                await asyncio.wait_for(session_stop.wait(), timeout=check_interval)
                break
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                break

            if self._stop_event.is_set() or session_stop.is_set() or ws.closed:
                break

            reason = self.get_heartbeat_timeout_reason()
            if reason is not None:
                on_abort(reason)
                await self._force_close_ws(ws)
                break

    async def _handle_rpc(self, ws: WebSocketConnection, msg: Dict[str, Any]) -> None:
        bridge_req_id = str(msg.get("bridge_req_id", ""))
        method = str(msg.get("method", ""))
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        idem_key = extract_idempotency_key(msg, params)
        client = msg.get("client") if isinstance(msg.get("client"), dict) else {}
        client_name = str(client.get("name", "unknown"))
        session_id = str(client.get("session_id", "") or "")

        self.metrics.requests_total += 1

        async def _execute() -> str:
            try:
                if method == "tools/list":
                    result = self.executor.list_tools()
                elif method == "tools/call":
                    tool_name = str(params.get("name", ""))
                    arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                    result = await asyncio.to_thread(
                        self.executor.call_tool, tool_name, arguments, client_name, session_id
                    )
                else:
                    self.metrics.requests_failed += 1
                    return json.dumps(
                        {
                            "type": "bridge.rpc_result",
                            "bridge_req_id": bridge_req_id,
                            "error": {"code": -32601, "message": f"Method not found: {method}"},
                        },
                        ensure_ascii=False,
                    )

                self.metrics.requests_succeeded += 1
                return json.dumps(
                    {
                        "type": "bridge.rpc_result",
                        "bridge_req_id": bridge_req_id,
                        "result": result,
                    },
                    ensure_ascii=False,
                )
            except Exception as exc:
                self.metrics.requests_failed += 1
                return json.dumps(
                    {
                        "type": "bridge.rpc_result",
                        "bridge_req_id": bridge_req_id,
                        "error": {"code": -32000, "message": str(exc)},
                    },
                    ensure_ascii=False,
                )

        raw_result = await self.execute_with_idempotency(bridge_req_id, idem_key, _execute)
        try:
            await self._send_raw_json(ws, raw_result)
        except Exception:
            # Never bind replay queue to old ws instance; store raw payload (or >1 MiB error frame).
            self.enqueue_replay_result(bridge_req_id, raw_result)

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
