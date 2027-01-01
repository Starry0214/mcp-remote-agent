"""In-memory device session registry, inflight request router, and rate limiter."""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from .ws_codec import WebSocketConnection

_SESSION_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")


@dataclass
class TokenBucket:
    rate_per_sec: float
    burst: float
    tokens: float = 0.0
    last_refill: float = field(default_factory=time.monotonic)

    def __post_init__(self) -> None:
        self.tokens = self.burst

    def allow(self, cost: float = 1.0) -> bool:
        now = time.monotonic()
        elapsed = max(0.0, now - self.last_refill)
        self.last_refill = now
        self.tokens = min(self.burst, self.tokens + elapsed * self.rate_per_sec)
        if self.tokens >= cost:
            self.tokens -= cost
            return True
        return False


class RateLimiter:
    def __init__(self, rpm: int, burst: int) -> None:
        self.rate_per_sec = max(0.1, rpm / 60.0)
        self.burst = float(max(1, burst))
        self._buckets: Dict[str, TokenBucket] = {}

    def allow(self, key: str) -> bool:
        bucket = self._buckets.get(key)
        if bucket is None:
            if len(self._buckets) > 4096:
                self._buckets.clear()
            bucket = TokenBucket(rate_per_sec=self.rate_per_sec, burst=self.burst)
            self._buckets[key] = bucket
        return bucket.allow(1.0)


@dataclass
class DeviceSession:
    device_id: str
    device_name: str
    token_prefix: str
    ws: WebSocketConnection
    connected_at: float = field(default_factory=time.time)
    last_heartbeat_at: float = field(default_factory=time.time)
    agent_version: str = ""
    protocol_version: str = "2025-03-26"
    paused: bool = False
    active_jobs: int = 0
    queued_jobs: int = 0
    last_rtt_ms: Optional[float] = None


class GatewayError(Exception):
    def __init__(self, code: int, message: str, http_status: int = 502) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


class BridgeRouter:
    """Routes MCP JSON-RPC requests to the connected PC agent.

    Stores ONLY minimal in-memory routing state. Never persists commands or outputs.
    """

    def __init__(self, max_concurrent: int = 16, default_timeout_sec: int = 60) -> None:
        self.max_concurrent = max_concurrent
        self.default_timeout_sec = default_timeout_sec
        self._lock = asyncio.Lock()
        self._sessions: Dict[str, DeviceSession] = {}
        self._active_device_id: Optional[str] = None
        self._inflight: Dict[str, tuple[str, asyncio.Future[Dict[str, Any]]]] = {}
        self._started_at = time.time()
        self.total_requests = 0
        self.total_succeeded = 0
        self.total_failed = 0
        self.bytes_in = 0
        self.bytes_out = 0

    @property
    def uptime_sec(self) -> int:
        return int(time.time() - self._started_at)

    @property
    def inflight_count(self) -> int:
        return len(self._inflight)

    async def register_device(self, session: DeviceSession) -> None:
        old: Optional[DeviceSession] = None
        async with self._lock:
            old = self._sessions.get(session.device_id)
            self._sessions[session.device_id] = session
            self._active_device_id = session.device_id
        if old is not None and old.ws is not session.ws:
            await self._fail_device_inflight(old.device_id, -32001, "Device reconnected on a new session")
            await old.ws.close(4000, "Replaced by newer connection")

    async def unregister_device(self, device_id: str, ws: WebSocketConnection) -> None:
        removed = False
        async with self._lock:
            cur = self._sessions.get(device_id)
            if cur is not None and cur.ws is ws:
                del self._sessions[device_id]
                removed = True
                if self._active_device_id == device_id:
                    self._active_device_id = next(iter(self._sessions.keys()), None)
        if removed:
            await self._fail_device_inflight(device_id, -32001, "Device disconnected before completing request")

    async def disconnect_device(self, device_id: str, code: int = 4001, reason: str = "Device revoked") -> bool:
        session: Optional[DeviceSession] = None
        async with self._lock:
            session = self._sessions.pop(device_id, None)
            if self._active_device_id == device_id:
                self._active_device_id = next(iter(self._sessions.keys()), None)
        if session is not None:
            await self._fail_device_inflight(device_id, -32003, reason)
            await session.ws.close(code, reason)
            return True
        return False

    async def _fail_device_inflight(self, device_id: str, code: int, message: str) -> None:
        async with self._lock:
            to_fail = [
                (req_id, fut)
                for req_id, (dev_id, fut) in self._inflight.items()
                if dev_id == device_id
            ]
            for req_id, _ in to_fail:
                self._inflight.pop(req_id, None)
        for _, fut in to_fail:
            if not fut.done():
                fut.set_exception(GatewayError(code, message, http_status=503))

    def get_active_session(self, device_id: Optional[str] = None) -> Optional[DeviceSession]:
        if device_id:
            return self._sessions.get(device_id)
        if self._active_device_id and self._active_device_id in self._sessions:
            return self._sessions[self._active_device_id]
        return next(iter(self._sessions.values()), None)

    def has_online_device(self) -> bool:
        session = self.get_active_session()
        return session is not None and not session.ws.closed

    def status_snapshot(self) -> Dict[str, Any]:
        session = self.get_active_session()
        return {
            "device_online": session is not None and not session.ws.closed,
            "active_sessions": len(self._sessions),
            "inflight_requests": len(self._inflight),
            "uptime_sec": self.uptime_sec,
            "active_device_paused": bool(session.paused) if session else False,
            "active_device_jobs": session.active_jobs if session else 0,
            "active_device_queued": session.queued_jobs if session else 0,
        }

    async def handle_bridge_result(self, bridge_req_id: str, payload: Dict[str, Any]) -> bool:
        async with self._lock:
            entry = self._inflight.pop(bridge_req_id, None)
        if entry is None:
            return False
        _, fut = entry
        if not fut.done():
            fut.set_result(payload)
        return True

    async def forward_rpc(
        self,
        method: str,
        params: Optional[Dict[str, Any]],
        client_id: str,
        client_name: str,
        client_scope: str,
        timeout_sec: Optional[int] = None,
        device_id: Optional[str] = None,
        session_id: str = "",
    ) -> Dict[str, Any]:
        session = self.get_active_session(device_id)
        if session is None or session.ws.closed:
            self.total_failed += 1
            raise GatewayError(-32002, "PC agent is offline (no active bridge WebSocket connection)", http_status=503)
        if session.paused and method == "tools/call":
            self.total_failed += 1
            raise GatewayError(-32005, "PC agent is currently paused by the user", http_status=503)

        async with self._lock:
            if len(self._inflight) >= self.max_concurrent:
                self.total_failed += 1
                raise GatewayError(-32004, f"Too many concurrent requests (limit {self.max_concurrent})", http_status=429)
            bridge_req_id = f"br_{uuid.uuid4().hex}"
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[Dict[str, Any]] = loop.create_future()
            self._inflight[bridge_req_id] = (session.device_id, fut)
            self.total_requests += 1

        envelope = {
            "type": "bridge.rpc_request",
            "bridge_req_id": bridge_req_id,
            "method": method,
            "params": params if params is not None else {},
            "client": {
                "client_id": client_id,
                "name": client_name,
                "scope": client_scope,
                **({"session_id": session_id} if (session_id and _SESSION_ID_RE.fullmatch(session_id)) else {}),
            },
            "sent_at_ms": int(time.time() * 1000),
        }
        raw = json.dumps(envelope, ensure_ascii=False)
        self.bytes_out += len(raw.encode("utf-8"))

        try:
            await session.ws.send_text(raw)
        except Exception as exc:
            async with self._lock:
                self._inflight.pop(bridge_req_id, None)
            self.total_failed += 1
            raise GatewayError(-32001, f"Failed to send request to PC agent: {exc}", http_status=503) from exc

        timeout = float(timeout_sec or self.default_timeout_sec)
        try:
            reply = await asyncio.wait_for(fut, timeout=timeout)
            self.total_succeeded += 1
            return reply
        except asyncio.TimeoutError as exc:
            async with self._lock:
                self._inflight.pop(bridge_req_id, None)
            self.total_failed += 1
            raise GatewayError(
                -32000,
                f"Timed out waiting for PC agent response after {int(timeout)}s",
                http_status=504,
            ) from exc
        except GatewayError:
            self.total_failed += 1
            raise
