"""In-memory device session registry, inflight request router, and rate limiter."""

from __future__ import annotations

import asyncio
import json
import logging
import math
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
    ws: Optional[WebSocketConnection]
    connected_at: float = field(default_factory=time.time)
    last_heartbeat_at: float = field(default_factory=time.time)
    agent_version: str = ""
    protocol_version: str = "2025-03-26"
    paused: bool = False
    active_jobs: int = 0
    queued_jobs: int = 0
    last_rtt_ms: Optional[float] = None
    owner_id: str = "default"
    state: str = "online"  # "online" | "grace"
    session_gen: int = 0
    grace_task: Optional[asyncio.Task[None]] = None


class GatewayError(Exception):
    def __init__(self, code: int, message: str, http_status: int = 502) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


class BridgeRouter:
    """Routes MCP JSON-RPC requests to the connected PC agent, isolated per owner.

    Stores ONLY minimal in-memory routing state. Never persists commands or outputs.
    """

    def __init__(
        self,
        max_concurrent: int = 16,
        default_timeout_sec: int = 60,
        disconnect_grace_sec: float = 8.0,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self.max_concurrent = max_concurrent
        self.default_timeout_sec = default_timeout_sec
        grace = float(disconnect_grace_sec)
        self.disconnect_grace_sec = max(0.0, min(15.0, grace)) if math.isfinite(grace) else 8.0
        self._logger = logger or logging.getLogger("mcp_gateway")
        self._lock = asyncio.Lock()
        self._sessions: Dict[str, DeviceSession] = {}
        self._active_by_owner: Dict[str, str] = {}
        self._inflight: Dict[str, tuple[str, int, asyncio.Future[Dict[str, Any]]]] = {}
        self._gen_counter: int = 0
        self._started_at = time.time()
        self.total_requests = 0
        self.total_succeeded = 0
        self.total_failed = 0
        self.grace_recovered_count = 0
        self.bytes_in = 0
        self.bytes_out = 0

    @property
    def _active_device_id(self) -> Optional[str]:
        return self._active_by_owner.get("default") or next(iter(self._active_by_owner.values()), None)

    @property
    def uptime_sec(self) -> int:
        return int(time.time() - self._started_at)

    @property
    def inflight_count(self) -> int:
        return len(self._inflight)

    def _is_session_online(self, session: Optional[DeviceSession]) -> bool:
        return (
            session is not None
            and session.state == "online"
            and session.ws is not None
            and not session.ws.closed
        )

    def _recompute_active_for_owner_locked(self, owner_id: str, removed_device_id: str) -> None:
        if self._active_by_owner.get(owner_id) != removed_device_id:
            return
        self._active_by_owner.pop(owner_id, None)
        for dev_id, sess in self._sessions.items():
            if sess.owner_id == owner_id and self._is_session_online(sess):
                self._active_by_owner[owner_id] = dev_id
                break

    async def register_device(self, session: DeviceSession) -> Dict[str, Any]:
        old: Optional[DeviceSession] = None
        grace_recovered = False
        old_grace_task: Optional[asyncio.Task[None]] = None
        close_old_online = False

        async with self._lock:
            self._gen_counter += 1
            session.session_gen = self._gen_counter
            session.state = "online"
            session.grace_task = None

            old = self._sessions.get(session.device_id)
            if old is not None:
                old_grace_task = old.grace_task
                old.grace_task = None
                if old.state == "grace":
                    grace_recovered = True
                    self.grace_recovered_count += 1
                elif old.ws is not None and old.ws is not session.ws:
                    close_old_online = True

            self._sessions[session.device_id] = session
            # Per-owner focus guard: newest device becomes active only when no other
            # online device holds focus for this owner (unless it is the same device).
            cur_active_id = self._active_by_owner.get(session.owner_id)
            cur_active = self._sessions.get(cur_active_id) if cur_active_id else None
            if (
                cur_active_id is None
                or cur_active_id == session.device_id
                or not self._is_session_online(cur_active)
            ):
                self._active_by_owner[session.owner_id] = session.device_id

            inflight_for_dev = sum(1 for dev_id, _, _ in self._inflight.values() if dev_id == session.device_id)

        if old_grace_task is not None and not old_grace_task.done():
            old_grace_task.cancel()

        if close_old_online and old is not None and old.ws is not None:
            await self._fail_device_inflight(
                old.device_id,
                -32001,
                "Device reconnected on a new session",
                session_gen=old.session_gen,
            )
            try:
                await old.ws.close(4000, "Replaced by newer connection")
            except Exception:
                pass

        self._logger.info(
            "device_registered device_id=%s owner_id=%s session_gen=%d grace_recovered=%s inflight=%d active=%s",
            session.device_id,
            session.owner_id,
            session.session_gen,
            grace_recovered,
            inflight_for_dev,
            self._active_by_owner.get(session.owner_id),
        )
        return {
            "grace_recovered": grace_recovered,
            "session_gen": session.session_gen,
            "inflight_count": inflight_for_dev,
        }

    async def unregister_device(
        self,
        device_id: str,
        ws: WebSocketConnection,
        close_code: Optional[int] = None,
        reason: str = "",
    ) -> Dict[str, Any]:
        entered_grace = False
        removed = False
        inflight_at_disconnect = 0
        connected_duration_sec = 0.0
        old_session: Optional[DeviceSession] = None
        old_grace_task: Optional[asyncio.Task[None]] = None

        async with self._lock:
            cur = self._sessions.get(device_id)
            if cur is None or cur.ws is not ws:
                return {
                    "entered_grace": False,
                    "removed": False,
                    "inflight_at_disconnect": 0,
                    "connected_duration_sec": 0.0,
                    "close_code": close_code,
                    "reason": reason,
                    "grace_recovered": False,
                }

            connected_duration_sec = round(max(0.0, time.time() - cur.connected_at), 3)
            inflight_at_disconnect = sum(1 for dev_id, _, _ in self._inflight.values() if dev_id == device_id)
            old_session = cur
            old_grace_task = cur.grace_task
            cur.grace_task = None

            if inflight_at_disconnect > 0 and self.disconnect_grace_sec > 0.0:
                cur.ws = None
                cur.state = "grace"
                entered_grace = True
                self._recompute_active_for_owner_locked(cur.owner_id, device_id)
                cur.grace_task = asyncio.create_task(self._grace_cleanup(device_id, cur))
            else:
                owner_id = cur.owner_id
                del self._sessions[device_id]
                removed = True
                self._recompute_active_for_owner_locked(owner_id, device_id)

        if old_grace_task is not None and not old_grace_task.done():
            old_grace_task.cancel()

        if removed:
            await self._fail_device_inflight(
                device_id,
                -32001,
                "Device disconnected before completing request",
                session_gen=old_session.session_gen if old_session else None,
            )

        self._logger.info(
            "device_unregistered device_id=%s session_gen=%d close_code=%s reason=%s "
            "connected_duration_sec=%.3f inflight_at_disconnect=%d entered_grace=%s grace_recovered=%s",
            device_id,
            old_session.session_gen if old_session else 0,
            close_code,
            reason or "",
            connected_duration_sec,
            inflight_at_disconnect,
            entered_grace,
            False,
        )
        return {
            "entered_grace": entered_grace,
            "removed": removed,
            "inflight_at_disconnect": inflight_at_disconnect,
            "connected_duration_sec": connected_duration_sec,
            "close_code": close_code,
            "reason": reason,
            "grace_recovered": False,
        }

    async def _grace_cleanup(self, device_id: str, old_session: DeviceSession) -> None:
        try:
            await asyncio.sleep(self.disconnect_grace_sec)
        except asyncio.CancelledError:
            return

        should_fail = False
        async with self._lock:
            cur = self._sessions.get(device_id)
            if cur is old_session and cur.session_gen == old_session.session_gen and cur.state == "grace":
                owner_id = cur.owner_id
                del self._sessions[device_id]
                self._recompute_active_for_owner_locked(owner_id, device_id)
                should_fail = True

        if should_fail:
            self._logger.info(
                "device_grace_expired device_id=%s session_gen=%d grace_sec=%.2f",
                device_id,
                old_session.session_gen,
                self.disconnect_grace_sec,
            )
            await self._fail_device_inflight(
                device_id,
                -32001,
                "Device disconnected before completing request",
                session_gen=old_session.session_gen,
            )

    async def disconnect_device(self, device_id: str, code: int = 4001, reason: str = "Device revoked") -> bool:
        session: Optional[DeviceSession] = None
        grace_task: Optional[asyncio.Task[None]] = None
        async with self._lock:
            session = self._sessions.pop(device_id, None)
            if session is not None:
                grace_task = session.grace_task
                session.grace_task = None
                self._recompute_active_for_owner_locked(session.owner_id, device_id)
        if grace_task is not None and not grace_task.done():
            grace_task.cancel()
        if session is not None:
            await self._fail_device_inflight(
                device_id,
                -32003,
                reason,
                session_gen=session.session_gen,
            )
            if session.ws is not None:
                await session.ws.close(code, reason)
            return True
        return False

    async def disconnect_owner_devices(self, owner_id: str, code: int = 4001, reason: str = "Owner revoked") -> int:
        async with self._lock:
            device_ids = [dev_id for dev_id, sess in self._sessions.items() if sess.owner_id == owner_id]
        count = 0
        for dev_id in device_ids:
            if await self.disconnect_device(dev_id, code=code, reason=reason):
                count += 1
        return count

    async def _fail_device_inflight(
        self,
        device_id: str,
        code: int,
        message: str,
        session_gen: Optional[int] = None,
    ) -> None:
        async with self._lock:
            to_fail = [
                (req_id, fut)
                for req_id, (dev_id, dev_gen, fut) in self._inflight.items()
                if dev_id == device_id and (session_gen is None or dev_gen == session_gen)
            ]
            for req_id, _ in to_fail:
                self._inflight.pop(req_id, None)
        for _, fut in to_fail:
            if not fut.done():
                fut.set_exception(GatewayError(code, message, http_status=503))

    def get_active_session(
        self,
        device_id: Optional[str] = None,
        owner_id: Optional[str] = None,
        allow_fallback: bool = True,
    ) -> Optional[DeviceSession]:
        if device_id:
            sess = self._sessions.get(device_id)
            if self._is_session_online(sess):
                if owner_id is not None and sess.owner_id != owner_id:
                    return None
                return sess
            return None
        if owner_id is not None:
            active_id = self._active_by_owner.get(owner_id)
            if active_id and active_id in self._sessions:
                sess = self._sessions[active_id]
                if sess.owner_id == owner_id and self._is_session_online(sess):
                    return sess
            if not allow_fallback:
                return None
            for sess in self._sessions.values():
                if sess.owner_id == owner_id and self._is_session_online(sess):
                    return sess
            return None
        if not allow_fallback:
            return None
        for sess in self._sessions.values():
            if self._is_session_online(sess):
                return sess
        return None

    def is_device_online(self, device_id: str, owner_id: str) -> bool:
        sess = self._sessions.get(device_id)
        return self._is_session_online(sess) and sess.owner_id == owner_id  # type: ignore[union-attr]

    def has_online_device(self, owner_id: Optional[str] = None) -> bool:
        return self.get_active_session(owner_id=owner_id) is not None

    def status_snapshot(self) -> Dict[str, Any]:
        session = self.get_active_session()
        online_count = sum(1 for sess in self._sessions.values() if self._is_session_online(sess))
        return {
            "device_online": session is not None,
            "active_sessions": online_count,
            "inflight_requests": len(self._inflight),
            "uptime_sec": self.uptime_sec,
            "active_device_paused": bool(session.paused) if session else False,
            "active_device_jobs": session.active_jobs if session else 0,
            "active_device_queued": session.queued_jobs if session else 0,
        }

    async def handle_bridge_result(
        self,
        bridge_req_id: str,
        payload: Dict[str, Any],
        from_device_id: Optional[str] = None,
    ) -> bool:
        async with self._lock:
            entry = self._inflight.get(bridge_req_id)
            if entry is None:
                return False
            pinned_device_id, _, fut = entry
            if from_device_id is not None and pinned_device_id != from_device_id:
                self._logger.warning(
                    "bridge_result_device_mismatch req_id=%s pinned=%s got=%s",
                    bridge_req_id,
                    pinned_device_id,
                    from_device_id,
                )
                return False
            self._inflight.pop(bridge_req_id, None)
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
        owner_id: Optional[str] = None,
        allow_fallback: bool = True,
        session_id: str = "",
    ) -> Dict[str, Any]:
        session = self.get_active_session(
            device_id=device_id,
            owner_id=owner_id,
            allow_fallback=allow_fallback,
        )
        if session is None or session.ws is None or session.ws.closed:
            self.total_failed += 1
            if device_id and owner_id:
                raise GatewayError(
                    -32002,
                    f"Selected PC agent '{device_id}' for owner '{owner_id}' is offline (no active bridge WebSocket connection)",
                    http_status=503,
                )
            if device_id:
                raise GatewayError(
                    -32002,
                    f"Selected PC agent '{device_id}' is offline (no active bridge WebSocket connection)",
                    http_status=503,
                )
            if owner_id:
                raise GatewayError(
                    -32002,
                    f"PC agent for owner '{owner_id}' is offline (no active bridge WebSocket connection)",
                    http_status=503,
                )
            raise GatewayError(-32002, "PC agent is offline (no active bridge WebSocket connection)", http_status=503)
        if session.paused and method == "tools/call":
            self.total_failed += 1
            raise GatewayError(-32005, "PC agent is currently paused by the user", http_status=503)

        pinned_device_id = session.device_id
        pinned_session_gen = session.session_gen
        ws = session.ws
        async with self._lock:
            if len(self._inflight) >= self.max_concurrent:
                self.total_failed += 1
                raise GatewayError(-32004, f"Too many concurrent requests (limit {self.max_concurrent})", http_status=429)
            bridge_req_id = f"br_{uuid.uuid4().hex}"
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[Dict[str, Any]] = loop.create_future()
            self._inflight[bridge_req_id] = (pinned_device_id, pinned_session_gen, fut)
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
            await ws.send_text(raw)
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
