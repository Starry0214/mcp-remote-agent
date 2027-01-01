"""Thread-safe FIFO resource lease manager with atomic Compare-And-Delete release."""

from __future__ import annotations

import math
import re
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional

_LOCK_KEY_RE = re.compile(r"[A-Za-z0-9:._-]{1,128}")


@dataclass
class LeaseAcquireResult:
    acquired: bool
    lock_key: str
    lease_token: Optional[str] = None
    holder_job_id: Optional[str] = None
    holder_session_id: Optional[str] = None
    retry_after_seconds: Optional[int] = None
    error_code: Optional[str] = None
    message: Optional[str] = None


@dataclass
class _LeaseEntry:
    lock_key: str
    lease_token: str
    holder_job_id: str
    holder_session_id: str
    acquired_mono: float
    expires_mono: Optional[float]  # None for unlimited-timeout jobs


class _Waiter:
    def __init__(
        self,
        lock_key: str,
        job_id_placeholder: str,
        session_id: str,
        ttl_seconds: Optional[float],
    ) -> None:
        self.lock_key = lock_key
        self.job_id_placeholder = job_id_placeholder
        self.session_id = session_id
        self.ttl_seconds = ttl_seconds
        self.event = threading.Event()
        self.canceled = False
        self.granted_entry: Optional[_LeaseEntry] = None


class _KeySlot:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.current: Optional[_LeaseEntry] = None
        self.waiters: Deque[_Waiter] = deque()
        self.removed = False


class ResourceLeaseManager:
    def __init__(self) -> None:
        self._slots_lock = threading.Lock()
        self._slots: Dict[str, _KeySlot] = {}

    @staticmethod
    def is_valid_lock_key(lock_key: Optional[str]) -> bool:
        return bool(lock_key and _LOCK_KEY_RE.fullmatch(lock_key))

    @staticmethod
    def compute_ttl(effective_timeout_seconds: int) -> Optional[float]:
        if effective_timeout_seconds <= 0:
            return None
        return float(effective_timeout_seconds + 60)

    def _get_or_create_slot(self, normalized_key: str) -> _KeySlot:
        k = normalized_key.lower()
        with self._slots_lock:
            slot = self._slots.get(k)
            if slot is None or slot.removed:
                slot = _KeySlot()
                self._slots[k] = slot
            return slot

    def _get_existing_slot(self, normalized_key: str) -> Optional[_KeySlot]:
        k = normalized_key.lower()
        with self._slots_lock:
            slot = self._slots.get(k)
            if slot is None or slot.removed:
                return None
            return slot

    def _try_cleanup_idle_slot(self, normalized_key: str, slot: _KeySlot) -> None:
        # Fixed lock order: _slots_lock -> slot.lock
        k = normalized_key.lower()
        with self._slots_lock:
            with slot.lock:
                self._drain_canceled_waiters_locked(slot)
                if not slot.removed and slot.current is None and not slot.waiters:
                    if self._slots.get(k) is slot:
                        del self._slots[k]
                        slot.removed = True

    @staticmethod
    def _drain_canceled_waiters_locked(slot: _KeySlot) -> None:
        while slot.waiters and slot.waiters[0].canceled:
            slot.waiters.popleft()

    @staticmethod
    def _expire_current_if_needed_locked(slot: _KeySlot, now: float) -> None:
        if slot.current is not None and slot.current.expires_mono is not None and slot.current.expires_mono <= now:
            slot.current = None

    @staticmethod
    def _handoff_to_next_waiter_locked(slot: _KeySlot, now: float) -> bool:
        while slot.waiters:
            nxt = slot.waiters.popleft()
            if nxt.canceled:
                continue
            token = uuid.uuid4().hex
            entry = _LeaseEntry(
                lock_key=nxt.lock_key,
                lease_token=token,
                holder_job_id=nxt.job_id_placeholder,
                holder_session_id=nxt.session_id,
                acquired_mono=now,
                expires_mono=(now + nxt.ttl_seconds) if nxt.ttl_seconds is not None else None,
            )
            slot.current = entry
            nxt.granted_entry = entry
            nxt.event.set()
            return True
        return False

    def acquire(
        self,
        lock_key: str,
        session_id: str,
        job_id_placeholder: str,
        ttl_seconds: Optional[float],
        max_wait_seconds: float = 0.0,
    ) -> LeaseAcquireResult:
        if not self.is_valid_lock_key(lock_key):
            return LeaseAcquireResult(
                acquired=False,
                lock_key=lock_key or "",
                error_code="INVALID_LOCK_KEY",
                message="lock_key 格式非法，仅允许 1-128 位字母、数字及 :._-",
            )

        normalized_key = lock_key
        normalized_session = session_id or ""
        deadline = time.monotonic() + max(0.0, float(max_wait_seconds))

        while True:
            slot = self._get_or_create_slot(normalized_key)
            waiter: Optional[_Waiter] = None
            retry_removed = False

            with slot.lock:
                if slot.removed:
                    retry_removed = True
                else:
                    now = time.monotonic()
                    self._expire_current_if_needed_locked(slot, now)
                    self._drain_canceled_waiters_locked(slot)

                    if slot.current is None and slot.waiters:
                        self._handoff_to_next_waiter_locked(slot, now)
                        self._drain_canceled_waiters_locked(slot)

                    if slot.current is None and not slot.waiters:
                        token = uuid.uuid4().hex
                        slot.current = _LeaseEntry(
                            lock_key=normalized_key,
                            lease_token=token,
                            holder_job_id=job_id_placeholder,
                            holder_session_id=normalized_session,
                            acquired_mono=now,
                            expires_mono=(now + ttl_seconds) if ttl_seconds is not None else None,
                        )
                        return LeaseAcquireResult(
                            acquired=True,
                            lock_key=normalized_key,
                            lease_token=token,
                            holder_job_id=job_id_placeholder,
                            holder_session_id=normalized_session or None,
                        )

                    remaining = deadline - now
                    if remaining <= 0:
                        cur = slot.current
                        if cur is not None and cur.expires_mono is not None:
                            retry_after = max(1, int(math.ceil(cur.expires_mono - now)))
                        else:
                            retry_after = 5
                        return LeaseAcquireResult(
                            acquired=False,
                            lock_key=normalized_key,
                            holder_job_id=cur.holder_job_id if cur else None,
                            holder_session_id=(cur.holder_session_id or None) if cur else None,
                            retry_after_seconds=retry_after,
                            error_code="LOCK_BUSY",
                            message=f"资源锁 {normalized_key} 正被任务 {cur.holder_job_id if cur else 'unknown'} 占用",
                        )

                    waiter = _Waiter(
                        lock_key=normalized_key,
                        job_id_placeholder=job_id_placeholder,
                        session_id=normalized_session,
                        ttl_seconds=ttl_seconds,
                    )
                    slot.waiters.append(waiter)

            if retry_removed:
                continue

            assert waiter is not None
            signaled = waiter.event.wait(timeout=max(0.0, deadline - time.monotonic()))
            should_cleanup = False

            with slot.lock:
                now = time.monotonic()
                if waiter.granted_entry is not None:
                    if signaled:
                        return LeaseAcquireResult(
                            acquired=True,
                            lock_key=normalized_key,
                            lease_token=waiter.granted_entry.lease_token,
                            holder_job_id=waiter.granted_entry.holder_job_id,
                            holder_session_id=waiter.granted_entry.holder_session_id or None,
                        )
                    # Timed out right after atomic handoff: release and relay to next waiter
                    waiter.canceled = True
                    if slot.current is not None and slot.current.lease_token == waiter.granted_entry.lease_token:
                        slot.current = None
                        if not self._handoff_to_next_waiter_locked(slot, now):
                            should_cleanup = True
                else:
                    waiter.canceled = True
                    self._expire_current_if_needed_locked(slot, now)
                    self._drain_canceled_waiters_locked(slot)
                    if slot.current is None:
                        if not self._handoff_to_next_waiter_locked(slot, now) and not slot.waiters:
                            should_cleanup = True

            if should_cleanup:
                self._try_cleanup_idle_slot(normalized_key, slot)

    def bind_job_id(self, lock_key: str, lease_token: str, actual_job_id: str) -> None:
        slot = self._get_existing_slot(lock_key)
        if slot is None:
            return
        with slot.lock:
            if slot.current is not None and slot.current.lease_token == lease_token:
                slot.current.holder_job_id = actual_job_id

    def release(self, lock_key: str, lease_token: str) -> bool:
        if not lock_key or not lease_token:
            return False
        slot = self._get_existing_slot(lock_key)
        if slot is None:
            return False

        should_cleanup = False
        with slot.lock:
            if slot.current is None or slot.current.lease_token != lease_token:
                return False
            slot.current = None
            now = time.monotonic()
            if not self._handoff_to_next_waiter_locked(slot, now):
                self._drain_canceled_waiters_locked(slot)
                should_cleanup = not slot.waiters

        if should_cleanup:
            self._try_cleanup_idle_slot(lock_key, slot)
        return True
