"""SQLite metadata store for mcp-gateway.

Stores ONLY hashed tokens, pairing code hashes, device/client metadata,
and minimized audit metadata (never full commands, outputs, or file contents).
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from .security import (
    generate_client_token,
    generate_device_token,
    generate_pairing_code,
    hash_secret,
    normalize_pairing_code,
    redact_text,
    verify_secret,
)


def _now_ts() -> int:
    return int(time.time())


@dataclass
class AuthPrincipal:
    principal_type: str  # "device" or "client"
    principal_id: str
    name: str
    scope: str
    token_prefix: str
    expires_at: int


class GatewayStore:
    def __init__(self, db_path: str, secret_key: bytes) -> None:
        self.db_path = db_path
        self.secret_key = secret_key
        self._lock = threading.RLock()
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if os.path.exists(db_path):
            try:
                os.chmod(db_path, 0o600)
            except OSError:
                pass
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    token_prefix TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked_at INTEGER,
                    last_seen_at INTEGER,
                    agent_version TEXT,
                    protocol_version TEXT
                );
                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    token_prefix TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked_at INTEGER,
                    last_seen_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS pairing_codes (
                    code_id TEXT PRIMARY KEY,
                    code_hash TEXT NOT NULL,
                    code_prefix TEXT NOT NULL,
                    label TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used_at INTEGER,
                    used_by_device_id TEXT
                );
                CREATE TABLE IF NOT EXISTS audit_meta (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    level TEXT NOT NULL,
                    category TEXT NOT NULL,
                    request_id TEXT,
                    actor_type TEXT,
                    actor_id TEXT,
                    method TEXT,
                    tool_name TEXT,
                    duration_ms INTEGER,
                    status TEXT,
                    error_code TEXT,
                    detail_summary TEXT
                );
                """
            )
            self._conn.commit()

    # ---- Pairing Codes ----
    def create_pairing_code(self, label: str = "windows-pc", ttl_sec: int = 600) -> Dict[str, Any]:
        code = generate_pairing_code()
        norm = normalize_pairing_code(code)
        now = _now_ts()
        code_id = f"pair_{uuid.uuid4().hex[:12]}"
        code_hash = hash_secret(self.secret_key, norm)
        prefix = code[:4] + "-****"
        expires_at = now + max(60, ttl_sec)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO pairing_codes (code_id, code_hash, code_prefix, label, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (code_id, code_hash, prefix, label[:128], now, expires_at),
            )
            self._conn.commit()
        self.record_audit(
            level="INFO",
            category="pairing",
            status="created",
            detail_summary=f"Created pairing code {prefix} for {label[:64]}",
        )
        return {
            "code_id": code_id,
            "pairing_code": code,
            "code_prefix": prefix,
            "label": label[:128],
            "created_at": now,
            "expires_at": expires_at,
        }

    def exchange_pairing_code(
        self,
        pairing_code: str,
        device_name: str,
        agent_version: str = "",
        protocol_version: str = "2025-03-26",
        token_ttl_days: int = 180,
    ) -> Optional[Dict[str, Any]]:
        norm = normalize_pairing_code(pairing_code)
        if len(norm) < 8:
            return None
        now = _now_ts()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM pairing_codes WHERE used_at IS NULL AND expires_at >= ?",
                (now,),
            ).fetchall()
            matched = None
            for row in rows:
                if verify_secret(self.secret_key, norm, row["code_hash"]):
                    matched = row
                    break
            if matched is None:
                self.record_audit(
                    level="WARN",
                    category="pairing",
                    status="rejected",
                    detail_summary="Invalid or expired pairing code",
                )
                return None

            device_id = f"dev_{uuid.uuid4().hex[:16]}"
            token, token_prefix = generate_device_token()
            token_hash = hash_secret(self.secret_key, token)
            expires_at = now + max(1, token_ttl_days) * 86400

            self._conn.execute(
                "UPDATE pairing_codes SET used_at = ?, used_by_device_id = ? WHERE code_id = ?",
                (now, device_id, matched["code_id"]),
            )
            self._conn.execute(
                """
                INSERT INTO devices (
                    device_id, name, token_hash, token_prefix,
                    created_at, expires_at, last_seen_at, agent_version, protocol_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device_id,
                    (device_name or matched["label"] or "windows-pc")[:128],
                    token_hash,
                    token_prefix,
                    now,
                    expires_at,
                    now,
                    agent_version[:64],
                    protocol_version[:32],
                ),
            )
            self._conn.commit()

        self.record_audit(
            level="INFO",
            category="pairing",
            actor_type="device",
            actor_id=device_id,
            status="paired",
            detail_summary=f"Paired device {device_name[:64]} ({token_prefix})",
        )
        return {
            "device_id": device_id,
            "device_name": (device_name or matched["label"] or "windows-pc")[:128],
            "device_token": token,
            "token_prefix": token_prefix,
            "created_at": now,
            "expires_at": expires_at,
        }

    # ---- Device Auth & Lifecycle ----
    def authenticate_device(self, token: str) -> Optional[AuthPrincipal]:
        if not token or not token.startswith("mcp_dev_"):
            return None
        now = _now_ts()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM devices WHERE revoked_at IS NULL AND expires_at >= ?",
                (now,),
            ).fetchall()
            for row in rows:
                if verify_secret(self.secret_key, token, row["token_hash"]):
                    self._conn.execute(
                        "UPDATE devices SET last_seen_at = ? WHERE device_id = ?",
                        (now, row["device_id"]),
                    )
                    self._conn.commit()
                    return AuthPrincipal(
                        principal_type="device",
                        principal_id=row["device_id"],
                        name=row["name"],
                        scope="device",
                        token_prefix=row["token_prefix"],
                        expires_at=row["expires_at"],
                    )
        return None

    def update_device_seen(self, device_id: str, agent_version: str = "", protocol_version: str = "") -> None:
        now = _now_ts()
        with self._lock:
            if agent_version or protocol_version:
                self._conn.execute(
                    """
                    UPDATE devices
                    SET last_seen_at = ?,
                        agent_version = COALESCE(NULLIF(?, ''), agent_version),
                        protocol_version = COALESCE(NULLIF(?, ''), protocol_version)
                    WHERE device_id = ?
                    """,
                    (now, agent_version[:64], protocol_version[:32], device_id),
                )
            else:
                self._conn.execute(
                    "UPDATE devices SET last_seen_at = ? WHERE device_id = ?",
                    (now, device_id),
                )
            self._conn.commit()

    def list_devices(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT device_id, name, token_prefix, created_at, expires_at,
                       revoked_at, last_seen_at, agent_version, protocol_version
                FROM devices ORDER BY created_at DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def revoke_device(self, device_id: str) -> bool:
        now = _now_ts()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE devices SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL",
                (now, device_id),
            )
            self._conn.commit()
            changed = cur.rowcount > 0
        if changed:
            self.record_audit(
                level="WARN",
                category="auth",
                actor_type="device",
                actor_id=device_id,
                status="revoked",
                detail_summary=f"Revoked device {device_id}",
            )
        return changed

    # ---- Client Auth & Lifecycle ----
    def create_client(self, name: str, scope: str = "workspace-auto", ttl_days: int = 90) -> Dict[str, Any]:
        now = _now_ts()
        client_id = f"cli_{uuid.uuid4().hex[:16]}"
        token, token_prefix = generate_client_token()
        token_hash = hash_secret(self.secret_key, token)
        expires_at = now + max(1, ttl_days) * 86400
        clean_name = (name or "mcp-client")[:128]
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO clients (
                    client_id, name, token_hash, token_prefix, scope,
                    created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (client_id, clean_name, token_hash, token_prefix, scope[:64], now, expires_at),
            )
            self._conn.commit()
        self.record_audit(
            level="INFO",
            category="auth",
            actor_type="client",
            actor_id=client_id,
            status="created",
            detail_summary=f"Created client {clean_name} ({token_prefix})",
        )
        return {
            "client_id": client_id,
            "name": clean_name,
            "client_token": token,
            "token_prefix": token_prefix,
            "scope": scope[:64],
            "created_at": now,
            "expires_at": expires_at,
        }

    def authenticate_client(self, token: str) -> Optional[AuthPrincipal]:
        if not token or not token.startswith("mcp_cli_"):
            return None
        now = _now_ts()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM clients WHERE revoked_at IS NULL AND expires_at >= ?",
                (now,),
            ).fetchall()
            for row in rows:
                if verify_secret(self.secret_key, token, row["token_hash"]):
                    self._conn.execute(
                        "UPDATE clients SET last_seen_at = ? WHERE client_id = ?",
                        (now, row["client_id"]),
                    )
                    self._conn.commit()
                    return AuthPrincipal(
                        principal_type="client",
                        principal_id=row["client_id"],
                        name=row["name"],
                        scope=row["scope"],
                        token_prefix=row["token_prefix"],
                        expires_at=row["expires_at"],
                    )
        return None

    def list_clients(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT client_id, name, token_prefix, scope, created_at, expires_at,
                       revoked_at, last_seen_at
                FROM clients ORDER BY created_at DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def revoke_client(self, client_id: str) -> bool:
        now = _now_ts()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE clients SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL",
                (now, client_id),
            )
            self._conn.commit()
            changed = cur.rowcount > 0
        if changed:
            self.record_audit(
                level="WARN",
                category="auth",
                actor_type="client",
                actor_id=client_id,
                status="revoked",
                detail_summary=f"Revoked client {client_id}",
            )
        return changed

    # ---- Minimized Audit Metadata ----
    def record_audit(
        self,
        level: str = "INFO",
        category: str = "rpc",
        request_id: str = "",
        actor_type: str = "",
        actor_id: str = "",
        method: str = "",
        tool_name: str = "",
        duration_ms: int = 0,
        status: str = "",
        error_code: str = "",
        detail_summary: str = "",
    ) -> None:
        summary = redact_text((detail_summary or "")[:240])
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_meta (
                    ts, level, category, request_id, actor_type, actor_id,
                    method, tool_name, duration_ms, status, error_code, detail_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _now_ts(),
                    level[:16],
                    category[:32],
                    request_id[:64],
                    actor_type[:16],
                    actor_id[:64],
                    method[:64],
                    tool_name[:64],
                    int(duration_ms),
                    status[:32],
                    error_code[:32],
                    summary,
                ),
            )
            self._conn.commit()

    def tail_audit(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, min(500, limit))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_meta ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]
