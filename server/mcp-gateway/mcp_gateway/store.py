"""SQLite metadata store for mcp-gateway.

Stores ONLY hashed tokens, pairing code hashes, device/client metadata,
and minimized audit metadata (never full commands, outputs, or file contents).
"""

from __future__ import annotations

import os
import re
import secrets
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

DEFAULT_OWNER_ID = "default"
_OWNER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def normalize_owner_id(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9._-]+", "-", (raw or "").strip().lower()).strip("-._")
    if not slug or not _OWNER_ID_RE.match(slug):
        return f"own_{uuid.uuid4().hex[:8]}"
    return slug[:64]


def _read_password_file(path: str) -> str:
    if not path or not os.path.isfile(path):
        return ""
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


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
    owner_id: str = DEFAULT_OWNER_ID


class GatewayStore:
    def __init__(
        self,
        db_path: str,
        secret_key: bytes,
        default_owner_password_file: str = "",
        default_owner_password: str = "",
    ) -> None:
        self.db_path = db_path
        self.secret_key = secret_key
        self._default_owner_password_file = default_owner_password_file
        self._default_owner_password = (default_owner_password or "").strip()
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

    def _ensure_column_locked(self, table: str, column: str, coldef: str) -> None:
        cols = {row[1] for row in self._conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {coldef}")

    def _table_exists_locked(self, table: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
            (table,),
        ).fetchone()
        return row is not None

    def _seed_default_owner_password(self) -> str:
        if self._default_owner_password:
            return self._default_owner_password
        pw = _read_password_file(self._default_owner_password_file)
        if pw:
            return pw
        sibling = str(Path(self.db_path).parent / "oauth-approval-password.txt")
        pw = _read_password_file(sibling)
        if pw:
            return pw
        return os.environ.get("MCP_GATEWAY_OAUTH_PASSWORD", "").strip()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS owners (
                    owner_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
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
                    protocol_version TEXT,
                    owner_id TEXT NOT NULL DEFAULT 'default'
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
                    last_seen_at INTEGER,
                    owner_id TEXT NOT NULL DEFAULT 'default'
                );
                CREATE TABLE IF NOT EXISTS pairing_codes (
                    code_id TEXT PRIMARY KEY,
                    code_hash TEXT NOT NULL,
                    code_prefix TEXT NOT NULL,
                    label TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used_at INTEGER,
                    used_by_device_id TEXT,
                    owner_id TEXT NOT NULL DEFAULT 'default'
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
            # Idempotent migration for existing databases without owner_id
            for tbl in ("devices", "clients", "pairing_codes"):
                self._ensure_column_locked(tbl, "owner_id", f"TEXT NOT NULL DEFAULT '{DEFAULT_OWNER_ID}'")
                self._conn.execute(
                    f"UPDATE {tbl} SET owner_id = ? WHERE owner_id IS NULL OR owner_id = ''",
                    (DEFAULT_OWNER_ID,),
                )
            for otbl in ("oauth_codes", "oauth_access_tokens", "oauth_refresh_tokens"):
                if self._table_exists_locked(otbl):
                    self._ensure_column_locked(otbl, "owner_id", f"TEXT NOT NULL DEFAULT '{DEFAULT_OWNER_ID}'")
                    self._conn.execute(
                        f"UPDATE {otbl} SET owner_id = ? WHERE owner_id IS NULL OR owner_id = ''",
                        (DEFAULT_OWNER_ID,),
                    )

            # Ensure default owner 'default' exists and seed password_hash if empty
            now = _now_ts()
            row = self._conn.execute(
                "SELECT owner_id, password_hash FROM owners WHERE owner_id = ?",
                (DEFAULT_OWNER_ID,),
            ).fetchone()
            seed_pw = self._seed_default_owner_password()
            if row is None:
                pw_hash = hash_secret(self.secret_key, seed_pw) if seed_pw else ""
                self._conn.execute(
                    "INSERT INTO owners (owner_id, name, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    (DEFAULT_OWNER_ID, DEFAULT_OWNER_ID, pw_hash, now),
                )
            elif not row["password_hash"] and seed_pw:
                pw_hash = hash_secret(self.secret_key, seed_pw)
                self._conn.execute(
                    "UPDATE owners SET password_hash = ? WHERE owner_id = ?",
                    (pw_hash, DEFAULT_OWNER_ID),
                )
            self._conn.commit()

    # ---- Owners ----
    def create_owner(
        self,
        name: str,
        owner_id: Optional[str] = None,
        password: Optional[str] = None,
    ) -> Dict[str, Any]:
        clean_name = (name or "").strip()[:128]
        if not clean_name:
            raise ValueError("Owner name must not be empty")
        oid = owner_id.strip().lower() if owner_id else normalize_owner_id(clean_name)
        if not _OWNER_ID_RE.match(oid):
            raise ValueError(f"Invalid owner_id: {oid!r} (use lowercase letters, digits, '.', '_', '-')")
        plain_pw = (password if password is not None else secrets.token_urlsafe(24)).strip()
        if not plain_pw:
            raise ValueError("Owner password must not be empty")
        pw_hash = hash_secret(self.secret_key, plain_pw)
        now = _now_ts()
        with self._lock:
            exists = self._conn.execute("SELECT 1 FROM owners WHERE owner_id = ?", (oid,)).fetchone()
            if exists is not None:
                raise ValueError(f"Owner '{oid}' already exists")
            self._conn.execute(
                "INSERT INTO owners (owner_id, name, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (oid, clean_name, pw_hash, now),
            )
            self._conn.commit()
        self.record_audit(
            level="INFO",
            category="owner",
            actor_type="owner",
            actor_id=oid,
            status="created",
            detail_summary=f"Created owner {oid} ({clean_name[:64]})",
        )
        return {
            "owner_id": oid,
            "name": clean_name,
            "password": plain_pw,
            "created_at": now,
        }

    def get_owner(self, owner_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT owner_id, name, created_at, revoked_at,
                       CASE WHEN password_hash != '' THEN 1 ELSE 0 END AS has_password
                FROM owners WHERE owner_id = ?
                """,
                (owner_id,),
            ).fetchone()
            if row is None:
                return None
            out = dict(row)
            out["has_password"] = bool(out["has_password"])
            return out

    def list_owners(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT owner_id, name, created_at, revoked_at,
                       CASE WHEN password_hash != '' THEN 1 ELSE 0 END AS has_password
                FROM owners ORDER BY created_at ASC, owner_id ASC
                """
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["has_password"] = bool(d["has_password"])
                out.append(d)
            return out

    def rotate_owner_password(self, owner_id: str, new_password: Optional[str] = None) -> Optional[Dict[str, Any]]:
        plain_pw = (new_password if new_password is not None else secrets.token_urlsafe(24)).strip()
        if not plain_pw:
            raise ValueError("Owner password must not be empty")
        pw_hash = hash_secret(self.secret_key, plain_pw)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE owners SET password_hash = ? WHERE owner_id = ? AND revoked_at IS NULL",
                (pw_hash, owner_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        self.record_audit(
            level="WARN",
            category="owner",
            actor_type="owner",
            actor_id=owner_id,
            status="password_rotated",
            detail_summary=f"Rotated approval password for owner {owner_id}",
        )
        return {"owner_id": owner_id, "password": plain_pw}

    def revoke_owner(self, owner_id: str) -> bool:
        now = _now_ts()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE owners SET revoked_at = ? WHERE owner_id = ? AND revoked_at IS NULL",
                (now, owner_id),
            )
            self._conn.commit()
            changed = cur.rowcount > 0
        if changed:
            self.record_audit(
                level="WARN",
                category="owner",
                actor_type="owner",
                actor_id=owner_id,
                status="revoked",
                detail_summary=f"Revoked owner {owner_id}",
            )
        return changed

    def _require_active_owner_locked(self, owner_id: str) -> str:
        oid = (owner_id or "").strip()
        if not oid:
            raise ValueError("owner_id is required")
        row = self._conn.execute(
            "SELECT owner_id, revoked_at FROM owners WHERE owner_id = ?",
            (oid,),
        ).fetchone()
        if row is None:
            raise ValueError(f"Unknown owner: {oid}")
        if row["revoked_at"] is not None:
            raise ValueError(f"Owner '{oid}' is revoked")
        return oid

    def verify_owner_password(self, password: str) -> Optional[Dict[str, Any]]:
        clean = (password or "").strip()
        if not clean:
            return None
        with self._lock:
            rows = self._conn.execute(
                "SELECT owner_id, name, password_hash FROM owners WHERE revoked_at IS NULL AND password_hash != ''"
            ).fetchall()
        matched: Optional[Dict[str, Any]] = None
        for row in rows:
            if verify_secret(self.secret_key, clean, row["password_hash"]) and matched is None:
                matched = {"owner_id": row["owner_id"], "name": row["name"]}
        return matched

    # ---- Pairing Codes ----
    def create_pairing_code(
        self,
        label: str = "windows-pc",
        ttl_sec: int = 600,
        owner_id: str = DEFAULT_OWNER_ID,
    ) -> Dict[str, Any]:
        code = generate_pairing_code()
        norm = normalize_pairing_code(code)
        now = _now_ts()
        code_id = f"pair_{uuid.uuid4().hex[:12]}"
        code_hash = hash_secret(self.secret_key, norm)
        prefix = code[:4] + "-****"
        expires_at = now + max(60, ttl_sec)
        with self._lock:
            oid = self._require_active_owner_locked(owner_id)
            self._conn.execute(
                """
                INSERT INTO pairing_codes (code_id, code_hash, code_prefix, label, created_at, expires_at, owner_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (code_id, code_hash, prefix, label[:128], now, expires_at, oid),
            )
            self._conn.commit()
        self.record_audit(
            level="INFO",
            category="pairing",
            status="created",
            detail_summary=f"Created pairing code {prefix} for {label[:64]} owner={oid}",
        )
        return {
            "code_id": code_id,
            "pairing_code": code,
            "code_prefix": prefix,
            "label": label[:128],
            "owner_id": oid,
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

            oid = matched["owner_id"] or DEFAULT_OWNER_ID
            owner_row = self._conn.execute(
                "SELECT revoked_at FROM owners WHERE owner_id = ?",
                (oid,),
            ).fetchone()
            if owner_row is None or owner_row["revoked_at"] is not None:
                self.record_audit(
                    level="WARN",
                    category="pairing",
                    status="rejected",
                    detail_summary=f"Pairing code rejected: owner {oid} missing or revoked",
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
                    created_at, expires_at, last_seen_at, agent_version, protocol_version, owner_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    oid,
                ),
            )
            self._conn.commit()

        self.record_audit(
            level="INFO",
            category="pairing",
            actor_type="device",
            actor_id=device_id,
            status="paired",
            detail_summary=f"Paired device {device_name[:64]} owner={oid} ({token_prefix})",
        )
        return {
            "device_id": device_id,
            "device_name": (device_name or matched["label"] or "windows-pc")[:128],
            "device_token": token,
            "token_prefix": token_prefix,
            "owner_id": oid,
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
                """
                SELECT d.*
                FROM devices d
                JOIN owners o ON o.owner_id = d.owner_id
                WHERE d.revoked_at IS NULL AND d.expires_at >= ? AND o.revoked_at IS NULL
                """,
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
                        owner_id=row["owner_id"] or DEFAULT_OWNER_ID,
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
                SELECT device_id, owner_id, name, token_prefix, created_at, expires_at,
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
    def create_client(
        self,
        name: str,
        scope: str = "workspace-auto",
        ttl_days: int = 90,
        owner_id: str = DEFAULT_OWNER_ID,
    ) -> Dict[str, Any]:
        now = _now_ts()
        client_id = f"cli_{uuid.uuid4().hex[:16]}"
        token, token_prefix = generate_client_token()
        token_hash = hash_secret(self.secret_key, token)
        expires_at = now + max(1, ttl_days) * 86400
        clean_name = (name or "mcp-client")[:128]
        with self._lock:
            oid = self._require_active_owner_locked(owner_id)
            self._conn.execute(
                """
                INSERT INTO clients (
                    client_id, name, token_hash, token_prefix, scope,
                    created_at, expires_at, owner_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (client_id, clean_name, token_hash, token_prefix, scope[:64], now, expires_at, oid),
            )
            self._conn.commit()
        self.record_audit(
            level="INFO",
            category="auth",
            actor_type="client",
            actor_id=client_id,
            status="created",
            detail_summary=f"Created client {clean_name} owner={oid} ({token_prefix})",
        )
        return {
            "client_id": client_id,
            "name": clean_name,
            "client_token": token,
            "token_prefix": token_prefix,
            "scope": scope[:64],
            "owner_id": oid,
            "created_at": now,
            "expires_at": expires_at,
        }

    def authenticate_client(self, token: str) -> Optional[AuthPrincipal]:
        if not token or not token.startswith("mcp_cli_"):
            return None
        now = _now_ts()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT c.*
                FROM clients c
                JOIN owners o ON o.owner_id = c.owner_id
                WHERE c.revoked_at IS NULL AND c.expires_at >= ? AND o.revoked_at IS NULL
                """,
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
                        owner_id=row["owner_id"] or DEFAULT_OWNER_ID,
                    )
        return None

    def list_clients(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT client_id, owner_id, name, token_prefix, scope, created_at, expires_at,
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
