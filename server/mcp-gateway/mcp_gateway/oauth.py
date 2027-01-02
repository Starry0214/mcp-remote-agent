"""OAuth 2.1 authorization server for the standalone mcp-gateway.

Implements the subset required by Gemini custom MCP connectors, modeled after
the existing dsh-mcp OAuth server:
  * RFC 9728 protected-resource metadata
  * RFC 8414 authorization-server metadata
  * RFC 7591 dynamic client registration (none / client_secret_basic / client_secret_post)
  * Authorization code + PKCE (S256) with owner-password consent
  * Refresh-token rotation and RFC 7009 revocation

Clients, authorization codes and tokens are persisted in the gateway SQLite DB;
only HMAC hashes of secrets/tokens are stored.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, unquote_plus, urlencode, urlsplit, urlunsplit

from .security import hash_secret, mask_token, verify_secret
from .store import AuthPrincipal, DEFAULT_OWNER_ID

SCOPE = "mcp"
MCP_CLIENT_SCOPE = "workspace-auto"


class OAuthError(Exception):
    def __init__(self, status: int, error: str, description: str = "") -> None:
        super().__init__("%s: %s" % (error, description))
        self.status = status
        self.error = error
        self.description = description


class AuthorizeError(Exception):
    def __init__(self, error: str, description: str, redirect_uri: Optional[str] = None, state: Optional[str] = None) -> None:
        super().__init__("%s: %s" % (error, description))
        self.error = error
        self.description = description
        self.redirect_uri = redirect_uri
        self.state = state


def append_query(uri: str, extra: Dict[str, Any]) -> str:
    parts = urlsplit(uri)
    query = parse_qs(parts.query, keep_blank_values=True)
    pairs = []
    for key, values in query.items():
        for value in values:
            pairs.append((key, value))
    for key, value in extra.items():
        if value is not None:
            pairs.append((key, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))


def html_escape(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


class OAuthService:
    """SQLite-backed OAuth 2.1 authorization server for mcp-gateway."""

    def __init__(
        self,
        db_path: str,
        secret_key: bytes,
        public_base_url: str,
        path_prefix: str,
        password_file: str,
    ) -> None:
        origin = public_base_url.rstrip("/")
        prefix = "" if path_prefix in ("", "/") else "/" + path_prefix.strip("/")
        self.origin = origin
        self.public_base = origin + prefix
        self.issuer = self.public_base
        self.resource = self.public_base + "/mcp"
        resource_parts = urlsplit(self.resource)
        self.resource_metadata_url = "%s://%s/.well-known/oauth-protected-resource%s" % (
            resource_parts.scheme, resource_parts.netloc, resource_parts.path)
        # Host-aware public bases: let the same gateway serve OAuth discovery under
        # additional allow-listed hostnames (e.g. a host not already claimed in Gemini).
        self._bases_by_host: Dict[str, str] = {}
        self._register_base(self.public_base)
        extra = os.environ.get("MCP_GATEWAY_OAUTH_EXTRA_BASES", "")
        for item in extra.split(","):
            value = item.strip().rstrip("/")
            if value:
                self._register_base(value)
        self.scope = SCOPE
        self.secret_key = secret_key
        self.db_path = db_path
        self.password_file = password_file
        self.password = os.environ.get("MCP_GATEWAY_OAUTH_PASSWORD", "").strip()
        self.access_ttl = int(float(os.environ.get("MCP_GATEWAY_OAUTH_ACCESS_TTL", "604800")))
        self.refresh_ttl = int(float(os.environ.get("MCP_GATEWAY_OAUTH_REFRESH_TTL", "7776000")))
        self.code_ttl = 300
        self.pending_ttl = 900
        self._lock = threading.RLock()
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._init_schema()
        except Exception:
            self._conn.close()
            raise

    def _ensure_column_locked(self, table: str, column: str, coldef: str) -> None:
        cols = {row[1] for row in self._conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {coldef}")

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS owners (
                    owner_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_name TEXT NOT NULL,
                    redirect_uris TEXT NOT NULL,
                    token_endpoint_auth_method TEXT NOT NULL,
                    secret_hash TEXT,
                    issued_at INTEGER NOT NULL,
                    last_used_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used_at INTEGER,
                    owner_id TEXT NOT NULL DEFAULT 'default'
                );
                CREATE TABLE IF NOT EXISTS oauth_access_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    token_prefix TEXT NOT NULL,
                    issued_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked_at INTEGER,
                    owner_id TEXT NOT NULL DEFAULT 'default'
                );
                CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    issued_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked_at INTEGER,
                    rotated_at INTEGER,
                    owner_id TEXT NOT NULL DEFAULT 'default'
                );
                """
            )
            for tbl in ("oauth_codes", "oauth_access_tokens", "oauth_refresh_tokens"):
                self._ensure_column_locked(tbl, "owner_id", f"TEXT NOT NULL DEFAULT '{DEFAULT_OWNER_ID}'")
                self._conn.execute(
                    f"UPDATE {tbl} SET owner_id = ? WHERE owner_id IS NULL OR owner_id = ''",
                    (DEFAULT_OWNER_ID,),
                )
            now = self._now()
            row = self._conn.execute(
                "SELECT owner_id, password_hash FROM owners WHERE owner_id = ?",
                (DEFAULT_OWNER_ID,),
            ).fetchone()
            seed_pw = self._current_password()
            if row is None:
                pw_hash = self._hash(seed_pw) if seed_pw else ""
                self._conn.execute(
                    "INSERT INTO owners (owner_id, name, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    (DEFAULT_OWNER_ID, DEFAULT_OWNER_ID, pw_hash, now),
                )
            elif not row["password_hash"] and seed_pw:
                self._conn.execute(
                    "UPDATE owners SET password_hash = ? WHERE owner_id = ?",
                    (self._hash(seed_pw), DEFAULT_OWNER_ID),
                )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _now(self) -> int:
        return int(time.time())

    def _hash(self, value: str) -> str:
        return hash_secret(self.secret_key, value)

    def _purge_locked(self, now: int) -> None:
        for key in [k for k, v in self._pending.items() if v.get("expires_at", 0) <= now]:
            self._pending.pop(key, None)
        self._conn.execute("DELETE FROM oauth_codes WHERE expires_at <= ?", (now,))
        self._conn.execute("DELETE FROM oauth_access_tokens WHERE expires_at <= ?", (now,))
        self._conn.execute("DELETE FROM oauth_refresh_tokens WHERE expires_at <= ?", (now,))
        self._conn.commit()

    # ---- host-aware public base selection --------------------------------
    def _register_base(self, base: str) -> None:
        parts = urlsplit(base.rstrip("/"))
        host = (parts.hostname or "").lower()
        if host and parts.scheme in ("http", "https"):
            self._bases_by_host[host] = base.rstrip("/")

    def base_for_host(self, host: str) -> str:
        raw = (host or "").strip().lower()
        if raw.startswith("["):
            name = raw[1:].split("]", 1)[0]
        else:
            name = raw.split(":", 1)[0]
        return self._bases_by_host.get(name, self.public_base)

    def resource_metadata_url_for(self, base: Optional[str] = None) -> str:
        resource = (base or self.public_base).rstrip("/") + "/mcp"
        parts = urlsplit(resource)
        return "%s://%s/.well-known/oauth-protected-resource%s" % (
            parts.scheme, parts.netloc, parts.path)

    # ---- discovery metadata ---------------------------------------------
    def protected_resource_metadata(self, base: Optional[str] = None) -> Dict[str, Any]:
        base = (base or self.public_base).rstrip("/")
        return {
            "resource": base + "/mcp",
            "authorization_servers": [base],
            "scopes_supported": [self.scope],
            "bearer_methods_supported": ["header"],
            "resource_name": "McpAgent Remote MCP",
        }

    def as_metadata(self, base: Optional[str] = None) -> Dict[str, Any]:
        base = (base or self.public_base).rstrip("/")
        return {
            "issuer": base,
            "authorization_endpoint": base + "/oauth/authorize",
            "token_endpoint": base + "/oauth/token",
            "registration_endpoint": base + "/oauth/register",
            "revocation_endpoint": base + "/oauth/revoke",
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": [self.scope],
        }

    # ---- redirect URI validation / client registration ------------------
    def _validate_redirect_uri(self, uri: Any) -> None:
        if not isinstance(uri, str) or not uri or len(uri) > 2000:
            raise OAuthError(400, "invalid_redirect_uri", "redirect_uri is invalid")
        parts = urlsplit(uri)
        if not parts.scheme or parts.fragment:
            raise OAuthError(400, "invalid_redirect_uri", "redirect_uri must be absolute and contain no fragment")
        scheme = parts.scheme.lower()
        if scheme == "https":
            return
        if scheme == "http":
            if parts.hostname in ("localhost", "127.0.0.1", "::1"):
                return
            raise OAuthError(400, "invalid_redirect_uri", "http redirect_uri only allowed for loopback hosts")
        if scheme in ("javascript", "data", "file", "vbscript"):
            raise OAuthError(400, "invalid_redirect_uri", "unsupported redirect_uri scheme")
        # Native/private-use URI scheme (RFC 8252).
        if len(scheme) >= 2:
            return
        raise OAuthError(400, "invalid_redirect_uri", "unsupported redirect_uri scheme")

    def register_client(self, meta: Any) -> Dict[str, Any]:
        if not isinstance(meta, dict):
            raise OAuthError(400, "invalid_client_metadata", "registration metadata must be a JSON object")
        redirect_uris = meta.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris:
            raise OAuthError(400, "invalid_redirect_uri", "redirect_uris must be a non-empty array")
        if len(redirect_uris) > 20:
            raise OAuthError(400, "invalid_redirect_uri", "too many redirect_uris")
        for uri in redirect_uris:
            self._validate_redirect_uri(uri)
        method = meta.get("token_endpoint_auth_method") or "none"
        if method not in ("none", "client_secret_post", "client_secret_basic"):
            raise OAuthError(400, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
        client_id = "mcpgw_" + secrets.token_urlsafe(18)
        client_secret = ("mcp_ocs_" + secrets.token_urlsafe(32)) if method != "none" else None
        now = self._now()
        client_name = str(meta.get("client_name") or "")[:200]
        try:
            redirect_json = json.dumps(list(redirect_uris), ensure_ascii=False)
        except Exception:
            raise OAuthError(400, "invalid_redirect_uri", "redirect_uris must be strings")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO oauth_clients (client_id, client_name, redirect_uris, token_endpoint_auth_method, secret_hash, issued_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (client_id, client_name, redirect_json, method,
                 self._hash(client_secret) if client_secret else None, now),
            )
            self._conn.commit()
        resp: Dict[str, Any] = {
            "client_id": client_id,
            "client_id_issued_at": now,
            "redirect_uris": list(redirect_uris),
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": method,
            "scope": self.scope,
        }
        if client_secret:
            resp["client_secret"] = client_secret
            resp["client_secret_expires_at"] = 0
        for key in ("client_name", "client_uri", "logo_uri", "software_id", "software_version"):
            if isinstance(meta.get(key), str) and meta[key]:
                resp[key] = meta[key][:200]
        return resp

    def _get_client_locked(self, client_id: str) -> Optional[Dict[str, Any]]:
        if not client_id:
            return None
        row = self._conn.execute("SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,)).fetchone()
        if row is None:
            return None
        client = dict(row)
        try:
            client["redirect_uris"] = json.loads(client["redirect_uris"])
        except Exception:
            client["redirect_uris"] = []
        return client

    def get_client(self, client_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._get_client_locked(client_id)

    # ---- authorization request / consent --------------------------------
    def prepare_authorize(self, params: Dict[str, str], base: Optional[str] = None) -> Dict[str, Any]:
        base = (base or self.public_base).rstrip("/")
        expected_resource = base + "/mcp"
        cid = params.get("client_id") or ""
        state = params.get("state")
        with self._lock:
            now = self._now()
            self._purge_locked(now)
            client = self._get_client_locked(cid)
        if not client:
            raise AuthorizeError("invalid_client", "未知或缺少 client_id，请关闭此页并回到 Gemini 重新发起连接")
        redirect_uri = params.get("redirect_uri") or ""
        if not redirect_uri and len(client["redirect_uris"]) == 1:
            redirect_uri = client["redirect_uris"][0]
        if redirect_uri not in client["redirect_uris"]:
            raise AuthorizeError("invalid_request", "redirect_uri 未在客户端注册", None, state)

        def fail(error: str, message: str) -> None:
            raise AuthorizeError(error, message, redirect_uri, state)

        if (params.get("response_type") or "") != "code":
            fail("unsupported_response_type", "response_type 必须为 code")
        challenge = params.get("code_challenge") or ""
        method = params.get("code_challenge_method") or ""
        if not challenge or method != "S256":
            fail("invalid_request", "必须使用 PKCE S256")
        if len(challenge) > 128:
            fail("invalid_request", "code_challenge 过长")
        resource = params.get("resource") or expected_resource
        if not (resource == expected_resource or resource == base or resource.startswith(base + "/")):
            fail("invalid_target", "resource 参数与本 MCP 服务不匹配")
        # Advertise only `mcp`; tolerate clients echoing `offline_access` or other
        # non-privileged markers, and mint the single supported scope.
        scope = self.scope
        rid = "oauth_req_" + secrets.token_urlsafe(18)
        rec = {
            "request_id": rid,
            "client_id": cid,
            "client_name": client.get("client_name") or cid,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": scope,
            "resource": expected_resource,
            "expires_at": now + self.pending_ttl,
        }
        with self._lock:
            self._pending[rid] = rec
        return dict(rec)

    def _current_password(self) -> str:
        if self.password_file and os.path.isfile(self.password_file):
            try:
                with open(self.password_file, encoding="utf-8") as fh:
                    value = fh.read().strip()
                if value:
                    self.password = value
            except OSError:
                pass
        return self.password or ""

    def _match_owner_password_locked(self, password: str) -> tuple[bool, Optional[str]]:
        """Verify password against active owners' HMAC hashes (constant-time).

        Returns (any_password_configured, matched_owner_id).
        """
        rows = self._conn.execute(
            "SELECT owner_id, password_hash FROM owners WHERE revoked_at IS NULL AND password_hash != ''"
        ).fetchall()
        if not rows:
            seed_pw = self._current_password()
            if seed_pw:
                pw_hash = self._hash(seed_pw)
                now = self._now()
                existing = self._conn.execute(
                    "SELECT owner_id, revoked_at FROM owners WHERE owner_id = ?",
                    (DEFAULT_OWNER_ID,),
                ).fetchone()
                if existing is None:
                    self._conn.execute(
                        "INSERT INTO owners (owner_id, name, password_hash, created_at) VALUES (?, ?, ?, ?)",
                        (DEFAULT_OWNER_ID, DEFAULT_OWNER_ID, pw_hash, now),
                    )
                    self._conn.commit()
                elif existing["revoked_at"] is None:
                    self._conn.execute(
                        "UPDATE owners SET password_hash = ? WHERE owner_id = ?",
                        (pw_hash, DEFAULT_OWNER_ID),
                    )
                    self._conn.commit()
                rows = self._conn.execute(
                    "SELECT owner_id, password_hash FROM owners WHERE revoked_at IS NULL AND password_hash != ''"
                ).fetchall()
        if not rows:
            return False, None
        clean = (password or "").strip()
        if not clean:
            return True, None
        matched_owner: Optional[str] = None
        for row in rows:
            if verify_secret(self.secret_key, clean, row["password_hash"]) and matched_owner is None:
                matched_owner = row["owner_id"]
        return True, matched_owner

    def decide_pending(self, request_id: str, password: str, decision: str):
        with self._lock:
            now = self._now()
            for key in [k for k, v in self._pending.items() if v.get("expires_at", 0) <= now]:
                self._pending.pop(key, None)
            rec = self._pending.get(request_id)
            if not rec:
                raise AuthorizeError("invalid_request", "授权请求不存在或已过期，请回到 Gemini 重新发起连接")
            if decision != "approve":
                self._pending.pop(request_id, None)
                return "deny", dict(rec)
            configured, owner_id = self._match_owner_password_locked(password)
            if not configured:
                raise AuthorizeError("server_error", "OAuth 审批口令尚未配置（请先为 owner 配置口令）")
            if not owner_id:
                return "bad_password", dict(rec)
            self._pending.pop(request_id, None)
            code = "mcp_oac_" + secrets.token_urlsafe(32)
            self._conn.execute(
                """
                INSERT INTO oauth_codes (code_hash, client_id, redirect_uri, code_challenge, scope, resource, expires_at, owner_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (self._hash(code), rec["client_id"], rec["redirect_uri"], rec["code_challenge"],
                 rec.get("scope") or self.scope, rec.get("resource") or self.resource, now + self.code_ttl, owner_id),
            )
            self._conn.commit()
            out = dict(rec)
            out["code"] = code
            out["owner_id"] = owner_id
            return "approve", out

    # ---- token endpoint -------------------------------------------------
    def _auth_client(self, form: Dict[str, str], headers: Dict[str, str]) -> Dict[str, Any]:
        cid = form.get("client_id") or ""
        secret = form.get("client_secret") or ""
        auth = headers.get("authorization") or headers.get("Authorization") or ""
        if auth.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(auth.split(None, 1)[1]).decode("utf-8")
                basic_id, basic_secret = decoded.split(":", 1)
                if not cid:
                    cid = unquote_plus(basic_id)
                if not secret:
                    secret = unquote_plus(basic_secret)
            except Exception:
                raise OAuthError(401, "invalid_client", "invalid Basic Authorization header")
        if not cid:
            raise OAuthError(401, "invalid_client", "missing client_id")
        client = self.get_client(cid)
        if not client:
            raise OAuthError(401, "invalid_client", "unknown client_id")
        method = client.get("token_endpoint_auth_method") or "none"
        if method != "none":
            expected = client.get("secret_hash")
            if not secret or not expected or not hmac.compare_digest(self._hash(secret), expected):
                raise OAuthError(401, "invalid_client", "client authentication failed")
        return client

    def _issue_tokens(self, client_id: str, scope: str, resource: str, owner_id: str = DEFAULT_OWNER_ID) -> Dict[str, Any]:
        now = self._now()
        oid = owner_id or DEFAULT_OWNER_ID
        access_token = "mcp_oat_" + secrets.token_urlsafe(32)
        refresh_token = "mcp_ort_" + secrets.token_urlsafe(32)
        with self._lock:
            self._purge_locked(now)
            self._conn.execute(
                """
                INSERT INTO oauth_access_tokens (token_hash, client_id, scope, resource, token_prefix, issued_at, expires_at, owner_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (self._hash(access_token), client_id, scope, resource, mask_token(access_token), now, now + self.access_ttl, oid),
            )
            self._conn.execute(
                """
                INSERT INTO oauth_refresh_tokens (token_hash, client_id, scope, resource, issued_at, expires_at, owner_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (self._hash(refresh_token), client_id, scope, resource, now, now + self.refresh_ttl, oid),
            )
            self._conn.commit()
        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": self.access_ttl,
            "refresh_token": refresh_token,
            "scope": scope,
        }

    def token_request(self, form: Dict[str, str], headers: Dict[str, str]) -> Dict[str, Any]:
        grant_type = form.get("grant_type") or ""
        if grant_type == "authorization_code":
            client = self._auth_client(form, headers)
            code = form.get("code") or ""
            if not code:
                raise OAuthError(400, "invalid_grant", "missing code")
            code_hash = self._hash(code)
            with self._lock:
                now = self._now()
                self._purge_locked(now)
                row = self._conn.execute("SELECT * FROM oauth_codes WHERE code_hash = ?", (code_hash,)).fetchone()
                if row is None:
                    raise OAuthError(400, "invalid_grant", "unknown or expired authorization code")
                if row["used_at"] is not None:
                    raise OAuthError(400, "invalid_grant", "authorization code already used")
                if row["expires_at"] <= now:
                    raise OAuthError(400, "invalid_grant", "unknown or expired authorization code")
                if row["client_id"] != client["client_id"]:
                    raise OAuthError(400, "invalid_grant", "authorization code was issued to another client")
                if (form.get("redirect_uri") or "") != row["redirect_uri"]:
                    raise OAuthError(400, "invalid_grant", "redirect_uri mismatch")
                verifier = form.get("code_verifier") or ""
                if not verifier:
                    raise OAuthError(400, "invalid_grant", "missing code_verifier")
                try:
                    challenge = base64.urlsafe_b64encode(
                        hashlib.sha256(verifier.encode("ascii")).digest()
                    ).rstrip(b"=").decode("ascii")
                except Exception:
                    raise OAuthError(400, "invalid_grant", "invalid code_verifier")
                if not hmac.compare_digest(challenge, row["code_challenge"]):
                    raise OAuthError(400, "invalid_grant", "PKCE verification failed")
                cur = self._conn.execute("UPDATE oauth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL", (now, code_hash))
                if cur.rowcount != 1:
                    raise OAuthError(400, "invalid_grant", "authorization code already used")
                self._conn.commit()
                scope = row["scope"] or self.scope
                resource = row["resource"] or self.resource
                owner_id = row["owner_id"] or DEFAULT_OWNER_ID
            return self._issue_tokens(client["client_id"], scope, resource, owner_id=owner_id)
        if grant_type == "refresh_token":
            client = self._auth_client(form, headers)
            refresh_token = form.get("refresh_token") or ""
            if not refresh_token:
                raise OAuthError(400, "invalid_grant", "missing refresh_token")
            refresh_hash = self._hash(refresh_token)
            with self._lock:
                now = self._now()
                self._purge_locked(now)
                row = self._conn.execute("SELECT * FROM oauth_refresh_tokens WHERE token_hash = ?", (refresh_hash,)).fetchone()
                if row is None or row["revoked_at"] is not None or row["rotated_at"] is not None or row["expires_at"] <= now:
                    raise OAuthError(400, "invalid_grant", "invalid or expired refresh_token")
                if row["client_id"] != client["client_id"]:
                    raise OAuthError(400, "invalid_grant", "refresh_token was issued to another client")
                cur = self._conn.execute(
                    "UPDATE oauth_refresh_tokens SET rotated_at = ? WHERE token_hash = ? AND rotated_at IS NULL AND revoked_at IS NULL",
                    (now, refresh_hash),
                )
                if cur.rowcount != 1:
                    raise OAuthError(400, "invalid_grant", "invalid or expired refresh_token")
                owner_id = row["owner_id"] or DEFAULT_OWNER_ID
                orow = self._conn.execute(
                    "SELECT revoked_at FROM owners WHERE owner_id = ?",
                    (owner_id,),
                ).fetchone()
                if orow is None or orow["revoked_at"] is not None:
                    raise OAuthError(400, "invalid_grant", "owner has been revoked")
                self._conn.commit()
                scope = row["scope"] or self.scope
                resource = row["resource"] or self.resource
            return self._issue_tokens(client["client_id"], scope, resource, owner_id=owner_id)
        raise OAuthError(400, "unsupported_grant_type", "only authorization_code and refresh_token are supported")

    def revoke(self, token: str) -> None:
        if not token:
            return
        token_hash = self._hash(token)
        now = self._now()
        with self._lock:
            self._conn.execute(
                "UPDATE oauth_access_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                (now, token_hash),
            )
            self._conn.execute(
                "UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                (now, token_hash),
            )
            self._conn.commit()

    # ---- MCP resource-side auth ----------------------------------------
    def authenticate(self, token: str) -> Optional[AuthPrincipal]:
        if not token or not token.startswith("mcp_oat_"):
            return None
        token_hash = self._hash(token)
        now = self._now()
        with self._lock:
            self._purge_locked(now)
            row = self._conn.execute(
                """
                SELECT t.token_prefix, t.scope, t.expires_at, t.client_id, t.owner_id, c.client_name
                FROM oauth_access_tokens t
                JOIN oauth_clients c ON c.client_id = t.client_id
                JOIN owners o ON o.owner_id = t.owner_id
                WHERE t.token_hash = ? AND t.revoked_at IS NULL AND t.expires_at > ? AND o.revoked_at IS NULL
                """,
                (token_hash, now),
            ).fetchone()
            if row is None:
                return None
            self._conn.execute("UPDATE oauth_clients SET last_used_at = ? WHERE client_id = ?", (now, row["client_id"]))
            self._conn.commit()
        return AuthPrincipal(
            principal_type="client",
            principal_id="oauth:" + row["client_id"],
            name=row["client_name"] or "OAuth client",
            scope=MCP_CLIENT_SCOPE,
            token_prefix=row["token_prefix"],
            expires_at=int(row["expires_at"]),
            owner_id=row["owner_id"] or DEFAULT_OWNER_ID,
        )
