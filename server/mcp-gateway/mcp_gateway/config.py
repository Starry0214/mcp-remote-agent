"""Configuration loader for mcp-gateway."""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw.strip())


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return float(raw.strip())


def _env_str(name: str, default: str) -> str:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip()


@dataclass
class GatewayConfig:
    host: str = "127.0.0.1"
    port: int = 18085
    path_prefix: str = "/agent-mcp"
    public_base_url: str = "https://your-gateway.example.com"
    data_dir: str = "/var/lib/mcp-gateway"
    log_dir: str = "/var/log/mcp-gateway"
    db_path: str = ""
    secret_key_path: str = ""
    pairing_ttl_sec: int = 600
    device_token_ttl_days: int = 180
    client_token_ttl_days: int = 90
    heartbeat_interval_sec: int = 20
    heartbeat_timeout_sec: int = 60
    # Loaded at process startup only (no hot reload). To roll back, set
    # MCP_GATEWAY_DISCONNECT_GRACE_SEC=0 and restart mcp-gateway.
    disconnect_grace_sec: float = 8.0
    request_timeout_sec: int = 60
    max_request_bytes: int = 2 * 1024 * 1024
    max_ws_frame_bytes: int = 4 * 1024 * 1024
    max_concurrent_requests: int = 16
    rate_limit_rpm: int = 120
    rate_limit_burst: int = 30
    pair_rate_limit_rpm: int = 10
    audit_log_max_bytes: int = 10 * 1024 * 1024
    audit_log_backups: int = 5
    log_level: str = "INFO"
    extra: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.path_prefix = "/" + self.path_prefix.strip("/")
        if self.path_prefix == "/":
            self.path_prefix = ""
        self.public_base_url = self.public_base_url.rstrip("/")
        if not self.db_path:
            self.db_path = str(Path(self.data_dir) / "gateway.db")
        if not self.secret_key_path:
            self.secret_key_path = str(Path(self.data_dir) / "hmac.key")
        grace = float(self.disconnect_grace_sec)
        self.disconnect_grace_sec = max(0.0, min(15.0, grace)) if math.isfinite(grace) else 8.0

    @property
    def public_mcp_url(self) -> str:
        return f"{self.public_base_url}{self.path_prefix}/mcp"

    @property
    def public_ws_url(self) -> str:
        base = self.public_base_url
        if base.startswith("https://"):
            base = "wss://" + base[len("https://"):]
        elif base.startswith("http://"):
            base = "ws://" + base[len("http://"):]
        return f"{base}{self.path_prefix}/bridge/ws"


def load_config(config_path: str | None = None) -> GatewayConfig:
    data: Dict[str, Any] = {}
    chosen_path = config_path or os.environ.get("MCP_GATEWAY_CONFIG")
    if chosen_path and Path(chosen_path).is_file():
        with open(chosen_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
            if isinstance(raw, dict):
                data.update(raw)

    cfg = GatewayConfig(
        host=_env_str("MCP_GATEWAY_HOST", str(data.get("host", "127.0.0.1"))),
        port=_env_int("MCP_GATEWAY_PORT", int(data.get("port", 18085))),
        path_prefix=_env_str("MCP_GATEWAY_PATH_PREFIX", str(data.get("path_prefix", "/agent-mcp"))),
        public_base_url=_env_str("MCP_GATEWAY_PUBLIC_BASE_URL", str(data.get("public_base_url", "https://your-gateway.example.com"))),
        data_dir=_env_str("MCP_GATEWAY_DATA_DIR", str(data.get("data_dir", "/var/lib/mcp-gateway"))),
        log_dir=_env_str("MCP_GATEWAY_LOG_DIR", str(data.get("log_dir", "/var/log/mcp-gateway"))),
        db_path=_env_str("MCP_GATEWAY_DB_PATH", str(data.get("db_path", ""))),
        secret_key_path=_env_str("MCP_GATEWAY_SECRET_KEY_PATH", str(data.get("secret_key_path", ""))),
        pairing_ttl_sec=_env_int("MCP_GATEWAY_PAIRING_TTL_SEC", int(data.get("pairing_ttl_sec", 600))),
        device_token_ttl_days=_env_int("MCP_GATEWAY_DEVICE_TOKEN_TTL_DAYS", int(data.get("device_token_ttl_days", 180))),
        client_token_ttl_days=_env_int("MCP_GATEWAY_CLIENT_TOKEN_TTL_DAYS", int(data.get("client_token_ttl_days", 90))),
        heartbeat_interval_sec=_env_int("MCP_GATEWAY_HEARTBEAT_INTERVAL_SEC", int(data.get("heartbeat_interval_sec", 20))),
        heartbeat_timeout_sec=_env_int("MCP_GATEWAY_HEARTBEAT_TIMEOUT_SEC", int(data.get("heartbeat_timeout_sec", 60))),
        disconnect_grace_sec=_env_float("MCP_GATEWAY_DISCONNECT_GRACE_SEC", float(data.get("disconnect_grace_sec", 8.0))),
        request_timeout_sec=_env_int("MCP_GATEWAY_REQUEST_TIMEOUT_SEC", int(data.get("request_timeout_sec", 60))),
        max_request_bytes=_env_int("MCP_GATEWAY_MAX_REQUEST_BYTES", int(data.get("max_request_bytes", 2 * 1024 * 1024))),
        max_ws_frame_bytes=_env_int("MCP_GATEWAY_MAX_WS_FRAME_BYTES", int(data.get("max_ws_frame_bytes", 4 * 1024 * 1024))),
        max_concurrent_requests=_env_int("MCP_GATEWAY_MAX_CONCURRENT_REQUESTS", int(data.get("max_concurrent_requests", 16))),
        rate_limit_rpm=_env_int("MCP_GATEWAY_RATE_LIMIT_RPM", int(data.get("rate_limit_rpm", 120))),
        rate_limit_burst=_env_int("MCP_GATEWAY_RATE_LIMIT_BURST", int(data.get("rate_limit_burst", 30))),
        pair_rate_limit_rpm=_env_int("MCP_GATEWAY_PAIR_RATE_LIMIT_RPM", int(data.get("pair_rate_limit_rpm", 10))),
        audit_log_max_bytes=_env_int("MCP_GATEWAY_AUDIT_LOG_MAX_BYTES", int(data.get("audit_log_max_bytes", 10 * 1024 * 1024))),
        audit_log_backups=_env_int("MCP_GATEWAY_AUDIT_LOG_BACKUPS", int(data.get("audit_log_backups", 5))),
        log_level=_env_str("MCP_GATEWAY_LOG_LEVEL", str(data.get("log_level", "INFO"))).upper(),
    )
    return cfg
