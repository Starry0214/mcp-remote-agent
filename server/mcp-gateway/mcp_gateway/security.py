"""Cryptographic token utilities and log redaction for mcp-gateway."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path
from typing import Tuple


_REDACT_PATTERNS = [
    re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}"),
    re.compile(r"\b(mcp_[a-z]{3}_[A-Za-z0-9_\-]{12,})\b"),
    re.compile(r"(?i)(token|password|secret|cookie|api[_-]?key)\s*([=:])\s*([^\s\"',;]{6,})"),
]


def load_or_create_secret(secret_path: str) -> bytes:
    path = Path(secret_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        raw = path.read_bytes().strip()
        if len(raw) >= 32:
            return raw
    secret = secrets.token_bytes(32)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, secret.hex().encode("ascii"))
    finally:
        os.close(fd)
    return secret.hex().encode("ascii")


def hash_secret(secret_key: bytes, value: str) -> str:
    return hmac.new(secret_key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_secret(secret_key: bytes, value: str, expected_hash: str) -> bool:
    actual = hash_secret(secret_key, value)
    return hmac.compare_digest(actual, expected_hash)


def generate_pairing_code() -> str:
    """Human-friendly one-time pairing code: XXXX-XXXX-XXXX."""
    alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
    return "-".join(groups)


def normalize_pairing_code(code: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", code).upper()


def generate_device_token() -> Tuple[str, str]:
    token = f"mcp_dev_{secrets.token_urlsafe(32)}"
    return token, mask_token(token)


def generate_client_token() -> Tuple[str, str]:
    token = f"mcp_cli_{secrets.token_urlsafe(32)}"
    return token, mask_token(token)


def mask_token(token: str) -> str:
    if not token:
        return ""
    if len(token) <= 12:
        return token[:3] + "***"
    return f"{token[:10]}...{token[-4:]}"


def redact_text(text: str) -> str:
    if not text:
        return text
    out = text
    out = _REDACT_PATTERNS[0].sub(r"\1[REDACTED]", out)
    out = _REDACT_PATTERNS[1].sub(r"\1[REDACTED]", out)
    out = _REDACT_PATTERNS[2].sub(lambda m: mask_token(m.group(1)), out)
    out = _REDACT_PATTERNS[3].sub(r"\1\2[REDACTED]", out)
    return out
