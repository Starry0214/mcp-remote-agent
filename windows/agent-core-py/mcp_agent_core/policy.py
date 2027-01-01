"""Workspace boundary enforcement, permission modes, and command safety checks."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional, Tuple


PERMISSION_READONLY = "readonly"
PERMISSION_WORKSPACE_AUTO = "workspace-auto"
PERMISSION_CONFIRM_EVERY = "confirm-every"
VALID_MODES = {PERMISSION_READONLY, PERMISSION_WORKSPACE_AUTO, PERMISSION_CONFIRM_EVERY}

# High-risk command patterns blocked in workspace-auto mode (require explicit manual approval).
_HIGH_RISK_PATTERNS = [
    (re.compile(r"(?i)\bformat\s+[a-z]:"), "disk format command"),
    (re.compile(r"(?i)\bdiskpart\b"), "diskpart partitioning tool"),
    (re.compile(r"(?i)\brm\s+-rf\s+/\s*$"), "recursive delete root filesystem"),
    (re.compile(r"(?i)\brm\s+-rf\s+/(?:etc|usr|var|bin|sbin|lib|boot|sys|proc|root)\b"), "delete system directory"),
    (re.compile(r"(?i)\b(del|erase|rd|rmdir)\b.*(c:\\windows|c:\\program files|system32)", re.DOTALL), "delete Windows system directory"),
    (re.compile(r"(?i)\b(shutdown|reboot|halt|poweroff|restart-computer|stop-computer)\b"), "system shutdown or reboot"),
    (re.compile(r"(?i)\breg\s+(add|delete|import|restore)\b"), "registry modification"),
    (re.compile(r"(?i)\b(set-itemproperty|new-itemproperty|remove-itemproperty)\b.*hklm:", re.DOTALL), "HKLM registry modification"),
    (re.compile(r"(?i)\b(runas|sudo|start-process\s+.*-verb\s+runas)\b"), "privilege elevation attempt"),
    (re.compile(r"(?i)(?:^|\s)(-encodedcommand|-enc)\b"), "obfuscated PowerShell EncodedCommand"),
    (re.compile(r"(?i)\b(invoke-expression|iex)\s*\("), "dynamic Invoke-Expression execution"),
    (re.compile(r"(?i)(set-mppreference|add-mppreference).*disablerealtimemonitoring|exclusionpath"), "Windows Defender tampering"),
    (re.compile(r"(?i)\bnetsh\s+advfirewall\s+set\s+.*state\s+off\b"), "firewall disable attempt"),
    (re.compile(r"(?i)\b(mimikatz|procdump|lsass)\b"), "credential dumping pattern"),
    (re.compile(r"(?i)\bbcdedit\b"), "boot configuration edit"),
]

_SENSITIVE_ENV_KEYS = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|credential|cookie|auth)")

_REDACT_PATTERNS = [
    re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}"),
    re.compile(r"\b(mcp_[a-z]{3}_[A-Za-z0-9_\-]{12,})\b"),
    re.compile(r"(?i)(token|password|secret|cookie|api[_-]?key)\s*([=:])\s*([^\s\"',;]{6,})"),
]


class PolicyViolation(Exception):
    def __init__(self, code: int, message: str, category: str = "policy") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.category = category


def redact_sensitive(text: str) -> str:
    if not text:
        return text
    out = _REDACT_PATTERNS[0].sub(r"\1[REDACTED]", text)
    out = _REDACT_PATTERNS[1].sub(r"\1[REDACTED]", out)
    out = _REDACT_PATTERNS[2].sub(lambda m: f"{m.group(1)[:10]}...{m.group(1)[-4:]}", out)
    out = _REDACT_PATTERNS[3].sub(r"\1\2[REDACTED]", out)
    return out


def sanitize_subprocess_env(base_env: Optional[dict[str, str]] = None) -> dict[str, str]:
    src = base_env if base_env is not None else os.environ
    cleaned: dict[str, str] = {}
    for k, v in src.items():
        if _SENSITIVE_ENV_KEYS.search(k):
            continue
        cleaned[k] = v
    return cleaned


def is_unc_or_device_path(raw: str) -> bool:
    if not raw:
        return False
    s = raw.strip()
    if s.startswith("\\\\") or s.startswith("//"):
        return True
    if s.startswith("\\\\?\\") or s.startswith("\\\\.\\"):
        return True
    # Windows alternate drive prefix check (e.g. C:, D:) when passed as relative
    if re.match(r"^[A-Za-z]:", s):
        return True
    if "\x00" in s:
        return True
    return False


class WorkspaceGuard:
    """Enforces that all file paths resolve strictly inside workspace_root."""

    def __init__(self, workspace_root: str) -> None:
        self.root = Path(workspace_root).resolve(strict=False)
        self.root.mkdir(parents=True, exist_ok=True)

    def resolve_path(self, rel_path: str = "", *, must_exist: bool = False, allow_root: bool = True) -> Path:
        raw = (rel_path or "").strip()
        if raw in ("", ".", "./", ".\\"):
            if not allow_root:
                raise PolicyViolation(-32602, "File path cannot be workspace root", "path")
            return self.root

        if is_unc_or_device_path(raw):
            raise PolicyViolation(-32020, f"Rejected UNC/device/drive-prefixed path: {raw}", "path")

        # Reject absolute POSIX/Windows paths outside workspace
        if raw.startswith("/") or raw.startswith("\\"):
            raise PolicyViolation(-32020, f"Absolute path outside workspace is not allowed: {raw}", "path")

        normalized = raw.replace("\\", "/")
        candidate = (self.root / normalized).resolve(strict=False)

        # Symlink / reparse point boundary check
        try:
            candidate.relative_to(self.root)
        except ValueError as exc:
            raise PolicyViolation(-32020, f"Path escapes workspace root: {raw}", "path") from exc

        # Walk intermediate components to guard against symlinks pointing outside root
        cur = self.root
        for part in Path(normalized).parts:
            if part in ("", "."):
                continue
            if part == "..":
                cur = cur.parent
                try:
                    cur.relative_to(self.root)
                except ValueError as exc:
                    raise PolicyViolation(-32020, f"Path traversal rejected: {raw}", "path") from exc
                continue
            cur = cur / part
            is_reparse = cur.is_symlink()
            if not is_reparse and cur.exists():
                try:
                    st = os.lstat(cur)
                    attrs = getattr(st, "st_file_attributes", 0)
                    is_reparse = bool(attrs & 0x0400)
                except OSError as exc:
                    raise PolicyViolation(-32020, f"Cannot verify reparse point attributes: {raw}", "symlink") from exc
            if is_reparse:
                real_target = cur.resolve(strict=False)
                try:
                    real_target.relative_to(self.root)
                except ValueError as exc:
                    raise PolicyViolation(-32020, f"Symlink/reparse target escapes workspace root: {raw}", "symlink") from exc

        if must_exist and not candidate.exists():
            raise PolicyViolation(-32021, f"Path not found: {raw}", "path")
        return candidate

    def relative_display(self, path: Path) -> str:
        try:
            return path.resolve(strict=False).relative_to(self.root).as_posix() or "."
        except ValueError:
            return str(path)


def check_high_risk_command(command: str) -> Optional[str]:
    for pat, label in _HIGH_RISK_PATTERNS:
        if pat.search(command):
            return label
    return None


def check_tool_permission(
    permission_mode: str,
    tool_name: str,
    arguments: dict,
    confirm_callback=None,
) -> Tuple[bool, str]:
    """Check whether a tool call is permitted under the active mode.

    Returns (allowed, reason).
    """
    is_read_only_tool = tool_name in ("list_dir", "read_file", "job_status", "job_output", "job_wait", "list_jobs", "list_skills", "read_skill")
    is_write_tool = tool_name in ("write_file", "apply_patch", "import_skill", "filebox_upload", "filebox_download")
    is_cmd_tool = tool_name == "run_command"

    if permission_mode == PERMISSION_READONLY:
        if is_read_only_tool or tool_name == "job_cancel":
            return True, "allowed"
        return False, f"Permission mode 'readonly' blocks {tool_name}"

    if is_cmd_tool:
        cmd = str(arguments.get("command", ""))
        risk = check_high_risk_command(cmd)
        if risk is not None:
            if confirm_callback is not None:
                approved = bool(confirm_callback(tool_name, arguments, f"High-risk command detected: {risk}"))
                if approved:
                    return True, "approved_by_user"
                return False, f"High-risk command denied by user: {risk}"
            return False, f"Blocked high-risk command ({risk})"

    if permission_mode == PERMISSION_CONFIRM_EVERY and (is_write_tool or is_cmd_tool):
        if confirm_callback is not None:
            approved = bool(confirm_callback(tool_name, arguments, "Confirmation required by mode 'confirm-every'"))
            if approved:
                return True, "approved_by_user"
            return False, f"Tool {tool_name} denied by user"
        return False, f"Permission mode 'confirm-every' requires interactive confirmation for {tool_name}"

    return True, "allowed"
