"""The 8 canonical MCP tools for McpAgent."""

from __future__ import annotations

import difflib
import hashlib
import os
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import json
import uuid
from .jobs import JobManager, ManagedJob
from .leases import ResourceLeaseManager
from .policy import PolicyViolation, WorkspaceGuard, check_tool_permission, redact_sensitive
from .skills import SkillSecurityError, SkillStore, is_sensitive_filename, read_limited_utf8, _ensure_no_symlink_chain


class StructuredToolError(Exception):
    def __init__(self, category: str, payload: Dict[str, Any], message: str) -> None:
        super().__init__(message)
        self.category = category
        self.payload = payload
        self.message = message


def _compute_file_sha256(path: Path) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(16384), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "run_command",
        "description": (
            "Execute a shell command inside the allowed workspace directory. "
            "Windows defaults to PowerShell (auto); shell:'bash' uses embedded or system Git Bash (UTF-8); "
            "remote Linux servers can be reached via ssh (prefer LC_ALL=C.UTF-8). "
            "For complex logic, write a script file with write_file first instead of nested inline quotes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Command string to execute."},
                "cwd": {"type": "string", "description": "Relative path inside workspace root (default '.')."},
                "timeout_seconds": {"type": "integer", "minimum": 0, "maximum": 600, "default": 30},
                "shell": {"type": "string", "enum": ["auto", "powershell", "pwsh", "cmd", "bash"], "default": "auto"},
                "background": {"type": "boolean", "default": False},
                "result_file": {"type": "string", "description": "Optional result file to read back on exit (max 64 KiB UTF-8)."},
                "lock_key": {"type": "string", "description": "Optional resource lease key (^[A-Za-z0-9:._-]{1,128}$)."},
                "lock_timeout_seconds": {"type": "integer", "minimum": 0, "maximum": 30, "default": 0},
            },
            "required": ["command"],
        },
    },
    {
        "name": "job_wait",
        "description": "Long-poll until a job completes or wait_seconds elapses (default 20s, max 40s), reading back result_file on exit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "wait_seconds": {"type": "integer", "minimum": 1, "maximum": 40, "default": 20},
                "cursor": {"type": "string", "default": "0:0"},
                "max_chunk_bytes": {"type": "integer", "minimum": 256, "maximum": 262144, "default": 65536},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "list_jobs",
        "description": "List background/recent jobs (optionally scoped to current session, limit max 100).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_only": {"type": "boolean", "default": True},
                "status": {"type": "string", "enum": ["running", "all"], "default": "all"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
        },
    },
    {
        "name": "list_skills",
        "description": "List installed workspace skills under .mcp-skills/.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "read_skill",
        "description": "Read SKILL.md or a relative file inside .mcp-skills/<name>/.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "file": {"type": "string", "default": "SKILL.md"},
            },
            "required": ["name"],
        },
    },
    {
        "name": "import_skill",
        "description": "Import a skill package (directory or .zip) into .mcp-skills/ with security checks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_path": {"type": "string"},
                "name": {"type": "string"},
                "overwrite": {"type": "boolean", "default": False},
                "allow_secret_warnings": {"type": "boolean", "default": False},
            },
            "required": ["source_path"],
        },
    },
    {
        "name": "job_status",
        "description": "Query status, exit code, timestamps, duration, and output byte count of a command job.",
        "inputSchema": {
            "type": "object",
            "properties": {"job_id": {"type": "string"}},
            "required": ["job_id"],
        },
    },
    {
        "name": "job_output",
        "description": "Incrementally read stdout/stderr of a job using a cursor ('stdout_offset:stderr_offset').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "cursor": {"type": "string", "description": "Cursor from previous job_output call, e.g. '0:0'."},
                "max_chunk_bytes": {"type": "integer", "minimum": 256, "maximum": 262144, "default": 65536},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "job_cancel",
        "description": "Cancel a running job and terminate its entire process tree. Idempotent.",
        "inputSchema": {
            "type": "object",
            "properties": {"job_id": {"type": "string"}},
            "required": ["job_id"],
        },
    },
    {
        "name": "list_dir",
        "description": "List files and directories inside the workspace root.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "."},
                "recursive": {"type": "boolean", "default": False},
                "max_entries": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
            },
        },
    },
    {
        "name": "read_file",
        "description": "Read a UTF-8 text file inside the workspace with optional 1-based line range.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "start_line": {"type": "integer", "minimum": 1},
                "end_line": {"type": "integer", "minimum": 1},
            },
            "required": ["path"],
        },
    },
    {
        "name": "write_file",
        "description": "Atomically write a UTF-8 text file inside the workspace, creating a backup before overwriting.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
                "create_backups": {"type": "boolean", "default": True},
            },
            "required": ["path", "content"],
        },
    },
    {
        "name": "apply_patch",
        "description": "Apply exact search-and-replace edits (or create a new file) atomically inside the workspace with backup.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "edits": {
                    "type": "array",
                    "description": "Ordered list of {old_text, new_text} replacements. Use old_text='' when creating a new file.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_text": {"type": "string"},
                            "new_text": {"type": "string"},
                        },
                        "required": ["old_text", "new_text"],
                    },
                },
                "create_backups": {"type": "boolean", "default": True},
            },
            "required": ["path", "edits"],
        },
    },
    {
        "name": "filebox_upload",
        "description": (
            "异步将工作区文件直传至 filebox（HTTPS），字节不经过 MCP 或模型上下文。"
            "默认 16 MiB 分片、4→8 自适应并发。立即返回 transfer_id 和 job_id。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "工作区内的相对文件路径。"},
                "expire_style": {
                    "type": "string",
                    "enum": ["minute", "hour", "day", "forever", "count"],
                    "default": "day",
                },
                "expire_value": {"type": "integer", "default": 7},
            },
            "required": ["path"],
        },
    },
    {
        "name": "filebox_download",
        "description": (
            "异步按取件码从 filebox 直下载文件到工作区（HTTPS），字节不经过 MCP 或模型上下文。"
            "立即返回 transfer_id 和 job_id。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "filebox 取件码。"},
                "dest_path": {"type": "string", "description": "工作区内的相对保存路径（可选）。"},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["code"],
        },
    },
]


def _parse_cursor(cursor: str | None) -> tuple[int, int]:
    if not cursor:
        return 0, 0
    parts = str(cursor).strip().split(":")
    if len(parts) != 2:
        return 0, 0
    try:
        return max(0, int(parts[0])), max(0, int(parts[1]))
    except ValueError:
        return 0, 0


def _diff_summary(old_text: str, new_text: str, rel_path: str) -> str:
    diff = list(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            lineterm="",
            n=2,
        )
    )
    if not diff:
        return "no changes"
    added = sum(1 for line in diff if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in diff if line.startswith("-") and not line.startswith("---"))
    preview = "\n".join(diff[:40])
    if len(diff) > 40:
        preview += f"\n... ({len(diff) - 40} more diff lines)"
    return f"+{added} -{removed} lines\n{preview}"


class ToolExecutor:
    def __init__(
        self,
        workspace_root: str,
        backup_dir: str,
        permission_mode: str = "workspace-auto",
        max_read_bytes: int = 1024 * 1024,
        max_output_bytes: int = 1024 * 1024,
        max_timeout_seconds: int = 600,
        sync_wait_cap_seconds: int = 25,
        confirm_callback: Optional[Callable[[str, dict, str], bool]] = None,
        audit_callback: Optional[Callable[[dict], None]] = None,
    ) -> None:
        self.guard = WorkspaceGuard(workspace_root)
        self.backup_dir = Path(backup_dir)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.permission_mode = permission_mode
        self.max_read_bytes = max_read_bytes
        self.max_timeout_seconds = max_timeout_seconds
        self.sync_wait_cap_seconds = sync_wait_cap_seconds
        self.confirm_callback = confirm_callback
        self.audit_callback = audit_callback
        self.jobs = JobManager(max_output_bytes=max_output_bytes)
        self.skills = SkillStore(workspace_root)
        self.leases = ResourceLeaseManager()
        self.paused = False

    def _audit(self, level: str, category: str, tool_name: str, summary: str, status: str, duration_ms: int = 0) -> None:
        if self.audit_callback:
            self.audit_callback(
                {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "level": level,
                    "category": category,
                    "tool_name": tool_name,
                    "summary": redact_sensitive(summary),
                    "status": status,
                    "duration_ms": duration_ms,
                }
            )

    def _backup_file(self, target: Path, rel_path: str) -> Optional[str]:
        if not target.is_file():
            return None
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_rel = rel_path.replace("/", "__").replace("\\", "__")
        dest = self.backup_dir / f"{stamp}_{safe_rel}.bak"
        shutil.copy2(target, dest)
        return str(dest)

    def _atomic_write(self, target: Path, content: str) -> int:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.suffix.lower() == ".sh":
            content = content.replace("\r\n", "\n").replace("\r", "\n")
        data = content.encode("utf-8")
        fd, tmp_path = tempfile.mkstemp(prefix=".mcp_tmp_", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return len(data)

    def list_tools(self) -> Dict[str, Any]:
        return {"tools": TOOL_DEFINITIONS}

    def call_tool(self, name: str, arguments: Optional[dict], client_name: str = "unknown", session_id: str = "") -> Dict[str, Any]:
        args = arguments if isinstance(arguments, dict) else {}
        start = time.monotonic()

        if self.paused:
            self._audit("WARN", "policy", name, "Rejected while paused", "paused")
            return self._error_result("Agent is currently paused by the user.")

        allowed, reason = check_tool_permission(self.permission_mode, name, args, self.confirm_callback)
        if not allowed:
            self._audit("WARN", "policy", name, f"Blocked: {reason}", "blocked")
            return self._error_result(f"Policy blocked: {reason}")

        try:
            if name == "run_command":
                data = self._run_command(args, client_name, session_id)
            elif name == "job_status":
                data = self._job_status(args)
            elif name == "job_output":
                data = self._job_output(args)
            elif name == "job_wait":
                data = self._job_wait(args)
            elif name == "list_jobs":
                data = self._list_jobs(args, session_id)
            elif name == "job_cancel":
                data = self._job_cancel(args)
            elif name == "list_skills":
                data = {"skills": self.skills.list_skills()}
            elif name == "read_skill":
                data = self._read_skill(args)
            elif name == "import_skill":
                data = self._import_skill(args, client_name)
            elif name == "list_dir":
                data = self._list_dir(args)
            elif name == "read_file":
                data = self._read_file(args)
            elif name == "write_file":
                data = self._write_file(args)
            elif name == "apply_patch":
                data = self._apply_patch(args)
            elif name == "filebox_upload":
                data = self._filebox_upload(args, client_name)
            elif name == "filebox_download":
                data = self._filebox_download(args, client_name)
            else:
                return self._error_result(f"Unknown tool: {name}")

            dur = int((time.monotonic() - start) * 1000)
            self._audit("INFO", "tool", name, f"client={client_name} ok", "ok", dur)
            return self._ok_result(data)
        except StructuredToolError as exc:
            dur = int((time.monotonic() - start) * 1000)
            self._audit("WARN", exc.category, name, f"{exc.payload.get('error_code', 'ERROR')}: {exc.message}", "blocked", dur)
            return {
                "content": [{"type": "text", "text": json.dumps(exc.payload, ensure_ascii=False, indent=2)}],
                "structuredContent": exc.payload,
                "isError": True,
            }
        except SkillSecurityError as exc:
            dur = int((time.monotonic() - start) * 1000)
            self._audit("WARN", "skill", name, f"{exc.code}: {exc.message}", "blocked", dur)
            err_payload = {
                "ok": False,
                "error_code": exc.code,
                "message": redact_sensitive(exc.message),
                "warnings": exc.warnings,
            }
            return {
                "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False, indent=2)}],
                "structuredContent": err_payload,
                "isError": True,
            }
        except PolicyViolation as exc:
            dur = int((time.monotonic() - start) * 1000)
            self._audit("WARN", exc.category, name, f"Violation: {exc.message}", "blocked", dur)
            return self._error_result(exc.message)
        except Exception as exc:
            dur = int((time.monotonic() - start) * 1000)
            self._audit("ERROR", "tool", name, redact_sensitive(str(exc)), "error", dur)
            return self._error_result(f"Tool error: {redact_sensitive(str(exc))}")

    def _ok_result(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        import json

        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
            "structuredContent": payload,
            "isError": False,
        }

    def _error_result(self, message: str) -> Dict[str, Any]:
        return {
            "content": [{"type": "text", "text": redact_sensitive(message)}],
            "isError": True,
        }

    def _run_command(self, args: dict, client_name: str, session_id: str = "") -> Dict[str, Any]:
        call_start = time.monotonic()
        command = str(args.get("command", "")).strip()
        if not command:
            raise PolicyViolation(-32602, "run_command requires non-empty 'command'")
        cwd_rel = str(args.get("cwd", ".") or ".")
        cwd_path = self.guard.resolve_path(cwd_rel, must_exist=True, allow_root=True)
        if not cwd_path.is_dir():
            raise PolicyViolation(-32021, f"cwd is not a directory: {cwd_rel}")
        background = bool(args.get("background", False))
        raw_timeout = args.get("timeout_seconds")
        if background:
            if raw_timeout is None or int(raw_timeout) <= 0:
                timeout = 0
            else:
                timeout = min(self.max_timeout_seconds, max(1, int(raw_timeout)))
        else:
            t_val = int(raw_timeout) if raw_timeout is not None and int(raw_timeout) > 0 else 30
            timeout = min(self.max_timeout_seconds, max(1, t_val))
        shell = str(args.get("shell", "auto") or "auto")
        description = str(args.get("description", "") or "").strip()

        result_file_full: Optional[str] = None
        result_file_display: Optional[str] = None
        rf_pre_exists = False
        rf_pre_mtime: Optional[float] = None
        rf_pre_size: Optional[int] = None
        rf_pre_sha256: Optional[str] = None
        raw_rf = args.get("result_file")
        if isinstance(raw_rf, str) and raw_rf.strip():
            rf_rel = raw_rf.strip() if os.path.isabs(raw_rf.strip()) else os.path.join(cwd_rel, raw_rf.strip())
            rf_path = self.guard.resolve_path(rf_rel, must_exist=False, allow_root=False)
            if is_sensitive_filename(rf_path):
                raise PolicyViolation(-32025, f"Sensitive file blocked as result_file: {raw_rf}")
            _ensure_no_symlink_chain(self.guard.root, rf_path)
            result_file_full = str(rf_path)
            result_file_display = self.guard.relative_display(rf_path)
            if rf_path.is_file():
                st_rf = rf_path.stat()
                rf_pre_exists = True
                rf_pre_mtime = st_rf.st_mtime
                rf_pre_size = st_rf.st_size
                if st_rf.st_size <= 64 * 1024:
                    rf_pre_sha256 = _compute_file_sha256(rf_path)

        raw_lock = args.get("lock_key")
        lock_key = raw_lock if isinstance(raw_lock, str) and raw_lock != "" else None
        if lock_key is not None and lock_key.strip() == "":
            lock_key = None
        lock_timeout = max(0, min(30, int(args.get("lock_timeout_seconds", 0) or 0)))
        lease_token: Optional[str] = None
        if lock_key is not None:
            lease_res = self.leases.acquire(
                lock_key=lock_key,
                session_id=session_id,
                job_id_placeholder=f"pending_{uuid.uuid4().hex}",
                ttl_seconds=ResourceLeaseManager.compute_ttl(timeout),
                max_wait_seconds=float(lock_timeout),
            )
            if not lease_res.acquired:
                busy_payload = {
                    "ok": False,
                    "error_code": lease_res.error_code or "LOCK_BUSY",
                    "lock_key": lease_res.lock_key,
                    "holder_job_id": lease_res.holder_job_id,
                    "holder_session_id": lease_res.holder_session_id,
                    "retry_after_seconds": lease_res.retry_after_seconds,
                    "message": lease_res.message or f"资源锁 {lock_key} 正忙",
                }
                raise StructuredToolError("lock", busy_payload, str(busy_payload["message"]))
            lock_key = lease_res.lock_key
            lease_token = lease_res.lease_token

            if not background:
                elapsed_after_lock = time.monotonic() - call_start
                if (45.0 - elapsed_after_lock) < 5.0:
                    self.leases.release(lock_key, lease_token or "")
                    budget_payload = {
                        "ok": False,
                        "error_code": "LOCK_BUSY",
                        "lock_key": lock_key,
                        "holder_job_id": None,
                        "holder_session_id": None,
                        "retry_after_seconds": 5,
                        "message": "等待资源锁后剩余同步预算不足 5 秒，已释放锁请重试或改用 background=true",
                    }
                    raise StructuredToolError("lock", budget_payload, str(budget_payload["message"]))

        try:
            release_cb = (lambda: self.leases.release(lock_key, lease_token)) if (lock_key and lease_token) else None
            populate_cb = self._populate_result_file if result_file_full else None
            job = self.jobs.start_command(
                command=command,
                cwd=str(cwd_path),
                cwd_display=self.guard.relative_display(cwd_path),
                shell=shell,
                timeout_seconds=timeout,
                client_name=client_name,
                description=description,
                session_id=session_id,
                lock_key=lock_key,
                lease_token=lease_token,
                result_file_full_path=result_file_full,
                result_file_display=result_file_display,
                result_file_pre_exists=rf_pre_exists,
                result_file_pre_mtime=rf_pre_mtime,
                result_file_pre_size=rf_pre_size,
                result_file_pre_sha256=rf_pre_sha256,
                release_lease_cb=release_cb,
                populate_result_cb=populate_cb,
            )
            if lock_key and lease_token:
                self.leases.bind_job_id(lock_key, lease_token, job.job_id)
        except Exception:
            if lock_key and lease_token:
                self.leases.release(lock_key, lease_token)
            raise

        if background:
            return {
                "job_id": job.job_id,
                "status": "running",
                "pid": job.pid,
                "cwd": job.cwd,
                "shell": job.shell,
                "started_at": job.started_at,
                "timeout_seconds": job.timeout_seconds,
                "lock_key": job.lock_key,
                "result_file": job.result_file_display,
                "result_status": "pending" if job.result_file_display else None,
            }

        elapsed = time.monotonic() - call_start
        remaining_budget = max(0.0, 45.0 - elapsed)
        desired_wait = min(timeout + 2.0, self.sync_wait_cap_seconds) if (timeout > 0 and timeout < self.sync_wait_cap_seconds) else self.sync_wait_cap_seconds
        wait_sec = min(desired_wait, remaining_budget)
        finished = job.done_event.wait(timeout=wait_sec) if wait_sec > 0 else job.done_event.is_set()
        if not finished:
            return {
                "job_id": job.job_id,
                "status": "running",
                "pid": job.pid,
                "cwd": job.cwd,
                "shell": job.shell,
                "started_at": job.started_at,
                "lock_key": job.lock_key,
                "result_file": job.result_file_display,
                "result_status": "pending" if job.result_file_display else None,
                "note": f"Command exceeded sync wait cap ({round(wait_sec, 1)}s); continuing in background. Use job_wait/job_status/job_output/job_cancel.",
            }

        out = job.read_output_slice(0, 0, max_chunk_bytes=min(131072, job.max_buffer_bytes))
        st = job.to_status_dict()
        return {
            "job_id": job.job_id,
            "status": st["status"],
            "exit_code": st["exit_code"],
            "stdout": out["stdout"],
            "stderr": out["stderr"],
            "started_at": st["started_at"],
            "ended_at": st["ended_at"],
            "duration_ms": st["duration_ms"],
            "timed_out": st["timed_out"],
            "truncated": st["truncated"],
            "stdout_bytes": st["stdout_bytes"],
            "stderr_bytes": st["stderr_bytes"],
            "lock_key": job.lock_key,
            "result_file": job.result_file_display,
            "result_status": job.result_status,
            "result_content": job.result_content,
            "result_truncated": job.result_truncated,
            "result_error": job.result_error,
            "partial_side_effect_hint": job.partial_side_effect_hint,
        }

    def _populate_result_file(self, job: ManagedJob) -> None:
        raw_path = job.result_file_full_path
        if not raw_path:
            return
        try:
            p = Path(raw_path)
            if is_sensitive_filename(p):
                job.result_status = "error"
                job.result_error = "SENSITIVE_FILE_BLOCKED"
                return
            _ensure_no_symlink_chain(self.guard.root, p)
            if not p.is_file():
                job.result_status = "missing"
                return
            st_now = p.stat()
            unchanged = (
                job.result_file_pre_exists
                and job.result_file_pre_mtime is not None
                and st_now.st_mtime == job.result_file_pre_mtime
                and job.result_file_pre_size is not None
                and st_now.st_size == job.result_file_pre_size
            )
            if unchanged and job.result_file_pre_sha256 and st_now.st_size <= 64 * 1024:
                cur_sha = _compute_file_sha256(p)
                if cur_sha and cur_sha != job.result_file_pre_sha256:
                    unchanged = False
            content, truncated = read_limited_utf8(p, 64 * 1024)
            job.result_content = content
            job.result_truncated = truncated
            job.result_status = "stale_warning" if unchanged else ("truncated" if truncated else "ok")
        except SkillSecurityError as exc:
            job.result_status = "error"
            job.result_error = exc.code
        except Exception as exc:
            job.result_status = "error"
            job.result_error = redact_sensitive(str(exc))

    def _job_wait(self, args: dict) -> Dict[str, Any]:
        job_id = str(args.get("job_id", "")).strip()
        job = self.jobs.get_job(job_id)
        if job is None:
            not_found_payload = {
                "ok": False,
                "error_code": "JOB_NOT_FOUND",
                "job_id": job_id,
                "message": f"未找到或已清理任务: {job_id}",
            }
            raise StructuredToolError("job", not_found_payload, str(not_found_payload["message"]))
        wait_sec = max(1, min(40, int(args.get("wait_seconds", 20) or 20)))
        sc, ec = _parse_cursor(args.get("cursor"))
        max_chunk = max(256, min(262144, int(args.get("max_chunk_bytes", 65536) or 65536)))
        timed_out_waiting = False
        if not job.done_event.is_set():
            timed_out_waiting = not job.done_event.wait(timeout=float(wait_sec))
        out = job.read_output_slice(sc, ec, max_chunk_bytes=max_chunk)
        out.update(
            {
                "timed_out_waiting": timed_out_waiting,
                "lock_key": job.lock_key,
                "result_file": job.result_file_display,
                "result_status": job.result_status,
                "result_content": job.result_content,
                "result_truncated": job.result_truncated,
                "result_error": job.result_error,
                "partial_side_effect_hint": job.partial_side_effect_hint,
            }
        )
        return out

    def _list_jobs(self, args: dict, session_id: str) -> Dict[str, Any]:
        session_only = args.get("session_only", True) is not False
        status = str(args.get("status", "all") or "all")
        limit = int(args.get("limit", 20) or 20)
        jobs, applied, reason = self.jobs.list_jobs_filtered(
            session_id=session_id,
            session_only=session_only,
            status=status,
            limit=limit,
        )
        return {
            "jobs": jobs,
            "count": len(jobs),
            "session_filter_applied": applied,
            "reason": reason,
        }

    def _read_skill(self, args: dict) -> Dict[str, Any]:
        name = str(args.get("name", ""))
        file_arg = args.get("file") if isinstance(args.get("file"), str) else None
        return self.skills.read_skill(name, file_arg)

    def _import_skill(self, args: dict, client_name: str = "unknown") -> Dict[str, Any]:
        src_rel = str(args.get("source_path", ""))
        src_full = self.guard.resolve_path(src_rel, must_exist=True, allow_root=False)
        name_override = args.get("name") if isinstance(args.get("name"), str) else None
        overwrite = bool(args.get("overwrite", False))
        allow_warnings = bool(args.get("allow_secret_warnings", False))
        res = self.skills.import_skill(src_full, name_override, overwrite, allow_warnings)
        warnings = res.get("warnings") or []
        if allow_warnings and warnings:
            rules = ",".join(sorted({str(w.get("rule_id", "")) for w in warnings}))
            self._audit("WARN", "skill", "import_skill", f"client={client_name} allow_secret_warnings=true 放行 {len(warnings)} 条敏感扫描命中 ({rules})", "warn_bypass")
        return res

    def _job_status(self, args: dict) -> Dict[str, Any]:
        job_id = str(args.get("job_id", "")).strip()
        job = self.jobs.get_job(job_id)
        if job is None:
            raise PolicyViolation(-32022, f"Job not found: {job_id}")
        return job.to_status_dict()

    def _job_output(self, args: dict) -> Dict[str, Any]:
        job_id = str(args.get("job_id", "")).strip()
        job = self.jobs.get_job(job_id)
        if job is None:
            raise PolicyViolation(-32022, f"Job not found: {job_id}")
        sc, ec = _parse_cursor(args.get("cursor"))
        max_chunk = max(256, min(262144, int(args.get("max_chunk_bytes", 65536))))
        return job.read_output_slice(sc, ec, max_chunk_bytes=max_chunk)

    def _job_cancel(self, args: dict) -> Dict[str, Any]:
        job_id = str(args.get("job_id", "")).strip()
        res = self.jobs.cancel_job(job_id)
        if not res["found"]:
            raise PolicyViolation(-32022, f"Job not found: {job_id}")
        return res

    def _list_dir(self, args: dict) -> Dict[str, Any]:
        rel = str(args.get("path", ".") or ".")
        recursive = bool(args.get("recursive", False))
        max_entries = max(1, min(1000, int(args.get("max_entries", 200))))
        target = self.guard.resolve_path(rel, must_exist=True, allow_root=True)
        if not target.is_dir():
            raise PolicyViolation(-32021, f"Not a directory: {rel}")

        entries: List[Dict[str, Any]] = []
        truncated = False
        iterator = target.rglob("*") if recursive else target.iterdir()
        for entry in sorted(iterator, key=lambda p: p.as_posix()):
            if len(entries) >= max_entries:
                truncated = True
                break
            try:
                stat = entry.stat()
                kind = "dir" if entry.is_dir() else "file"
                if entry.is_symlink():
                    kind = "symlink"
                entries.append(
                    {
                        "name": entry.name,
                        "path": self.guard.relative_display(entry),
                        "type": kind,
                        "size_bytes": 0 if entry.is_dir() else stat.st_size,
                        "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                    }
                )
            except OSError:
                continue

        return {
            "path": self.guard.relative_display(target),
            "entries": entries,
            "count": len(entries),
            "truncated": truncated,
        }

    def _read_file(self, args: dict) -> Dict[str, Any]:
        rel = str(args.get("path", "")).strip()
        target = self.guard.resolve_path(rel, must_exist=True, allow_root=False)
        if not target.is_file():
            raise PolicyViolation(-32021, f"Not a file: {rel}")
        size = target.stat().st_size
        if size > self.max_read_bytes:
            raise PolicyViolation(-32023, f"File exceeds max_read_bytes ({size} > {self.max_read_bytes})")
        raw = target.read_bytes()
        if b"\x00" in raw[:8192]:
            raise PolicyViolation(-32024, f"Binary file refused: {rel}")
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines(keepends=True)
        total_lines = len(lines)
        start_line = args.get("start_line")
        end_line = args.get("end_line")
        s_idx = max(1, int(start_line)) if start_line is not None else 1
        e_idx = min(total_lines, int(end_line)) if end_line is not None else total_lines
        selected = "".join(lines[s_idx - 1 : e_idx]) if total_lines > 0 and s_idx <= e_idx else ""
        return {
            "path": self.guard.relative_display(target),
            "size_bytes": size,
            "total_lines": total_lines,
            "start_line": s_idx,
            "end_line": e_idx if total_lines > 0 else 0,
            "content": selected,
        }

    def _write_file(self, args: dict) -> Dict[str, Any]:
        rel = str(args.get("path", "")).strip()
        if not isinstance(args.get("content"), str):
            raise PolicyViolation(-32602, "write_file requires string 'content'")
        content = args["content"]
        create_backups = bool(args.get("create_backups", True))
        target = self.guard.resolve_path(rel, must_exist=False, allow_root=False)
        old_text = ""
        existed = target.exists()
        if existed and target.is_dir():
            raise PolicyViolation(-32021, f"Target is a directory: {rel}")
        backup_path = None
        if existed:
            try:
                old_text = target.read_text(encoding="utf-8", errors="replace")
            except Exception:
                old_text = ""
            if create_backups:
                backup_path = self._backup_file(target, self.guard.relative_display(target))
        written_bytes = self._atomic_write(target, content)
        rel_disp = self.guard.relative_display(target)
        return {
            "path": rel_disp,
            "created": not existed,
            "bytes_written": written_bytes,
            "backup_path": backup_path,
            "diff_summary": _diff_summary(old_text, content, rel_disp),
        }

    def _apply_patch(self, args: dict) -> Dict[str, Any]:
        rel = str(args.get("path", "")).strip()
        edits = args.get("edits")
        create_backups = bool(args.get("create_backups", True))
        if not isinstance(edits, list) or not edits:
            raise PolicyViolation(-32602, "apply_patch requires non-empty list 'edits'")
        target = self.guard.resolve_path(rel, must_exist=False, allow_root=False)
        rel_disp = self.guard.relative_display(target)
        existed = target.is_file()
        old_text = target.read_text(encoding="utf-8", errors="strict") if existed else ""
        updated = old_text

        for idx, edit in enumerate(edits):
            if not isinstance(edit, dict) or "old_text" not in edit or "new_text" not in edit:
                raise PolicyViolation(-32602, f"Edit #{idx} must contain 'old_text' and 'new_text'")
            needle = str(edit["old_text"])
            replacement = str(edit["new_text"])
            if needle == "":
                if existed and idx == 0:
                    raise PolicyViolation(-32025, "Cannot use empty old_text on an existing file")
                updated += replacement
                continue
            count = updated.count(needle)
            if count == 0:
                raise PolicyViolation(-32025, f"Edit #{idx} failed: old_text not found in {rel_disp}")
            if count > 1:
                raise PolicyViolation(-32025, f"Edit #{idx} ambiguous: old_text matched {count} times in {rel_disp}")
            updated = updated.replace(needle, replacement, 1)

        backup_path = self._backup_file(target, rel_disp) if (existed and create_backups) else None
        written_bytes = self._atomic_write(target, updated)
        return {
            "path": rel_disp,
            "created": not existed,
            "edits_applied": len(edits),
            "bytes_written": written_bytes,
            "backup_path": backup_path,
            "diff_summary": _diff_summary(old_text, updated, rel_disp),
        }

    def _filebox_upload(self, args: dict, client_name: str) -> Dict[str, Any]:
        rel = str(args.get("path", "")).strip()
        target = self.guard.resolve_path(rel, must_exist=True, allow_root=False)
        if not target.is_file():
            raise PolicyViolation(-32021, f"Not a file: {rel}")
        expire_style = str(args.get("expire_style", "day") or "day")
        if expire_style not in ("minute", "hour", "day", "forever", "count"):
            raise PolicyViolation(-32602, f"Invalid expire_style: {expire_style}")
        expire_value = int(args.get("expire_value", 7))
        if expire_style != "forever" and expire_value <= 0:
            raise PolicyViolation(-32602, "expire_value must be > 0")
        size = target.stat().st_size
        return {
            "transfer_id": f"tr_{int(time.time() * 1000) & 0xFFFFFFFF:08x}",
            "job_id": f"job_{int(time.time() * 1000) & 0xFFFFFFFF:08x}",
            "status": "running",
            "file_name": target.name,
            "size_bytes": size,
            "note": "Python reference core validated parameters; desktop C# core executes transfer.",
        }

    def _filebox_download(self, args: dict, client_name: str) -> Dict[str, Any]:
        import re

        code = str(args.get("code", "")).strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", code):
            raise PolicyViolation(-32602, f"Invalid filebox code: {code}")
        dest_rel = args.get("dest_path")
        if dest_rel:
            self.guard.resolve_path(str(dest_rel), must_exist=False, allow_root=False)
        return {
            "transfer_id": f"tr_{int(time.time() * 1000) & 0xFFFFFFFF:08x}",
            "job_id": f"job_{int(time.time() * 1000) & 0xFFFFFFFF:08x}",
            "status": "running",
            "code": code,
            "note": "Python reference core validated parameters; desktop C# core executes transfer.",
        }
