"""Background/foreground command job manager with process-tree termination and incremental cursor reads."""

from __future__ import annotations

import os
import platform
import re
import shlex
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from .policy import sanitize_subprocess_env

_SESSION_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")


def is_valid_session_id(session_id: Optional[str]) -> bool:
    return bool(session_id and _SESSION_ID_RE.fullmatch(session_id))


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _terminate_process_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if platform.system() == "Windows":
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            return
        except Exception:
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except ProcessLookupError:
            return
        except Exception:
            try:
                proc.terminate()
            except Exception:
                return
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return
            time.sleep(0.05)
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


@dataclass
class ManagedJob:
    job_id: str
    tool_name: str
    client_name: str
    command: str
    cwd: str
    shell: str
    timeout_seconds: int
    max_buffer_bytes: int
    status: str = "queued"  # queued/running/succeeded/failed/cancelled/timeout
    pid: Optional[int] = None
    exit_code: Optional[int] = None
    started_at: str = field(default_factory=_iso_now)
    ended_at: Optional[str] = None
    start_mono: float = field(default_factory=time.monotonic)
    end_mono: Optional[float] = None
    stdout_buf: bytearray = field(default_factory=bytearray)
    stderr_buf: bytearray = field(default_factory=bytearray)
    stdout_total_bytes: int = 0
    stderr_total_bytes: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    stdout_dropped_bytes: int = 0
    stderr_dropped_bytes: int = 0
    timed_out: bool = False
    cancelled: bool = False
    session_id: str = ""
    lock_key: Optional[str] = None
    lease_token: Optional[str] = None
    result_file_full_path: Optional[str] = None
    result_file_display: Optional[str] = None
    result_file_pre_exists: bool = False
    result_file_pre_mtime: Optional[float] = None
    result_file_pre_size: Optional[int] = None
    result_file_pre_sha256: Optional[str] = None
    description: str = ""
    result_status: Optional[str] = None
    result_content: Optional[str] = None
    result_truncated: bool = False
    result_error: Optional[str] = None
    partial_side_effect_hint: Optional[str] = None
    release_lease_cb: Optional[Callable[[], Any]] = None
    populate_result_cb: Optional[Callable[["ManagedJob"], Any]] = None
    _lease_released: bool = False
    _result_populated: bool = False
    proc: Optional[subprocess.Popen] = None
    lock: threading.Lock = field(default_factory=threading.Lock)
    result_lock: threading.Lock = field(default_factory=threading.Lock)
    done_event: threading.Event = field(default_factory=threading.Event)

    def try_mark_terminal_state(self, status: str, exit_code: int, partial_side_effect_hint: Optional[str] = None) -> bool:
        with self.lock:
            if self.status in ("succeeded", "failed", "cancelled", "timeout"):
                return False
            self.exit_code = exit_code
            self.ended_at = _iso_now()
            self.end_mono = time.monotonic()
            self.status = status
            if partial_side_effect_hint:
                self.partial_side_effect_hint = partial_side_effect_hint
            return True

    def release_lease_once(self) -> None:
        with self.lock:
            if self._lease_released:
                return
            self._lease_released = True
            cb = self.release_lease_cb
        if cb is not None:
            try:
                cb()
            except Exception:
                pass

    def populate_result_once(self) -> None:
        with self.result_lock:
            if self._result_populated:
                return
            self._result_populated = True
            cb = self.populate_result_cb
            if cb is not None:
                try:
                    cb(self)
                except Exception:
                    pass

    @property
    def duration_ms(self) -> int:
        end = self.end_mono if self.end_mono is not None else time.monotonic()
        return int(max(0.0, (end - self.start_mono) * 1000))

    @property
    def output_bytes(self) -> int:
        return self.stdout_total_bytes + self.stderr_total_bytes

    @property
    def truncated(self) -> bool:
        return self.stdout_truncated or self.stderr_truncated

    def append_stream(self, stream_name: str, chunk: bytes) -> None:
        if not chunk:
            return
        with self.lock:
            if stream_name == "stdout":
                self.stdout_total_bytes += len(chunk)
                remaining = self.max_buffer_bytes - len(self.stdout_buf)
                if remaining > 0:
                    self.stdout_buf.extend(chunk[:remaining])
                if len(chunk) > max(0, remaining):
                    self.stdout_truncated = True
                    self.stdout_dropped_bytes += len(chunk) - max(0, remaining)
            else:
                self.stderr_total_bytes += len(chunk)
                remaining = self.max_buffer_bytes - len(self.stderr_buf)
                if remaining > 0:
                    self.stderr_buf.extend(chunk[:remaining])
                if len(chunk) > max(0, remaining):
                    self.stderr_truncated = True
                    self.stderr_dropped_bytes += len(chunk) - max(0, remaining)

    def to_status_dict(self) -> Dict[str, Any]:
        with self.lock:
            rem: Optional[int] = None
            if self.timeout_seconds > 0 and self.ended_at is None:
                rem = max(0, int(round(self.timeout_seconds - (time.monotonic() - self.start_mono))))
            return {
                "job_id": self.job_id,
                "tool_name": self.tool_name,
                "description": self.description or self.command[:80],
                "client_name": self.client_name,
                "command": self.command,
                "cwd": self.cwd,
                "shell": self.shell,
                "pid": self.pid,
                "status": self.status,
                "exit_code": self.exit_code,
                "exit_hint": None,
                "diagnostics": None,
                "notes": None,
                "started_at": self.started_at,
                "ended_at": self.ended_at,
                "duration_ms": self.duration_ms,
                "stdout_bytes": self.stdout_total_bytes,
                "stderr_bytes": self.stderr_total_bytes,
                "output_bytes": self.output_bytes,
                "truncated": self.truncated,
                "timed_out": self.timed_out,
                "cancelled": self.cancelled,
                "timeout_seconds": self.timeout_seconds,
                "remaining_seconds": rem,
                "session_id": self.session_id or None,
                "lock_key": self.lock_key,
                "result_status": self.result_status,
                "partial_side_effect_hint": self.partial_side_effect_hint,
            }

    def _decode_bytes(self, data: bytes) -> str:
        try:
            return data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            if self.shell == "cmd":
                try:
                    return data.decode("gbk", errors="strict")
                except UnicodeDecodeError:
                    pass
            return data.decode("utf-8", errors="replace")

    def read_output_slice(
        self, stdout_cursor: int = 0, stderr_cursor: int = 0, max_chunk_bytes: int = 65536
    ) -> Dict[str, Any]:
        with self.lock:
            sc = max(0, min(int(stdout_cursor), len(self.stdout_buf)))
            ec = max(0, min(int(stderr_cursor), len(self.stderr_buf)))
            out_slice = bytes(self.stdout_buf[sc : sc + max_chunk_bytes])
            err_slice = bytes(self.stderr_buf[ec : ec + max_chunk_bytes])
            next_sc = sc + len(out_slice)
            next_ec = ec + len(err_slice)
            has_more = next_sc < len(self.stdout_buf) or next_ec < len(self.stderr_buf)
            return {
                "job_id": self.job_id,
                "status": self.status,
                "stdout": self._decode_bytes(out_slice),
                "stderr": self._decode_bytes(err_slice),
                "next_cursor": f"{next_sc}:{next_ec}",
                "stdout_cursor": next_sc,
                "stderr_cursor": next_ec,
                "has_more": has_more,
                "truncated": self.truncated,
                "stdout_truncated": self.stdout_truncated,
                "stderr_truncated": self.stderr_truncated,
                "exit_code": self.exit_code,
            }


def resolve_bash_path(base_dir: Optional[str] = None) -> Optional[str]:
    env_path = os.environ.get("MCP_AGENT_BASH_PATH", "").strip()
    if env_path and os.path.isfile(env_path):
        return os.path.abspath(env_path)

    if platform.system() == "Windows":
        roots: List[str] = []
        if base_dir:
            roots.append(base_dir)
        exe_dir = os.path.dirname(os.path.abspath(__file__))
        roots.append(exe_dir)
        candidates = []
        for root in roots:
            candidates.append(os.path.join(root, "bash", "usr", "bin", "bash.exe"))
            candidates.append(os.path.join(root, "bash", "bin", "bash.exe"))
        candidates.extend([
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files (x86)\Git\bin\bash.exe",
        ])
        local_appdata = os.environ.get("LOCALAPPDATA", "")
        if local_appdata:
            candidates.append(os.path.join(local_appdata, "Programs", "Git", "bin", "bash.exe"))
        for c in candidates:
            if os.path.isfile(c):
                return os.path.abspath(c)
        # Fallback: derive from git.exe on PATH
        import shutil
        git_exe = shutil.which("git")
        if git_exe:
            git_dir = os.path.dirname(git_exe)
            derived = os.path.abspath(os.path.join(git_dir, "..", "bin", "bash.exe"))
            if os.path.isfile(derived):
                return derived
        return None

    for c in ("/bin/bash", "/usr/bin/bash"):
        if os.path.isfile(c):
            return c
    return None


def _build_shell_argv(command: str, shell: str) -> tuple[List[str], str, Dict[str, str], List[str]]:
    chosen = (shell or "auto").lower().strip()
    extra_env: Dict[str, str] = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    prepend_paths: List[str] = []
    if platform.system() == "Windows":
        if chosen == "bash":
            bash_exe = resolve_bash_path()
            if not bash_exe:
                raise FileNotFoundError(
                    "Git Bash (bash.exe) not found. Set MCP_AGENT_BASH_PATH, bundle bash\\bin\\bash.exe, or install Git for Windows."
                )
            extra_env["LANG"] = "C.UTF-8"
            extra_env["LC_ALL"] = "C.UTF-8"
            extra_env["CHERE_INVOKING"] = "1"
            bash_dir = os.path.dirname(bash_exe)
            parent = os.path.dirname(bash_dir)
            git_root = os.path.dirname(parent) if os.path.basename(parent).lower() == "usr" else parent
            usr_bin = os.path.join(git_root, "usr", "bin")
            bin_dir = os.path.join(git_root, "bin")
            if os.path.isdir(usr_bin):
                prepend_paths.append(usr_bin)
            if os.path.isdir(bin_dir):
                prepend_paths.append(bin_dir)
            return [bash_exe, "--noprofile", "--norc", "-c", command], "bash", extra_env, prepend_paths
        if chosen == "cmd":
            return ["cmd.exe", "/d", "/c", f"chcp 65001 >nul & {command}"], "cmd", extra_env, prepend_paths
        ps_prelude = "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); $OutputEncoding = [Console]::OutputEncoding; "
        if chosen == "pwsh":
            return ["pwsh.exe", "-NoProfile", "-NonInteractive", "-Command", ps_prelude + command], "pwsh", extra_env, prepend_paths
        if chosen in ("auto", "powershell"):
            return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_prelude + command], "powershell", extra_env, prepend_paths
        raise ValueError(f"Unsupported shell: {shell}")
    else:
        if chosen == "bash":
            extra_env["LANG"] = "C.UTF-8"
            extra_env["LC_ALL"] = "C.UTF-8"
            bash_exe = resolve_bash_path() or "/bin/bash"
            return [bash_exe, "--noprofile", "--norc", "-c", command], "bash", extra_env, prepend_paths
        if chosen in ("auto", "sh"):
            return ["/bin/sh", "-c", command], "sh", extra_env, prepend_paths
        if chosen in ("powershell", "pwsh", "cmd"):
            return ["/bin/sh", "-c", command], f"{chosen}(sh-compat)", extra_env, prepend_paths
        raise ValueError(f"Unsupported shell: {shell}")


class JobManager:
    def __init__(
        self,
        max_output_bytes: int = 1024 * 1024,
        max_jobs_retained: int = 200,
        max_running_jobs: int = 32,
    ) -> None:
        self.max_output_bytes = max_output_bytes
        self.max_jobs_retained = max_jobs_retained
        self.max_running_jobs = max_running_jobs
        self._lock = threading.RLock()
        self._jobs: Dict[str, ManagedJob] = {}

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for j in self._jobs.values() if j.status == "running")

    def queued_count(self) -> int:
        with self._lock:
            return sum(1 for j in self._jobs.values() if j.status == "queued")

    def list_jobs(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [j.to_status_dict() for j in reversed(list(self._jobs.values()))]

    def list_jobs_filtered(
        self,
        session_id: Optional[str] = None,
        session_only: bool = True,
        status: str = "all",
        limit: int = 20,
    ) -> Tuple[List[Dict[str, Any]], bool, Optional[str]]:
        clamped = max(1, min(100, int(limit)))
        norm_status = (status or "all").strip().lower()
        session_filter_applied = False
        reason: Optional[str] = None
        with self._lock:
            items = list(reversed(list(self._jobs.values())))
        if session_only:
            if is_valid_session_id(session_id):
                items = [j for j in items if j.session_id == session_id]
                session_filter_applied = True
            else:
                reason = "missing_session_id"
        if norm_status == "running":
            items = [j for j in items if j.status in ("queued", "running")]
        return [j.to_status_dict() for j in items[:clamped]], session_filter_applied, reason

    def get_job(self, job_id: str) -> Optional[ManagedJob]:
        with self._lock:
            return self._jobs.get(job_id)

    def _prune_completed_locked(self) -> None:
        finished = [
            (jid, j)
            for jid, j in self._jobs.items()
            if j.status in ("succeeded", "failed", "cancelled", "timeout")
        ]
        finished.sort(key=lambda item: item[1].end_mono if item[1].end_mono is not None else item[1].start_mono)
        excess = len(finished) - self.max_jobs_retained
        for jid, _ in finished[: max(0, excess)]:
            del self._jobs[jid]

    def start_command(
        self,
        command: str,
        cwd: str,
        cwd_display: str,
        shell: str = "auto",
        timeout_seconds: int = 30,
        client_name: str = "unknown",
        description: str = "",
        session_id: str = "",
        lock_key: Optional[str] = None,
        lease_token: Optional[str] = None,
        result_file_full_path: Optional[str] = None,
        result_file_display: Optional[str] = None,
        result_file_pre_exists: bool = False,
        result_file_pre_mtime: Optional[float] = None,
        result_file_pre_size: Optional[int] = None,
        result_file_pre_sha256: Optional[str] = None,
        release_lease_cb: Optional[Callable[[], Any]] = None,
        populate_result_cb: Optional[Callable[[ManagedJob], Any]] = None,
    ) -> ManagedJob:
        valid_sid = session_id if is_valid_session_id(session_id) else ""
        argv, resolved_shell, extra_env, prepend_paths = _build_shell_argv(command, shell)
        effective_timeout = 0 if int(timeout_seconds) <= 0 else int(timeout_seconds)
        job_id = f"job_{uuid.uuid4().hex[:12]}"
        job = ManagedJob(
            job_id=job_id,
            tool_name="run_command",
            client_name=client_name,
            command=command,
            description=description,
            cwd=cwd_display,
            shell=resolved_shell,
            timeout_seconds=effective_timeout,
            max_buffer_bytes=self.max_output_bytes,
            status="queued",
            session_id=valid_sid,
            lock_key=lock_key,
            lease_token=lease_token,
            result_file_full_path=result_file_full_path,
            result_file_display=result_file_display,
            result_file_pre_exists=result_file_pre_exists,
            result_file_pre_mtime=result_file_pre_mtime,
            result_file_pre_size=result_file_pre_size,
            result_file_pre_sha256=result_file_pre_sha256,
            release_lease_cb=release_lease_cb,
            populate_result_cb=populate_result_cb,
        )
        with self._lock:
            active_or_queued = sum(1 for j in self._jobs.values() if j.status in ("running", "queued"))
            if active_or_queued >= self.max_running_jobs:
                raise RuntimeError(f"已达到最大并发运行任务数上限 ({self.max_running_jobs})")
            self._jobs[job_id] = job
            self._prune_completed_locked()

        env = sanitize_subprocess_env()
        env.update(extra_env)
        if valid_sid:
            env["MCP_SESSION_ID"] = valid_sid
        else:
            env.pop("MCP_SESSION_ID", None)
        if prepend_paths:
            cur_path = env.get("PATH", "")
            prefix = os.pathsep.join(prepend_paths)
            env["PATH"] = f"{prefix}{os.pathsep}{cur_path}" if cur_path else prefix
        kwargs: Dict[str, Any] = {
            "cwd": cwd,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "stdin": subprocess.DEVNULL,
            "env": env,
        }
        if platform.system() == "Windows":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        else:
            kwargs["start_new_session"] = True

        try:
            proc = subprocess.Popen(argv, **kwargs)
        except Exception as exc:
            job.append_stream("stderr", f"启动进程失败: {exc}\n".encode("utf-8", errors="replace"))
            job.try_mark_terminal_state("failed", -1)
            job.release_lease_once()
            job.done_event.set()
            with self._lock:
                self._prune_completed_locked()
            raise

        with job.lock:
            job.proc = proc
            job.pid = proc.pid
            job.status = "running"
            job.start_mono = time.monotonic()

        def _pump(stream, stream_name: str) -> None:
            try:
                while True:
                    chunk = stream.read1(4096) if hasattr(stream, 'read1') else stream.read(4096)
                    if not chunk:
                        break
                    job.append_stream(stream_name, chunk)
            except Exception:
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        def _waiter() -> None:
            t_out = threading.Thread(target=_pump, args=(proc.stdout, "stdout"), daemon=True)
            t_err = threading.Thread(target=_pump, args=(proc.stderr, "stderr"), daemon=True)
            t_out.start()
            t_err.start()
            rc = -1
            try:
                try:
                    if job.timeout_seconds <= 0:
                        rc = proc.wait()
                    else:
                        rc = proc.wait(timeout=job.timeout_seconds)
                except subprocess.TimeoutExpired:
                    with job.lock:
                        job.timed_out = True
                    _terminate_process_tree(proc)
                    try:
                        rc = proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        rc = -1
                t_out.join(timeout=2.0)
                t_err.join(timeout=2.0)
            finally:
                with job.lock:
                    cancelled = job.cancelled
                    timed_out = job.timed_out
                if cancelled:
                    final_status = "cancelled"
                    hint = None
                elif timed_out:
                    final_status = "timeout"
                    hint = "命令已超时并尝试终止进程树，但此前产生的磁盘/设备/外部副作用可能未回滚，重试前请先核对现场状态。"
                elif rc == 0:
                    final_status = "succeeded"
                    hint = None
                else:
                    final_status = "failed"
                    hint = None
                job.try_mark_terminal_state(final_status, rc, hint)
                job.populate_result_once()
                job.release_lease_once()
                job.done_event.set()
                with self._lock:
                    self._prune_completed_locked()

        threading.Thread(target=_waiter, daemon=True).start()
        return job

    def cancel_job(self, job_id: str) -> Dict[str, Any]:
        job = self.get_job(job_id)
        if job is None:
            return {"found": False, "job_id": job_id, "status": "not_found", "already_finished": False}
        with job.lock:
            if job.status in ("succeeded", "failed", "cancelled", "timeout"):
                return {
                    "found": True,
                    "job_id": job_id,
                    "status": job.status,
                    "already_finished": True,
                    "cancelled": job.cancelled,
                }
            job.cancelled = True
            proc = job.proc
        if proc is not None:
            _terminate_process_tree(proc)
        job.done_event.wait(timeout=5.0)
        if job.try_mark_terminal_state("cancelled", -1):
            job.append_stream("stderr", "取消任务时未检测到可结束的活动进程，已强制标记为已取消。\n".encode("utf-8"))
            job.populate_result_once()
            job.release_lease_once()
            job.done_event.set()
            with self._lock:
                self._prune_completed_locked()
        with job.lock:
            return {
                "found": True,
                "job_id": job_id,
                "status": job.status,
                "already_finished": False,
                "cancelled": True,
                "exit_code": job.exit_code,
            }

    def cancel_all(self) -> List[Dict[str, Any]]:
        with self._lock:
            running_ids = [jid for jid, j in self._jobs.items() if j.status in ("queued", "running")]
        return [self.cancel_job(jid) for jid in running_ids]
