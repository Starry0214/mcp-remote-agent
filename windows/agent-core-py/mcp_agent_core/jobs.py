"""Background/foreground command job manager with process-tree termination and incremental cursor reads."""

from __future__ import annotations

import os
import platform
import shlex
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .policy import sanitize_subprocess_env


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
    proc: Optional[subprocess.Popen] = None
    lock: threading.Lock = field(default_factory=threading.Lock)
    done_event: threading.Event = field(default_factory=threading.Event)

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
            return {
                "job_id": self.job_id,
                "tool_name": self.tool_name,
                "client_name": self.client_name,
                "command": self.command,
                "cwd": self.cwd,
                "shell": self.shell,
                "pid": self.pid,
                "status": self.status,
                "exit_code": self.exit_code,
                "started_at": self.started_at,
                "ended_at": self.ended_at,
                "duration_ms": self.duration_ms,
                "stdout_bytes": self.stdout_total_bytes,
                "stderr_bytes": self.stderr_total_bytes,
                "output_bytes": self.output_bytes,
                "truncated": self.truncated,
                "timed_out": self.timed_out,
                "cancelled": self.cancelled,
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
    def __init__(self, max_output_bytes: int = 1024 * 1024, max_jobs_retained: int = 100) -> None:
        self.max_output_bytes = max_output_bytes
        self.max_jobs_retained = max_jobs_retained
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

    def get_job(self, job_id: str) -> Optional[ManagedJob]:
        with self._lock:
            return self._jobs.get(job_id)

    def start_command(
        self,
        command: str,
        cwd: str,
        cwd_display: str,
        shell: str = "auto",
        timeout_seconds: int = 30,
        client_name: str = "unknown",
    ) -> ManagedJob:
        argv, resolved_shell, extra_env, prepend_paths = _build_shell_argv(command, shell)
        job_id = f"job_{uuid.uuid4().hex[:12]}"
        job = ManagedJob(
            job_id=job_id,
            tool_name="run_command",
            client_name=client_name,
            command=command,
            cwd=cwd_display,
            shell=resolved_shell,
            timeout_seconds=max(1, int(timeout_seconds)),
            max_buffer_bytes=self.max_output_bytes,
            status="queued",
        )
        with self._lock:
            self._jobs[job_id] = job
            if len(self._jobs) > self.max_jobs_retained:
                for old_id, old_job in list(self._jobs.items()):
                    if old_job.status not in ("queued", "running"):
                        del self._jobs[old_id]
                        if len(self._jobs) <= self.max_jobs_retained:
                            break

        env = sanitize_subprocess_env()
        env.update(extra_env)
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

        proc = subprocess.Popen(argv, **kwargs)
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
            try:
                rc = proc.wait(timeout=job.timeout_seconds)
            except subprocess.TimeoutExpired:
                with job.lock:
                    job.timed_out = True
                _terminate_process_tree(proc)
                rc = proc.wait()
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            with job.lock:
                job.exit_code = rc
                job.ended_at = _iso_now()
                job.end_mono = time.monotonic()
                if job.cancelled:
                    job.status = "cancelled"
                elif job.timed_out:
                    job.status = "timeout"
                elif rc == 0:
                    job.status = "succeeded"
                else:
                    job.status = "failed"
            job.done_event.set()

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
