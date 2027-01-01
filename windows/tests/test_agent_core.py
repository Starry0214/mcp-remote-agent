#!/usr/bin/env python3
"""Unit tests for McpAgent core tools, security policy, job manager, and backoff."""

from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "windows" / "agent-core-py"))

from mcp_agent_core.bridge_client import compute_backoff_seconds
from mcp_agent_core.policy import (
    PERMISSION_CONFIRM_EVERY,
    PERMISSION_READONLY,
    check_high_risk_command,
    redact_sensitive,
    sanitize_subprocess_env,
)
from mcp_agent_core.tools import ToolExecutor


class AgentCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "ws"
        self.backups = Path(self._tmp.name) / "backups"
        self.outside = Path(self._tmp.name) / "outside.txt"
        self.outside.write_text("SECRET_OUTSIDE", encoding="utf-8")
        self.root.mkdir()
        self.backups.mkdir()
        self.audit_events = []
        self.exec = ToolExecutor(
            workspace_root=str(self.root),
            backup_dir=str(self.backups),
            permission_mode="workspace-auto",
            max_output_bytes=4096,
            audit_callback=self.audit_events.append,
        )

    def tearDown(self) -> None:
        self.exec.jobs.cancel_all()
        self._tmp.cleanup()

    def test_workspace_boundary_and_symlink_escape(self) -> None:
        for bad in ["../outside.txt", "..\\outside.txt", "/etc/passwd", "\\\\server\\share\\file", "C:\\Windows\\System32\\cmd.exe"]:
            res = self.exec.call_tool("read_file", {"path": bad})
            self.assertTrue(res["isError"], f"Should reject {bad}")

        # Symlink pointing outside workspace must be rejected
        link_path = self.root / "escape_link"
        os.symlink(str(self.outside), str(link_path))
        res = self.exec.call_tool("read_file", {"path": "escape_link"})
        self.assertTrue(res["isError"])

    def test_write_file_backup_and_apply_patch(self) -> None:
        # Create
        res = self.exec.call_tool("write_file", {"path": "demo.txt", "content": "alpha\nbeta\ngamma\n"})
        self.assertFalse(res["isError"])
        self.assertTrue(res["structuredContent"]["created"])

        # Overwrite creates backup
        res2 = self.exec.call_tool("write_file", {"path": "demo.txt", "content": "alpha\nBETA\ngamma\n"})
        self.assertFalse(res2["isError"])
        self.assertIsNotNone(res2["structuredContent"]["backup_path"])
        self.assertTrue(Path(res2["structuredContent"]["backup_path"]).is_file())

        # apply_patch: modify existing
        p_ok = self.exec.call_tool(
            "apply_patch",
            {"path": "demo.txt", "edits": [{"old_text": "BETA", "new_text": "delta"}]},
        )
        self.assertFalse(p_ok["isError"])
        self.assertIn("delta", (self.root / "demo.txt").read_text(encoding="utf-8"))

        # apply_patch: create new file
        p_new = self.exec.call_tool(
            "apply_patch",
            {"path": "created.txt", "edits": [{"old_text": "", "new_text": "hello new\n"}]},
        )
        self.assertFalse(p_new["isError"])
        self.assertTrue(p_new["structuredContent"]["created"])

        # apply_patch: fail when old_text not found
        p_fail = self.exec.call_tool(
            "apply_patch",
            {"path": "demo.txt", "edits": [{"old_text": "DOES_NOT_EXIST", "new_text": "x"}]},
        )
        self.assertTrue(p_fail["isError"])

    def test_run_command_timeout_truncation_and_cancel_idempotent(self) -> None:
        # Timeout
        res_to = self.exec.call_tool("run_command", {"command": "sleep 5", "timeout_seconds": 1})
        self.assertFalse(res_to["isError"])
        st = res_to["structuredContent"]
        self.assertEqual(st["status"], "timeout")
        self.assertTrue(st["timed_out"])

        # Truncation marker (max_output_bytes=4096)
        res_tr = self.exec.call_tool(
            "run_command",
            {"command": "python3 -c \"print('A' * 10000)\""},
        )
        self.assertTrue(res_tr["structuredContent"]["truncated"])

        # Background + incremental cursor + idempotent cancel
        bg = self.exec.call_tool(
            "run_command",
            {"command": "echo part1; sleep 0.3; echo part2; sleep 10", "background": True},
        )
        job_id = bg["structuredContent"]["job_id"]
        deadline = time.monotonic() + 3.0
        o1 = {"stdout": "", "next_cursor": "0:0"}
        while time.monotonic() < deadline:
            chunk = self.exec.call_tool("job_output", {"job_id": job_id, "cursor": o1["next_cursor"]})["structuredContent"]
            o1["stdout"] += chunk["stdout"]
            o1["next_cursor"] = chunk["next_cursor"]
            if "part1" in o1["stdout"]:
                break
            time.sleep(0.05)
        self.assertIn("part1", o1["stdout"])
        combined = o1["stdout"]
        deadline = time.monotonic() + 3.0
        o2 = {"stdout": "", "next_cursor": o1["next_cursor"]}
        while "part2" not in combined and time.monotonic() < deadline:
            chunk = self.exec.call_tool("job_output", {"job_id": job_id, "cursor": o2["next_cursor"]})["structuredContent"]
            o2["stdout"] += chunk["stdout"]
            combined += chunk["stdout"]
            o2["next_cursor"] = chunk["next_cursor"]
            if "part2" in combined:
                break
            time.sleep(0.05)
        self.assertIn("part2", combined)

        c1 = self.exec.call_tool("job_cancel", {"job_id": job_id})["structuredContent"]
        c2 = self.exec.call_tool("job_cancel", {"job_id": job_id})["structuredContent"]
        self.assertEqual(c1["status"], "cancelled")
        self.assertFalse(c1["already_finished"])
        self.assertTrue(c2["already_finished"])

    def test_permission_modes_high_risk_and_redaction(self) -> None:
        self.assertIsNotNone(check_high_risk_command("powershell -EncodedCommand ZQBjAGgAbwA="))
        self.assertIsNotNone(check_high_risk_command("format C: /q"))
        self.assertIsNotNone(check_high_risk_command("reg add HKLM\\Software\\Test"))

        blocked = self.exec.call_tool("run_command", {"command": "shutdown /r /t 0"})
        self.assertTrue(blocked["isError"])

        # Readonly mode blocks write_file & run_command
        ro = ToolExecutor(str(self.root), str(self.backups), permission_mode=PERMISSION_READONLY)
        self.assertTrue(ro.call_tool("write_file", {"path": "x.txt", "content": "hi"})["isError"])
        self.assertTrue(ro.call_tool("run_command", {"command": "echo hi"})["isError"])
        self.assertFalse(ro.call_tool("list_dir", {})["isError"])

        # Confirm-every denies without callback
        ce = ToolExecutor(str(self.root), str(self.backups), permission_mode=PERMISSION_CONFIRM_EVERY)
        self.assertTrue(ce.call_tool("write_file", {"path": "x.txt", "content": "hi"})["isError"])

        # Env sanitization strips tokens/secrets
        env = sanitize_subprocess_env({"PATH": "/bin", "MCP_DEVICE_TOKEN": "secret123", "HOME": "/tmp"})
        self.assertIn("PATH", env)
        self.assertNotIn("MCP_DEVICE_TOKEN", env)

        # Redaction masks secrets
        red = redact_sensitive("Authorization: Bearer mcp_cli_abcdef1234567890")
        self.assertNotIn("mcp_cli_abcdef1234567890", red)

    def test_backoff_and_pause(self) -> None:
        d0 = compute_backoff_seconds(0, base=1.0, cap=60.0)
        d5 = compute_backoff_seconds(5, base=1.0, cap=60.0)
        self.assertGreaterEqual(d0, 0.5)
        self.assertGreater(d5, d0)

        self.exec.paused = True
        self.assertTrue(self.exec.call_tool("list_dir", {})["isError"])
        self.exec.paused = False
        self.assertFalse(self.exec.call_tool("list_dir", {})["isError"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
