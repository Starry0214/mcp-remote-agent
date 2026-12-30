#!/usr/bin/env python3
"""Tests for bash shell support and UTF-8 Chinese encoding in Python agent-core-py."""

from __future__ import annotations

import os
import platform
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "windows" / "agent-core-py"))

from mcp_agent_core.tools import TOOL_DEFINITIONS, ToolExecutor


class BashAndEncodingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "ws"
        self.backups = Path(self._tmp.name) / "backups"
        self.root.mkdir()
        self.backups.mkdir()
        self.exec = ToolExecutor(
            workspace_root=str(self.root),
            backup_dir=str(self.backups),
            permission_mode="workspace-auto",
            max_output_bytes=65536,
        )

    def tearDown(self) -> None:
        self.exec.jobs.cancel_all()
        self._tmp.cleanup()

    def test_schema_includes_bash(self) -> None:
        rc = next(t for t in TOOL_DEFINITIONS if t["name"] == "run_command")
        self.assertEqual(
            rc["inputSchema"]["properties"]["shell"]["enum"],
            ["auto", "powershell", "pwsh", "cmd", "bash"],
        )

    def test_bash_chinese_quotes_pipe_and_script(self) -> None:
        r = self.exec.call_tool(
            "run_command",
            {
                "command": "V='你好，世界'; echo \"$V\"; printf '值=%s\\n' 'a b'; printf '1\\n2\\n3\\n' | wc -l",
                "shell": "bash",
            },
        )
        self.assertFalse(r["isError"])
        sc = r["structuredContent"]
        self.assertEqual(sc["exit_code"], 0)
        self.assertIn("你好，世界", sc["stdout"])
        self.assertIn("值=a b", sc["stdout"])
        self.assertIn("3", sc["stdout"])
        self.assertNotIn("\ufffd", sc["stdout"])

        # write_file .sh should force LF & no BOM
        w = self.exec.call_tool(
            "write_file",
            {"path": "中文脚本.sh", "content": "#!/usr/bin/env bash\r\necho '脚本你好'\r\n"},
        )
        self.assertFalse(w["isError"])
        raw = (self.root / "中文脚本.sh").read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r", raw)

        r2 = self.exec.call_tool("run_command", {"command": "bash ./中文脚本.sh", "shell": "bash"})
        self.assertFalse(r2["isError"])
        self.assertIn("脚本你好", r2["structuredContent"]["stdout"])

    def test_bash_background_and_cancel(self) -> None:
        bg = self.exec.call_tool(
            "run_command",
            {"command": "echo 'PY_BG_你好'; sleep 30", "shell": "bash", "background": True},
        )
        job_id = bg["structuredContent"]["job_id"]
        time.sleep(0.35)
        o = self.exec.call_tool("job_output", {"job_id": job_id, "cursor": "0:0"})["structuredContent"]
        self.assertIn("PY_BG_你好", o["stdout"])
        c = self.exec.call_tool("job_cancel", {"job_id": job_id})["structuredContent"]
        self.assertEqual(c["status"], "cancelled")

    def test_powershell_and_cmd_chinese(self) -> None:
        if platform.system() != "Windows":
            return
        r_ps = self.exec.call_tool("run_command", {"command": "Write-Output '你好PS'", "shell": "powershell"})
        self.assertFalse(r_ps["isError"])
        self.assertIn("你好PS", r_ps["structuredContent"]["stdout"])
        self.assertNotIn("\ufffd", r_ps["structuredContent"]["stdout"])

        r_cmd = self.exec.call_tool("run_command", {"command": "echo 你好CMD", "shell": "cmd"})
        self.assertFalse(r_cmd["isError"])
        self.assertIn("你好CMD", r_cmd["structuredContent"]["stdout"])
        self.assertNotIn("\ufffd", r_cmd["structuredContent"]["stdout"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
