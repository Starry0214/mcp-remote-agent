"""Unit tests for Python parity: SkillStore, ResourceLeaseManager, job_wait, list_jobs, and session_id."""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT_CORE = ROOT / "agent-core-py"
if str(AGENT_CORE) not in sys.path:
    sys.path.insert(0, str(AGENT_CORE))

from mcp_agent_core.leases import ResourceLeaseManager
from mcp_agent_core.skills import SkillSecurityError, SkillStore, is_valid_skill_name
from mcp_agent_core.tools import ToolExecutor


class TestSkillsAndLeases(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="mcp_py_skill_")
        self.root = Path(self.tmp.name)
        self.backup = self.root / ".backups"
        self.executor = ToolExecutor(str(self.root), str(self.backup), permission_mode="workspace-auto")

    def tearDown(self) -> None:
        self.executor.jobs.cancel_all()
        self.tmp.cleanup()

    def test_skill_name_validation(self) -> None:
        self.assertTrue(is_valid_skill_name("my-skill-1"))
        self.assertFalse(is_valid_skill_name("../escape"))
        self.assertFalse(is_valid_skill_name("CON"))
        self.assertFalse(is_valid_skill_name("BadName"))

    def test_import_list_read_and_security(self) -> None:
        src = self.root / "demo_src"
        (src / "scripts").mkdir(parents=True)
        (src / "SKILL.md").write_text("---\ndescription: Demo\ntags: a,b\n---\n# Hello\n", encoding="utf-8")
        (src / "scripts" / "run.sh").write_text("echo hi\n", encoding="utf-8")

        res = self.executor.call_tool("import_skill", {"source_path": "demo_src", "name": "demo-skill"})
        self.assertFalse(res["isError"])

        listed = self.executor.call_tool("list_skills", {})
        self.assertFalse(listed["isError"])
        self.assertEqual(len(listed["structuredContent"]["skills"]), 1)

        read_ok = self.executor.call_tool("read_skill", {"name": "demo-skill"})
        self.assertFalse(read_ok["isError"])
        self.assertIn("Hello", read_ok["structuredContent"]["content"])

        read_esc = self.executor.call_tool("read_skill", {"name": "demo-skill", "file": "../other/SKILL.md"})
        self.assertTrue(read_esc["isError"])
        self.assertEqual(read_esc["structuredContent"]["error_code"], "PATH_ESCAPE")

        bad_zip = self.root / "slip.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("../evil.txt", "boom")
        slip = self.executor.call_tool("import_skill", {"source_path": "slip.zip", "name": "slip-skill"})
        self.assertTrue(slip["isError"])
        self.assertEqual(slip["structuredContent"]["error_code"], "PATH_ESCAPE")

    def test_lease_empty_session_and_aba_release(self) -> None:
        mgr = ResourceLeaseManager()
        r1 = mgr.acquire("res:1", "", "j1", 30.0, 0.0)
        self.assertTrue(r1.acquired)
        r2 = mgr.acquire("res:1", "", "j2", 30.0, 0.0)
        self.assertFalse(r2.acquired)
        self.assertEqual(r2.error_code, "LOCK_BUSY")
        self.assertFalse(mgr.release("res:1", "wrong"))
        self.assertTrue(mgr.release("res:1", r1.lease_token or ""))

    def test_job_wait_and_list_jobs_session_filter(self) -> None:
        cmd = "echo ok" if os.name != "nt" else "echo ok"
        r1 = self.executor.call_tool("run_command", {"command": cmd, "shell": "cmd" if os.name == "nt" else "bash", "background": True}, "cli", "sess_1")
        r2 = self.executor.call_tool("run_command", {"command": cmd, "shell": "cmd" if os.name == "nt" else "bash", "background": True}, "cli", "sess_2")
        j1 = r1["structuredContent"]["job_id"]
        j2 = r2["structuredContent"]["job_id"]
        self.executor.call_tool("job_wait", {"job_id": j1, "wait_seconds": 10})
        self.executor.call_tool("job_wait", {"job_id": j2, "wait_seconds": 10})

        l1 = self.executor.call_tool("list_jobs", {"session_only": True}, "cli", "sess_1")
        self.assertTrue(l1["structuredContent"]["session_filter_applied"])
        self.assertEqual(l1["structuredContent"]["count"], 1)

        l_none = self.executor.call_tool("list_jobs", {"session_only": True}, "cli", "")
        self.assertFalse(l_none["structuredContent"]["session_filter_applied"])
        self.assertEqual(l_none["structuredContent"]["reason"], "missing_session_id")
        self.assertEqual(l_none["structuredContent"]["count"], 2)

    def test_lease_fifo_canceled_head_does_not_block(self) -> None:
        mgr = ResourceLeaseManager()
        r1 = mgr.acquire("res:fifo", "s1", "j1", 30.0, 0.0)
        self.assertTrue(r1.acquired)

        results: dict[str, object] = {}

        def w1() -> None:
            results["w1"] = mgr.acquire("res:fifo", "s2", "j2", 30.0, 0.1)

        def w2() -> None:
            time.sleep(0.03)
            results["w2"] = mgr.acquire("res:fifo", "s3", "j3", 30.0, 2.0)

        t1 = threading.Thread(target=w1)
        t2 = threading.Thread(target=w2)
        t1.start()
        t2.start()
        t1.join(timeout=2.0)
        self.assertFalse(results["w1"].acquired)

        self.assertTrue(mgr.release("res:fifo", r1.lease_token or ""))
        t2.join(timeout=2.0)
        self.assertTrue(results["w2"].acquired)
        self.assertTrue(mgr.release("res:fifo", results["w2"].lease_token or ""))

    def test_background_unlimited_cancel_releases_lock_and_structured_errors(self) -> None:
        sleep_cmd = "ping -n 10 127.0.0.1 >nul" if os.name == "nt" else "sleep 10"
        shell = "cmd" if os.name == "nt" else "bash"
        r1 = self.executor.call_tool(
            "run_command",
            {
                "command": sleep_cmd,
                "shell": shell,
                "background": True,
                "timeout_seconds": 0,
                "lock_key": "res:bg_cancel",
                "result_file": "out_bg.txt",
            },
            "cli",
            "sess_bg",
        )
        self.assertFalse(r1["isError"])
        sc = r1["structuredContent"]
        self.assertEqual(sc["timeout_seconds"], 0)
        self.assertEqual(sc["result_status"], "pending")
        jid = sc["job_id"]

        busy = self.executor.call_tool(
            "run_command",
            {"command": "echo hi", "shell": shell, "lock_key": "res:bg_cancel", "lock_timeout_seconds": 0},
            "cli",
            "sess_bg2",
        )
        self.assertTrue(busy["isError"])
        self.assertEqual(busy["structuredContent"]["error_code"], "LOCK_BUSY")

        cancel_res = self.executor.call_tool("job_cancel", {"job_id": jid})
        self.assertFalse(cancel_res["isError"])

        # After cancel, lock must be released immediately
        r2 = self.executor.call_tool(
            "run_command",
            {"command": "echo ok", "shell": shell, "lock_key": "res:bg_cancel", "lock_timeout_seconds": 0},
            "cli",
            "sess_bg2",
        )
        self.assertFalse(r2["isError"])
        self.assertEqual(r2["structuredContent"]["status"], "succeeded")

        miss = self.executor.call_tool("job_wait", {"job_id": "job_nonexistent"})
        self.assertTrue(miss["isError"])
        self.assertEqual(miss["structuredContent"]["error_code"], "JOB_NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
