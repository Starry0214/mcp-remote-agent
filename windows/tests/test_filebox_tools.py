import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "agent-core-py"
sys.path.insert(0, str(ROOT))

from mcp_agent_core.tools import ToolExecutor, TOOL_DEFINITIONS


class FileboxToolsTests(unittest.TestCase):
    def test_tools_list_has_15_tools(self):
        names = [t["name"] for t in TOOL_DEFINITIONS]
        self.assertEqual(len(names), 15)
        self.assertIn("filebox_upload", names)
        self.assertIn("filebox_download", names)
        for new_tool in ("job_wait", "list_jobs", "list_skills", "read_skill", "import_skill"):
            self.assertIn(new_tool, names)

    def test_path_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex = ToolExecutor(workspace_root=tmp, backup_dir=str(Path(tmp) / "bak"))
            res = ex.call_tool("filebox_upload", {"path": "../secret.txt"})
            self.assertTrue(res["isError"])

    def test_invalid_code_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex = ToolExecutor(workspace_root=tmp, backup_dir=str(Path(tmp) / "bak"))
            res = ex.call_tool("filebox_download", {"code": "../../bad!"})
            self.assertTrue(res["isError"])


if __name__ == "__main__":
    unittest.main()
