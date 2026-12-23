from __future__ import annotations
import asyncio
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

@unittest.skipUnless(importlib.util.find_spec("mcp"), "optional MCP SDK not installed")
class MCPIntegration(unittest.TestCase):
    def test_stdio_tool_and_denial(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async def run(root):
            params = StdioServerParameters(command=sys.executable, args=["-m", "kiwi_code_audit.mcp_server"],
                                           env={**os.environ, "KIWI_AUDIT_ROOT": str(root)})
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    available = await session.list_tools()
                    self.assertEqual(set(x.name for x in available.tools), {"audit_project", "audit_projects", "list_rules", "plan_project", "review_compact", "review_changes"})
                    catalog = await session.call_tool("list_rules", {})
                    self.assertGreaterEqual(len(catalog.structuredContent["rules"]), 25)
                    batch = await session.call_tool("audit_projects", {"projects": [".", "../"]})
                    self.assertEqual(batch.structuredContent["result"], "incomplete")
                    self.assertEqual(batch.structuredContent["reports"][0]["result"], "pass")
                    too_many = await session.call_tool("audit_projects", {"projects": ["a", "b", "c", "d", "e", "f"]})
                    self.assertEqual(too_many.structuredContent["result"], "incomplete")
                    result = await session.call_tool("audit_project", {"project": "."})
                    self.assertFalse(result.isError)
                    self.assertEqual(result.structuredContent["result"], "pass")
                    plan = await session.call_tool("plan_project", {"project":"."})
                    self.assertIn("ruff",plan.structuredContent["recommended_engines"])
                    compact = await session.call_tool("review_compact", {"project":"."})
                    self.assertFalse(compact.structuredContent["release_eligible"])
                    changes = await session.call_tool("review_changes", {"project":".","paths":["ok.py"]})
                    self.assertEqual(changes.structuredContent["result"],"review")
                    self.assertEqual(changes.structuredContent["coverage"]["files_scanned"],1)
                    self.assertFalse(changes.structuredContent["release_eligible"])
                    denied_changes = await session.call_tool("review_changes", {"project":".","paths":["../secret.py"]})
                    self.assertEqual(denied_changes.structuredContent["result"],"incomplete")
                    denial = await session.call_tool("audit_project", {"project": "../"})
                    self.assertEqual(denial.structuredContent["result"], "incomplete")

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "ok.py").write_text("x = 1", encoding="utf-8")
            asyncio.run(asyncio.wait_for(run(root), timeout=25))
