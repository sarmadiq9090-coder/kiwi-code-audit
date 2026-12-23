from __future__ import annotations
import contextlib
import io
import json
import unittest
from pathlib import Path
from kiwi_code_audit.cli import main


class SchemaTests(unittest.TestCase):
    def test_packaged_schemas_match_project(self):
        for kind in ("report", "policy", "batch", "checks", "changes", "advisor", "insights"):
            with self.subTest(kind=kind):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(main(["--schema", kind]), 0)
                expected_path = Path(__file__).resolve().parents[1] / (kind + ".schema.json")
                self.assertEqual(json.loads(out.getvalue()), json.loads(expected_path.read_text(encoding="utf-8")))

    def test_invalid_format_fails(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--schema", "report", "--format", "html"]), 2)
