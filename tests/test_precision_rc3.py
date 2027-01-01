"""Regression tests for conservative PEM review and Rust path hints."""
import json
import tempfile
import unittest
from pathlib import Path

from kiwi_code_audit.advisor import compact_review, source_context
from kiwi_code_audit.rules import line_rules
from kiwi_code_audit.scanner import scan_project, summarize

BEGIN = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
END = "-----END " + "OPENSSH PRIVATE KEY-----"
SED = "body=$(sed -e 's/" + BEGIN + "//' -e 's/" + END + "//' ~/.ssh/key.raw | tr -d ' " + r"\n\t" + "')"
ECHO = "{ echo '" + BEGIN + "'; echo \"$body\" | fold -w 70; echo '" + END + "'; } > ~/.ssh/key"


class PrecisionTests(unittest.TestCase):
    def test_boundary_processing_remains_candidate(self):
        self.assertEqual(list(line_rules(SED + "\n" + ECHO, "workflow")),
                         [("KCA005", 1), ("KCA005", 2)])

    def test_ambiguous_marker_preserves_high_rule(self):
        for text in (BEGIN, SED + "; echo bad", ECHO.replace("$body", "arbitrary_payload"), ECHO.replace(END, END.replace("OPENSSH", "RSA"))):
            with self.subTest(text_type=len(text)):
                self.assertIn(("KCA002", 1), list(line_rules(text, "workflow")))

    def test_literal_multiline_and_escaped_payload_preserved(self):
        payload = "ABCDEFghijkl0123456789+/ABCDE"  # synthetic, not a key
        for text in (BEGIN + "\n" + payload + "\n" + END,
                     'key = "' + BEGIN + r"\n" + payload + r"\n" + END + '"'):
            with self.subTest():
                self.assertIn(("KCA002", 1), list(line_rules(text, "config")))

    def test_non_shell_context_keeps_high(self):
        self.assertIn(("KCA002", 1), list(line_rules(ECHO, "python")))

    def test_scope_hints_case_insensitive_and_not_substrings(self):
        self.assertEqual(source_context("Vendor/example.rs"), "vendor")
        self.assertEqual(source_context("third-party/example.rs"), "vendor")
        self.assertEqual(source_context("tests/example.rs"), "test")
        self.assertEqual(source_context("src/vendor_utils.rs"), "other")

    def test_vendor_findings_still_gate_and_project_locations_rank_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for file in ("a/vendor/a.rs", "src/z.rs", "tests/t.rs"):
                path = root / file
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("unsafe { std::mem::transmute(x); }", encoding="utf-8")
            report = summarize(scan_project(root), "medium")
            self.assertEqual(report["result"], "fail")
            self.assertEqual(report["gate_findings"], 6)
            tasks = compact_review(report, max_locations=1)["tasks"]
            for task in tasks:
                self.assertEqual(task["severity"], "medium")
                self.assertEqual(task["occurrences"], 3)
                self.assertEqual(task["locations"][0]["path"], "src/z.rs")
                self.assertIn("Vendor-path candidates: 1/3", task["suggested_action"])
                self.assertIn("test-path candidates: 1/3", task["suggested_action"])

    def test_high_gate_still_blocks_literal_and_redacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / ".github/workflows/key.yml"
            path.parent.mkdir(parents=True)
            path.write_text("run: |\n  " + SED + "\n  " + ECHO, encoding="utf-8")
            report = summarize(scan_project(root), "high")
            self.assertEqual(report["result"], "pass")
            self.assertEqual(report["summary"]["medium"], 2)
            fake = "ABCDEFghijkl0123456789+/ABCDE"
            path.write_text("run: |\n  " + BEGIN + "\n  " + fake + "\n  " + END, encoding="utf-8")
            report = summarize(scan_project(root), "high")
            self.assertEqual(report["result"], "fail")
            self.assertNotIn(fake, json.dumps(report))
