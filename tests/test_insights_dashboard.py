from __future__ import annotations
import contextlib,io,tempfile,unittest
from pathlib import Path
from kiwi_code_audit.insights_dashboard import render_insight
from kiwi_code_audit.insights_cli import main
class DashboardTests(unittest.TestCase):
    def test_all_dynamic_text_escaped(self):
        s=render_insight({"kind":"release_verification","complete":True,"result":"review","scope":"<script>evil()</script>","incomplete_reasons":{},"artifacts":[{"path":"<img onerror=evil()>","sha256":"a"*64,"checks":{"antivirus":"review"}}]})
        self.assertIn("&lt;script&gt;",s);self.assertIn("&lt;img",s)
        self.assertNotIn("<script>",s);self.assertNotIn("<img ",s)
        self.assertIn("No release authorization",s)
        self.assertIn("Content-Security-Policy",s)
    def test_cli_html_output_exclusive(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/"ok.py").write_text("x=1")
            output=p/"report.html"
            r=main(["--format","html","--output",str(output),"project-health",str(p)])
            self.assertEqual(r,0);self.assertTrue(output.read_text().startswith("<!doctype html>"))
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--format","html","--output",str(output),"project-health",str(p)]),2)
