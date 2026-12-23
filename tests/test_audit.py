from __future__ import annotations
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kiwi_code_audit.scanner import Limits, import_sarif, scan_project, summarize
from kiwi_code_audit.mcp_server import allowed_project


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="utf-8")
        return path

    def scan(self, **kwargs):
        return scan_project(self.root, **kwargs)

    def ids(self, **kwargs):
        return [x["id"] for x in self.scan(**kwargs)["findings"]]

    def test_clean(self):
        self.write("ok.py", "print('ok')\n")
        self.assertEqual(summarize(self.scan(), "high")["result"], "pass")

    def test_python_eval_alias(self):
        self.write("bad.py", "from builtins import eval as run\nrun('x')\n")
        self.assertIn("KCA101", self.ids())

    def test_python_comment_and_string(self):
        self.write("ok.py", "# eval('x')\nmessage = 'eval(x)'\n")
        self.assertNotIn("KCA101", self.ids())

    def test_shell_alias(self):
        self.write("app.py", "from subprocess import run as r\nr(['ls'], shell=True)\n")
        self.assertIn("KCA102", self.ids())

    def test_shell_false(self):
        self.write("app.py", "import subprocess\nsubprocess.run(['ls'], shell=False)\n")
        self.assertNotIn("KCA102", self.ids())

    def test_pickle_alias(self):
        self.write("app.py", "import pickle as p\np.loads(b'')\n")
        self.assertIn("KCA103", self.ids())

    def test_yaml_safe(self):
        self.write("app.py", "import yaml\nyaml.load('x', Loader=yaml.SafeLoader)\nyaml.safe_load('x')\n")
        self.assertNotIn("KCA103", self.ids())

    def test_yaml_unsafe(self):
        self.write("app.py", "from yaml import load\nload('x')\n")
        self.assertIn("KCA103", self.ids())

    def test_secret_not_emitted(self):
        secret = "p" + "1AbZz9Qqq217!"
        self.write("settings.py", f'password = "{secret}"')
        report = self.scan()
        self.assertIn("KCA001", [f["id"] for f in report["findings"]])
        self.assertNotIn(secret, json.dumps(report))

    def test_secret_json(self):
        self.write("config.json", '{"api_key": "abcdEFGHIJ1234"}')
        self.assertIn("KCA001", self.ids())

    def test_secret_dotenv(self):
        self.write(".env", "API_KEY=AbcdEFg123456xyz")
        self.assertIn("KCA001", self.ids())

    def test_placeholders(self):
        self.write(".env.example", "API_KEY=your_api_key_here\n")
        self.assertNotIn("KCA001", self.ids())

    def test_private_key_marker(self):
        self.write("config.txt.py", 'x = "-----BEGIN ' + 'PRIVATE KEY-----"')
        self.assertIn("KCA002", self.ids())

    def test_javascript(self):
        self.write("app.ts", "eval(user);\nchild_process.exec(command);\n")
        self.assertEqual(set(self.ids()), {"KCA201", "KCA202"})

    def test_javascript_comment(self):
        self.write("app.js", "// eval(input);\nconst n = 1;\n")
        self.assertNotIn("KCA201", self.ids())

    def test_rust(self):
        self.write("app.rs", "unsafe { foo(); }\n")
        self.assertIn("KCA301", self.ids())

    def test_csharp(self):
        self.write("app.cs", "var f = new BinaryFormatter();\nvar v = DangerousAcceptAnyServerCertificateValidator;\n")
        self.assertEqual(set(self.ids()), {"KCA401", "KCA402"})

    def test_unpinned_workflow(self):
        self.write(".github/workflows/ci.yml", "steps:\n  - uses: actions/checkout@v4\n")
        self.assertIn("KCA501", self.ids())

    def test_pinned_workflow(self):
        self.write(".github/workflows/ci.yml", "steps:\n  - uses: actions/checkout@" + "a"*40 + "\n  - uses: ./local\n")
        self.assertNotIn("KCA501", self.ids())

    def test_excluded_dirs(self):
        self.write("ok.py", "x = 1")
        self.write("node_modules/bad.js", "eval(user);")
        self.write("custom/bad.py", "exec(x)")
        self.assertEqual(self.ids(exclude_dirs=("custom",)), [])

    def test_symlink(self):
        self.write("ok.py", "x = 1")
        try:
            (self.root / "link.py").symlink_to(self.root / "ok.py")
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        report = self.scan()
        self.assertFalse(report["complete"])
        self.assertEqual(report["scope"]["files_scanned"], 1)

    def test_root_symlink_denial(self):
        target = self.root / "real"
        target.mkdir()
        link = self.root / "alias"
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        with self.assertRaises(ValueError):
            scan_project(link)

    def test_file_limit(self):
        self.write("a.py", "x = 1")
        self.write("b.py", "y = 2")
        self.assertFalse(self.scan(limits=Limits(max_files=1))["complete"])

    def test_entry_limit(self):
        self.write("a.py", "x = 1")
        self.write("b.py", "y = 2")
        self.assertFalse(self.scan(limits=Limits(max_entries=1))["complete"])

    def test_large_source(self):
        self.write("a.py", "x = '123456789'")
        self.assertFalse(self.scan(limits=Limits(max_file_bytes=5))["complete"])

    def test_parse_error(self):
        self.write("a.py", "def broken(")
        self.assertIn("python_parse_error", self.scan()["incomplete_reasons"])

    def test_no_supported_files(self):
        self.write("README.md", "hello")
        self.assertFalse(self.scan()["complete"])

    def test_bad_utf8(self):
        self.write("a.py", b"\xff\xff")
        self.assertFalse(self.scan()["complete"])

    def test_finding_limit(self):
        self.write("a.js", "eval(a);\neval(b);\n")
        report = self.scan(limits=Limits(max_findings=1))
        self.assertFalse(report["complete"])
        self.assertEqual(len(report["findings"]), 1)

    def test_invalid_limits(self):
        with self.assertRaises(ValueError):
            self.scan(limits=Limits(max_files=-1))

    def test_gate(self):
        self.write("a.rs", "unsafe { x(); }")
        self.assertEqual(summarize(self.scan(), "high")["result"], "pass")
        self.assertEqual(summarize(self.scan(), "medium")["result"], "fail")

    def test_sarif(self):
        path = self.write("input.sarif", json.dumps({"version":"2.1.0","runs":[{"results":[{"ruleId":"rule-1","level":"error","message":{"text":"sensitive external message"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.py"},"region":{"startLine":3}}}]}]}]}))
        data = import_sarif(path)
        self.assertEqual(data[0]["line"], 3)
        self.assertNotIn("sensitive external message", json.dumps(data))

    def test_sarif_traversal(self):
        result = {"ruleId":"x","locations":[{"physicalLocation":{"artifactLocation":{"uri":"../secret.py"}}}]}
        path = self.write("input.sarif",json.dumps({"version":"2.1.0","runs":[{"results":[result]}]}))
        with self.assertRaises(ValueError):
            import_sarif(path)

    def test_cli_json(self):
        self.write("a.py", "eval('a')")
        result = subprocess.run([sys.executable, "-m", "kiwi_code_audit", str(self.root), "--format", "json"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["result"], "fail")

    def test_cli_invalid(self):
        result = subprocess.run([sys.executable, "-m", "kiwi_code_audit", str(self.root / "missing"), "--format", "json"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["result"], "incomplete")

    def test_mcp_no_root(self):
        with patch.dict(os.environ, {"KIWI_AUDIT_ROOT": ""}):
            with self.assertRaises(ValueError):
                allowed_project(".")

    def test_mcp_allowed(self):
        with patch.dict(os.environ, {"KIWI_AUDIT_ROOT": str(self.root)}):
            self.assertEqual(allowed_project("."), self.root.resolve())

    def test_mcp_traversal(self):
        with patch.dict(os.environ, {"KIWI_AUDIT_ROOT": str(self.root)}):
            for path in ("../", str(self.root.resolve()), "C:/secrets", "x\\..\\x"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    allowed_project(path)

    def test_mcp_symlink(self):
        target = self.root / "real"
        target.mkdir()
        try:
            (self.root / "alias").symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        with patch.dict(os.environ, {"KIWI_AUDIT_ROOT": str(self.root)}):
            with self.assertRaises(ValueError):
                allowed_project("alias")

if __name__ == "__main__":
    unittest.main()
