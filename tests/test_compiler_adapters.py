from __future__ import annotations
import json, tempfile, unittest
from pathlib import Path
from kiwi_code_audit.adapters import load_external
class CompilerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.report=self.root/"report.external"
    def test_clippy_diagnostics(self):
        event={"reason":"compiler-message","message":{"level":"warning","code":{"code":"clippy::example"},"spans":[{"is_primary":True,"file_name":"src/main.rs","line_start":2}],"rendered":"SECRET excluded"}}
        self.report.write_text(json.dumps(event)+"\n"+json.dumps({"reason":"build-finished","success":True}))
        out=load_external("clippy",self.report,self.root)
        self.assertTrue(out["complete"])
        self.assertEqual(out["findings"][0]["source"],"clippy")
        self.assertNotIn("SECRET excluded",json.dumps(out))
    def test_clippy_missing_finish(self):
        self.report.write_text('{"reason":"compiler-artifact"}\n')
        self.assertFalse(load_external("clippy",self.report,self.root)["complete"])
    def test_clippy_failure(self):
        self.report.write_text('{"reason":"build-finished","success":false}\n')
        self.assertFalse(load_external("clippy",self.report,self.root)["complete"])
    def test_dotnet_source_root(self):
        obj={"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Microsoft (R) Visual C# Compiler"}},"results":[{"ruleId":"CS1000","level":"error","locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.cs","uriBaseId":"%SRCROOT%"},"region":{"startLine":5}}}]}]}]}
        self.report.write_text(json.dumps(obj))
        out=load_external("dotnet",self.report,self.root)
        self.assertEqual(out["findings"][0]["path"],"src/a.cs")
        self.assertEqual(out["findings"][0]["severity"],"high")
    def test_unknown_base_denied(self):
        obj={"version":"2.1.0","runs":[{"results":[{"ruleId":"x","locations":[{"physicalLocation":{"artifactLocation":{"uri":"b.cs","uriBaseId":"OTHER"}}}]}]}]}
        self.report.write_text(json.dumps(obj))
        with self.assertRaises(ValueError): load_external("sarif",self.report,self.root)
