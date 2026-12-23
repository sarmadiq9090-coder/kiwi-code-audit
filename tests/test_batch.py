from __future__ import annotations
import tempfile, unittest
from pathlib import Path
from kiwi_code_audit.batch import audit_manifest

class BatchTest(unittest.TestCase):
    def test_separate_failure_and_denial(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()
            (root/"good").mkdir(); (root/"good"/"a.py").write_text("x=1")
            (root/"bad").mkdir(); (root/"bad"/"a.py").write_text("eval(x)")
            manifest={"version":1,"projects":[{"name":"good","path":"good"},{"name":"bad","path":"bad"},{"name":"denied","path":"../"}]}
            out=audit_manifest(root,manifest)
            self.assertEqual(out["result"],"incomplete")
            self.assertEqual(out["summary"],{"pass":1,"fail":1,"incomplete":1})
    def test_duplicate_names(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                audit_manifest(Path(d).resolve(),{"version":1,"projects":[{"name":"same","path":"."},{"name":"same","path":"."}]})
    def test_invalid_policy_isolated(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()
            (root/"a.py").write_text("x=1")
            out=audit_manifest(root,{"version":1,"projects":[{"name":"bad","path":".","policy":{"unknown":True}},{"name":"good","path":"."}]})
            self.assertEqual(out["summary"],{"pass":1,"fail":0,"incomplete":1})
