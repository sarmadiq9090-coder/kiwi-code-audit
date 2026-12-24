import tempfile
import unittest
from pathlib import Path
from kiwi_code_audit.planner import plan_project
class EconomicalPlan(unittest.TestCase):
    def test_phase_choice_does_not_weaken_release_gate(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/"app.py").write_text("x=1");(root/"requirements.txt").write_text("demo==1.0")
            quick=plan_project(root,"finance-balance","quick")
            standard=plan_project(root,"finance-balance","standard")
            release=plan_project(root,"finance-balance","release")
            self.assertNotIn("osv",quick["economical_engine_plan"])
            self.assertIn("osv",standard["economical_engine_plan"])
            self.assertNotIn("grype",standard["economical_engine_plan"])
            self.assertNotIn("trivy",release["economical_engine_plan"])
            self.assertIn("syft",release["economical_engine_plan"])
            self.assertEqual(quick["required_checks"],release["required_checks"])
            self.assertTrue(release["gate_requirements_unchanged"])
