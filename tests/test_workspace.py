from __future__ import annotations
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kiwi_code_audit.advisor import compact_review
from kiwi_code_audit.external_runner import command_for, prepare_snapshot, run_static, trusted_tool
from kiwi_code_audit.planner import inventory, plan_project
from kiwi_code_audit.policy import apply_policy
from kiwi_code_audit.render import render_rdjson
from kiwi_code_audit.scanner import Limits, scan_project
from kiwi_code_audit.workspace import (dashboard, dashboard_html, main, release_gate,
                                       review_project, validate_check_evidence)


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.project = self.root / "project"
        self.project.mkdir()
        self.write("ok.py", "x = 1\n")
        self.commit = "a"*40

    def write(self, relative, content):
        path = self.project / relative
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(content,encoding="utf-8")
        return path

    def evidence(self, status="success", commit=None):
        return {"version":1,"commit":commit or self.commit,
                "checks":[{"name":"build","status":status},{"name":"tests","status":status}]}

    def empty_imports(self):
        files = []
        for name,content in [("ruff",[]),("bandit",{"results":[],"errors":[]}),("gitleaks",[])]:
            path = self.root / (name+".json")
            path.write_text(json.dumps(content),encoding="utf-8")
            files.append((name,path))
        return files

    def test_multilanguage_plan(self):
        self.write("ui/package.json","{}")
        self.write("ui/package-lock.json","{}")
        self.write("rust/Cargo.toml","")
        self.write("src/app.csproj","")
        self.write("build/pom.xml","")
        # Generated directory is ignored.
        self.write("node_modules/main.go","package main")
        p = plan_project(self.project,"arrabha")
        self.assertEqual(set(p["recommended_engines"]),{"gitleaks","ruff","bandit","eslint","clippy","dotnet","osv","trivy","syft","grype"})
        self.assertIn("translation_roundtrip",p["required_checks"])
        self.assertNotIn("go",p["languages"])

    def test_plan_metadata_only(self):
        with patch("kiwi_code_audit.scanner.read_under",side_effect=AssertionError("read forbidden")):
            result = plan_project(self.project)
        self.assertTrue(result["inventory_complete"])
        self.assertIn("ruff",result["recommended_engines"])

    def test_inventory_budget(self):
        self.write("more.py","x=1")
        self.assertFalse(inventory(self.project,1)["complete"])

    def test_plan_bad_profile(self):
        with self.assertRaises(ValueError): plan_project(self.project,"unknown")

    def test_incremental_reads_only_selected(self):
        self.write("unsafe.py","eval('1')")
        with patch("kiwi_code_audit.scanner.os.scandir",side_effect=AssertionError("No walk")):
            r = review_project(self.project,changed_paths=["ok.py"])
        self.assertEqual(r["coverage"]["files_scanned"],1)
        self.assertEqual(r["advisor"]["total_groups"],0)
        self.assertFalse(r["release_eligible"])
        self.assertFalse(r["advisor"]["audit_complete"])
        self.assertEqual(r["advisor"]["audit_result"],"incomplete")

    def test_incremental_finds_selected(self):
        self.write("unsafe.py","eval('1')")
        r = review_project(self.project,changed_paths=["unsafe.py"])
        self.assertEqual(r["result"],"review")
        self.assertEqual(r["advisor"]["tasks"][0]["rule"],"KCA101")

    def test_test_location_context_does_not_suppress(self):
        self.write("tests/test_dynamic.py","eval(x)")
        self.write("z_runtime.py","exec(x)")
        report = apply_policy(scan_project(self.project),{})
        self.assertEqual(report["result"],"fail")
        self.assertEqual(report["summary"]["high"],2)
        task = next(t for t in compact_review(report)["tasks"] if t["rule"]=="KCA101")
        self.assertEqual(task["severity"],"high")
        self.assertEqual(task["occurrences"],2)
        self.assertEqual(task["locations"][0]["path"],"z_runtime.py")
        self.assertIn("Test-path candidates: 1/2",task["suggested_action"])

    def test_incremental_no_baseline_or_release_pass(self):
        r = apply_policy(scan_project(self.project,selected_paths=("ok.py",)),{})
        self.assertFalse(r["complete"])
        self.assertEqual(r["result"],"incomplete")
        self.assertIn("partial_scope",r["incomplete_reasons"])

    def test_incremental_invalid_paths(self):
        for values in [["../secret.py"],["/etc/passwd"],["ok.py","ok.py"],["./ok.py"],["a\\b.py"],["a/../ok.py"],[1]]:
            with self.subTest(values=values),self.assertRaises(ValueError):
                review_project(self.project,changed_paths=values)

    def test_missing_deleted_or_empty_paths_fail_closed(self):
        for names in [[],["deleted.py"],["readme.txt"]]:
            with self.subTest(names=names):
                self.assertEqual(review_project(self.project,changed_paths=names)["result"],"incomplete")

    def test_selected_symlink_denied(self):
        outside = self.root/"outside"
        outside.mkdir()
        (outside/"secret.py").write_text("eval('secret')",encoding="utf-8")
        try: (self.project/"linked").symlink_to(outside,target_is_directory=True)
        except OSError: self.skipTest("Symlinks unavailable")
        r = review_project(self.project,changed_paths=["linked/secret.py"])
        self.assertEqual(r["result"],"incomplete")
        self.assertEqual(r["coverage"]["files_scanned"],0)
        self.assertFalse(inventory(self.project)["complete"])

    def test_compact_budget_and_no_source(self):
        self.write("a.py","eval('PRIVATE_LITERAL')\neval('PRIVATE_LITERAL')\neval('PRIVATE_LITERAL')\n")
        r=review_project(self.project,max_groups=1,max_locations=1)
        task=r["advisor"]["tasks"][0]
        self.assertEqual(task["occurrences"],3)
        self.assertEqual(task["omitted_locations"],2)
        self.assertNotIn("PRIVATE_LITERAL",json.dumps(r))
        self.assertIn("verify",task)
        self.assertFalse(r["release_eligible"])

    def test_release_missing_engines(self):
        r=release_gate(self.project,"generic",self.commit,self.evidence(),[])
        self.assertEqual(r["result"],"incomplete")
        self.assertEqual(set(r["audit"]["missing_engines"]),{"ruff","bandit","gitleaks"})

    def test_release_pass_declared_not_authenticated(self):
        r=release_gate(self.project,"generic",self.commit,self.evidence(),self.empty_imports())
        self.assertTrue(r["local_gate_passed"])
        self.assertFalse(r["published"])
        self.assertFalse(r["provenance_verified"])
        self.assertFalse(r["checks"]["provenance_verified"])

    def test_release_findings_block(self):
        self.write("bad.py","eval('1')")
        r=release_gate(self.project,"generic",self.commit,self.evidence(),self.empty_imports())
        self.assertEqual(r["result"],"fail")

    def test_release_unfinished_checks_block(self):
        for state in ("queued","skipped","in_progress","neutral"):
            r=release_gate(self.project,"generic",self.commit,self.evidence(state),self.empty_imports())
            self.assertEqual(r["result"],"incomplete")

    def test_release_failure_checks_block(self):
        r=release_gate(self.project,"generic",self.commit,self.evidence("failure"),self.empty_imports())
        self.assertEqual(r["result"],"fail")

    def test_release_wrong_commit(self):
        with self.assertRaises(ValueError):
            release_gate(self.project,"generic",self.commit,self.evidence(commit="b"*40),[])

    def test_release_profile_missing_checks(self):
        r=release_gate(self.project,"arrabha",self.commit,self.evidence(),self.empty_imports())
        self.assertIn("translation_roundtrip",r["checks"]["missing"])
        self.assertFalse(r["local_gate_passed"])

    def test_duplicate_check_denied(self):
        e=self.evidence()
        e["checks"].append(e["checks"][0])
        with self.assertRaises(ValueError): validate_check_evidence(e,self.commit,["tests"])

    def test_relaxed_policy_rejected(self):
        p=self.root/"policy.json"
        for data in ({"gate":"new"},{"fail_on":"critical"},{"max_findings_at_or_above":1}):
            p.write_text(json.dumps(data),encoding="utf-8")
            with self.assertRaises(ValueError):
                release_gate(self.project,"generic",self.commit,self.evidence(),[],p)

    def test_dashboard_project_isolation_and_html(self):
        doc=dashboard(self.root,{"version":1,"projects":[{"name":"project","path":"project"},{"name":"missing","path":"missing"}]})
        self.assertEqual(doc["result"],"incomplete")
        self.assertEqual(doc["summary"]["pass"],1)
        markup=dashboard_html(doc)
        self.assertIn("Content-Security-Policy",markup)
        self.assertNotIn("<script",markup)
        self.assertIn("missing",markup)

    def test_dashboard_escapes_names(self):
        doc=dashboard(self.root,{"version":1,"projects":[{"name":"project","path":"project"}]})
        doc["projects"][0]["name"]="<img src=x>"
        self.assertIn("&lt;img",dashboard_html(doc))
        self.assertNotIn("<img ",dashboard_html(doc))

    def test_runner_requires_acknowledgement(self):
        with self.assertRaises(ValueError): run_static(self.project,self.root)

    def test_runner_missing_binary_is_incomplete(self):
        r=run_static(self.project,self.root,engines=["ruff"],isolated_runner=True)
        self.assertEqual(r["result"],"incomplete")
        self.assertEqual(r["reports"][0]["runner_error"],"trusted_executable_unavailable")
        self.assertFalse(r["release_eligible"])

    def test_runner_rejects_in_project_tools(self):
        with self.assertRaises(ValueError): trusted_tool(self.project,self.project,"ruff")

    def test_runner_does_not_copy_analyzer_controls(self):
        self.write(".gitleaks.toml","[allowlist]")
        self.write(".bandit","")
        self.write("sub/ok.py","x=1")
        dest=self.root/"snapshot"
        dest.mkdir()
        prepare_snapshot(self.project,dest,inventory(self.project),Limits())
        self.assertTrue((dest/"sub/ok.py").exists())
        self.assertFalse((dest/".gitleaks.toml").exists())
        self.assertFalse((dest/".bandit").exists())

    def test_runner_snapshot_budget(self):
        dest=self.root/"snapshot"
        dest.mkdir()
        with self.assertRaises(ValueError):
            prepare_snapshot(self.project,dest,inventory(self.project),Limits(max_file_bytes=1))

    def test_fixed_commands(self):
        args=command_for("ruff",self.root/"ruff",self.project,self.root/"out",self.root)
        self.assertIn("--isolated",args)
        self.assertIn("--no-cache",args)
        self.assertNotIn("--fix",args)
        with self.assertRaises(ValueError): command_for("unknown",self.root/"x",self.project,self.root/"out",self.root)

    def test_reviewdog_output_and_incomplete(self):
        self.write("a.py","eval('1')")
        r=apply_policy(scan_project(self.project),{})
        d=render_rdjson(r)
        self.assertEqual(d["diagnostics"][0]["severity"],"ERROR")
        self.assertEqual(d["diagnostics"][0]["location"]["path"],"a.py")
        self.assertEqual(d["diagnostics"][0]["code"]["value"],"KCA101")
        self.assertIn("error",render_rdjson(apply_policy(scan_project(self.project,selected_paths=("a.py",)),{})))

    def test_cli_changes_and_safe_overwrite(self):
        p=self.root/"paths.json"; p.write_text('{"version":1,"paths":["ok.py"]}',encoding="utf-8")
        out=self.root/"result.json"
        args=["changes",str(self.project),"--paths",str(p),"--output",str(out)]
        self.assertEqual(main(args),0)
        original=out.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()): self.assertEqual(main(args),2)
        self.assertEqual(out.read_bytes(),original)


if __name__=="__main__": unittest.main()
