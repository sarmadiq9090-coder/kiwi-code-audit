from __future__ import annotations
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from kiwi_code_audit.insights import structure,impact,findings_page,relocation_review,doctor,cyclic_components,bounded_agent_result
from kiwi_code_audit.insights_cli import main
from kiwi_code_audit.evidence import dependencies,junit,cobertura,lcov,quality,cyclonedx
from kiwi_code_audit.scanner import scan_project, Limits
from kiwi_code_audit.policy import apply_policy
from kiwi_code_audit.render import render_gitlab
from kiwi_code_audit.planner import plan_project

class InsightsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self,name,text):
        path = self.root/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(text,encoding="utf-8")
        return path

    def test_import_cycle_and_reverse_impact(self):
        self.write("src/app/__init__.py","")
        self.write("src/app/a.py","from . import b\n")
        self.write("src/app/b.py","from app.a import value\n")
        self.write("src/app/c.py","import app.a\n")
        self.write("unrelated.py","x = 1")
        got = structure(self.root)
        self.assertTrue(got["complete"])
        self.assertIn(["src/app/a.py","src/app/b.py"],got["cycles"])
        self.assertEqual(impact(self.root,["src/app/b.py"])["impacted"],["src/app/a.py","src/app/c.py"])
        self.assertFalse(got["release_eligible"])

    def test_root_package_relative_import(self):
        base = self.root/"mypkg"
        self.write("mypkg/__init__.py","")
        self.write("mypkg/a.py","from . import b")
        self.write("mypkg/b.py","")
        graph = structure(base)
        self.assertIn({"from":"a.py","to":"b.py"},graph["edges"])

    def test_deep_scc_iterative(self):
        nodes = [str(i) for i in range(2000)]
        edges = set(zip(nodes,nodes[1:])) | {(nodes[-1],nodes[0])}
        self.assertEqual(len(cyclic_components(nodes,edges)[0]),2000)

    def test_seeded_graph_scc_against_reachability(self):
        import random
        rng=random.Random(400)
        nodes=[str(i) for i in range(8)]
        for _ in range(100):
            edges={(a,b) for a in nodes for b in nodes if rng.random()<0.18}
            reach={a:{a} for a in nodes}
            for a,b in edges:
                reach[a].add(b)
            for k in nodes:
                for a in nodes:
                    if k in reach[a]:
                        reach[a].update(reach[k])
            expected={tuple(sorted(b for b in nodes if b in reach[a] and a in reach[b])) for a in nodes}
            expected=sorted(list(group) for group in expected if len(group)>1 or (group[0],group[0]) in edges)
            self.assertEqual(cyclic_components(nodes,edges),expected)

    def test_ambiguous_modules(self):
        self.write("thing.py","")
        self.write("src/thing.py","")
        self.assertIn("ambiguous_module",structure(self.root)["incomplete_reasons"])

    def test_unparsed_and_unknown_change(self):
        self.write("bad.py","def !")
        got = impact(self.root,["bad.py"])
        self.assertFalse(got["complete"])
        self.assertIn("python_unparsed",got["incomplete_reasons"])
        self.assertIn("unknown_or_non_python_change",got["incomplete_reasons"])

    def test_invalid_path(self):
        for names in (["../a.py"],["./a.py"],["a.py","a.py"],[]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                impact(self.root,names)

    def test_non_python_scope(self):
        self.write("hello.js","const x=1")
        self.assertIn("no_python_files",structure(self.root)["incomplete_reasons"])

    def test_dynamic_not_disclosed(self):
        self.write("app.py","import importlib\nimport external\nimportlib.import_module('private_value')\n")
        got = structure(self.root)
        self.assertEqual(got["dynamic_import_candidates"],1)
        self.assertNotIn("private_value",json.dumps(got))

    def test_structure_byte_limit(self):
        self.write("app.py","#"+"a"*600000)
        got = structure(self.root)
        self.assertFalse(got["complete"])
        self.assertEqual(got["incomplete_reasons"], {"file_byte_limit":1})

    def test_total_budget_distinguished_from_syntax_error(self):
        self.write("a.py", "#"+ "a"*79)
        self.write("b.py", "#"+ "a"*79)
        self.write("c.py", "x = 1")
        got = structure(self.root, Limits(max_file_bytes=100, max_total_bytes=100))
        self.assertEqual(got["files"], ["a.py"])
        self.assertEqual(got["incomplete_reasons"], {"byte_limit":2})
        self.assertFalse(got["complete"])

    def test_large_valid_project_exceeds_old_eight_mib_budget(self):
        for index in range(20):
            self.write(f"p{index:02}.py", "#" + "a"*450000)
        got = structure(self.root)
        self.assertTrue(got["complete"])
        self.assertEqual(len(got["files"]),20)

    def test_read_error_is_not_syntax_error(self):
        self.write("app.py","x=1")
        with patch("kiwi_code_audit.insights.read_under", side_effect=OSError("private")):
            got = structure(self.root)
        self.assertEqual(got["incomplete_reasons"], {"python_read_error":1})
        self.assertNotIn("private", json.dumps(got))

    def test_edge_limit_stays_fail_closed(self):
        self.write("a.py","import b\nimport c")
        self.write("b.py","")
        self.write("c.py","")
        got = structure(self.root, edge_limit=1)
        self.assertFalse(got["complete"])
        self.assertEqual(got["incomplete_reasons"], {"edge_limit":1})
        self.assertEqual(len(got["edges"]),1)

    def test_structure_cli_hard_limits(self):
        self.write("a.py","x=1")
        for args in (["--max-total-mib","65"],["--max-entries","30001"],["--max-edges","20001"]):
            with self.subTest(args=args), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["structure",str(self.root),*args]),2)
                self.assertEqual(json.loads(out.getvalue())["incomplete_reasons"], {"invalid_input":1})
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["structure",str(self.root),"--max-total-mib","1"]),0)
            self.assertTrue(json.loads(out.getvalue())["complete"])

    def test_large_findings_page_continuation(self):
        self.write("a.py","\n".join("eval(user_input)" for _ in range(320)))
        first = findings_page(self.root)
        self.assertTrue(first["complete"])
        self.assertEqual(first["total"], 320)
        last = findings_page(self.root,offset=300,limit=25,expected_snapshot=first["snapshot"])
        self.assertEqual(len(last["items"]),20)
        self.assertIsNone(last["next_offset"])

    def test_ignored_dirs(self):
        self.write("app.py","import bad")
        self.write("node_modules/bad.py","")
        self.assertEqual(structure(self.root)["files"],["app.py"])

    def test_symlink_denied(self):
        self.write("real.py","")
        try:
            (self.root/"link.py").symlink_to(self.root/"real.py")
        except (OSError,NotImplementedError):
            self.skipTest("symlinks unavailable")
        self.assertFalse(structure(self.root)["complete"])

    def test_pagination_snapshot(self):
        self.write("a.py","\n".join("eval('private')" for _ in range(12)))
        page = findings_page(self.root,limit=3)
        self.assertEqual(page["total"],12)
        self.assertEqual(page["next_offset"],3)
        self.assertNotIn("private",json.dumps(page))
        next_page = findings_page(self.root,offset=3,limit=3,expected_snapshot=page["snapshot"])
        self.assertNotEqual(page["items"],next_page["items"])
        self.write("a.py","eval('other')")
        stale = findings_page(self.root,offset=3,expected_snapshot=page["snapshot"])
        self.assertFalse(stale["complete"])
        self.assertEqual(stale["items"],[])

    def test_page_max_bytes(self):
        self.write("a.py","\n".join("eval(x)" for _ in range(50)))
        page = findings_page(self.root,max_bytes=1024)
        self.assertLessEqual(len(json.dumps(page,ensure_ascii=True).encode())+1,1024)
        self.assertTrue(page["next_offset"] > 0)

    def test_page_invalid_arguments(self):
        for kwargs in ({"offset":1},{"limit":0},{"max_bytes":10},{"severity":"bogus"},{"offset":True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                findings_page(self.root,**kwargs)

    def test_page_filter(self):
        self.write("a.py","eval(x)")
        self.assertEqual(findings_page(self.root,severity="low")["items"],[])

    def test_agent_bound(self):
        result = bounded_agent_result({"kind":"python_structure","data":"x"*65000})
        self.assertFalse(result["complete"])

    def test_dependency_formats(self):
        self.write("requirements.txt","hello==1.2.3 # comment\n")
        self.write("package-lock.json",json.dumps({"lockfileVersion":3,"packages":{"":{},"node_modules/@x/y":{"version":"2.0.0","resolved":"https://private.example/key"}}}))
        self.write("packages.lock.json",json.dumps({"dependencies":{"net8.0":{"Demo":{"resolved":"3.0.0"}}}}))
        got = dependencies(self.root)
        self.assertTrue(got["complete"])
        self.assertEqual({p["ecosystem"] for p in got["packages"]},{"pypi","npm","nuget"})
        self.assertNotIn("private.example",json.dumps(got))
        self.assertFalse(got["advisories_checked"])

    def test_sbom_incomplete_and_deduplicated(self):
        self.write("requirements.txt","demo==1.0")
        self.write("nested/requirements.txt","demo==1.0")
        got = cyclonedx(dependencies(self.root))
        self.assertEqual(got["bomFormat"],"CycloneDX")
        self.assertEqual(len(got["components"]),1)
        self.assertEqual(got["compositions"],[{"aggregate":"incomplete"}])
        self.assertNotIn("dependencies",got)

    def test_sbom_denies_partial(self):
        self.write("requirements.txt","demo>=1.0")
        with self.assertRaises(ValueError):
            cyclonedx(dependencies(self.root))

    def test_cargo(self):
        self.write("Cargo.lock",'version = 3\n[[package]]\nname="demo"\nversion="1.0.0"\n')
        got = dependencies(self.root)
        self.assertEqual(got["complete"],sys.version_info >= (3,11))
        if got["complete"]:
            self.assertEqual(got["packages"][0]["ecosystem"],"cargo")

    def test_dependency_unsupported_requirement(self):
        self.write("requirements.txt","hello==1.0\n--index-url https://private:secret@example.invalid\n")
        got = dependencies(self.root)
        self.assertFalse(got["complete"])
        self.assertEqual(got["packages"],[])
        self.assertNotIn("secret",json.dumps(got))

    def test_unsupported_lock(self):
        self.write("pnpm-lock.yaml","lockfileVersion: 9")
        self.assertIn("unsupported_lock_format",dependencies(self.root)["incomplete_reasons"])

    def test_duplicate_json(self):
        self.write("package-lock.json",'{"lockfileVersion":3,"packages":{},"packages":{}}')
        self.assertFalse(dependencies(self.root)["complete"])

    def test_lock_absent(self):
        self.assertFalse(dependencies(self.root)["complete"])

    def test_junit_failure_no_message(self):
        got = junit(b'<testsuite tests="3" failures="1" skipped="1"><testcase/><testcase><failure message="secret"/></testcase><testcase><skipped/></testcase></testsuite>')
        self.assertEqual(got,{"tests":3,"failures":1,"errors":0,"skipped":1})

    def test_junit_invalid(self):
        for xml in (b'<testsuite tests="2"><testcase/></testsuite>',b'<testsuite/>',b'<testsuite><testcase><error/><failure/></testcase></testsuite>',b'<!DOCTYPE a [<!ENTITY x "value">]><testsuite/>',b'<testsuites tests="9"><testsuite><testcase/></testsuite></testsuites>'):
            with self.subTest(xml=xml),self.assertRaises(ValueError):
                junit(xml)

    def test_cobertura(self):
        self.assertEqual(cobertura(b'<coverage lines-covered="3" lines-valid="4"/>')["line_percent"],75)
        with self.assertRaises(ValueError):
            cobertura(b'<coverage lines-covered="5" lines-valid="4"/>')

    def test_lcov_merge(self):
        raw = b'SF:private/file.py\nDA:1,1\nDA:2,0\nLF:2\nLH:1\nend_of_record\nSF:private/file.py\nDA:1,0\nDA:2,2\nend_of_record\n'
        self.assertEqual(lcov(raw),{"lines_covered":2,"lines_valid":2,"line_percent":100.0})

    def test_lcov_invalid(self):
        for raw in (b'DA:1,1',b'SF:a\nDA:1,1',b'SF:a\nDA:1,1\nLF:2\nend_of_record',b'SF:a\nDA:1,1\nDA:1,0\nend_of_record'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                lcov(raw)

    def test_quality_threshold(self):
        c = self.write("cov.xml",'<coverage lines-covered="1" lines-valid="2"/>')
        t = self.write("junit.xml",'<testsuite><testcase/></testsuite>')
        self.assertEqual(quality(t,c,minimum=51)["result"],"fail")
        self.assertEqual(quality(t,c,minimum=50)["result"],"review")
        self.assertFalse(quality(t,c)["release_eligible"])

    def test_quality_invalid(self):
        path = self.write("bad.xml","not xml")
        self.assertEqual(quality(path)["result"],"incomplete")
        with self.assertRaises(ValueError):
            quality(path,minimum=50)

    def test_gitlab(self):
        self.write("a.py","eval(x)")
        report = apply_policy(scan_project(self.root),{})
        item = render_gitlab(report)[0]
        self.assertEqual(item["severity"],"critical")
        self.assertEqual(item["location"],{"path":"a.py","lines":{"begin":1}})
        self.assertEqual(item["fingerprint"],report["findings"][0]["fingerprint"])
        report["complete"] = False
        self.assertIn("error",render_gitlab(report))

    def test_relocation_never_gate(self):
        self.write("a.py","eval(x)")
        previous = apply_policy(scan_project(self.root),{"project_id":"demo"})
        self.write("a.py","\n\neval(x)")
        current = apply_policy(scan_project(self.root),{"project_id":"demo"})
        got = relocation_review(previous,current)
        self.assertEqual(len(got["possible_line_moves"]),1)
        self.assertEqual(len(got["exact_comparison"]["new"]),1)
        self.assertFalse(got["release_eligible"])

    def test_quality_rules(self):
        self.write("a.py","import time\ndef f(x=[]):\n try: pass\n except: pass\n return {1:0,1:2}\nasync def g():\n time.sleep(1)\n")
        ids = {f["id"] for f in scan_project(self.root)["findings"]}
        self.assertTrue({"KCA111","KCA112","KCA113","KCA114"} <= ids)

    def test_quality_rules_negative(self):
        self.write("a.py","import time\ndef f(x=None):\n try: pass\n except ValueError: pass\n return {1:0,2:2}\nasync def g():\n def h():\n  time.sleep(1)\n")
        self.assertFalse({f["id"] for f in scan_project(self.root)["findings"]}&{"KCA111","KCA112","KCA113","KCA114"})

    def test_android_candidates(self):
        self.write("AndroidManifest.xml",'<application android:usesCleartextTraffic="true" android:allowBackup="true"/>')
        self.write("Main.kt","webView.settings.javaScriptEnabled = true")
        ids = {f["id"] for f in scan_project(self.root)["findings"]}
        self.assertTrue({"KCA901","KCA902","KCA903"} <= ids)
        self.assertIn("android_lint",plan_project(self.root)["additional_advisory_checks"])

    def test_profiles(self):
        for profile in ("kiwi-code-audit","kiwi-transfer","remember-me-android"):
            self.assertIn("tests",plan_project(self.root,profile)["required_checks"])

    def test_doctor(self):
        self.assertFalse(doctor()["release_eligible"])
        self.assertIn("git",doctor()["commands_available"])

    def test_cli_exclusive_output(self):
        path = self.write("existing.json","original")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--output",str(path),"doctor"]),2)
        self.assertEqual(path.read_text(),"original")

    def test_cli_error(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = main(["impact",str(self.root),"../bad.py"])
        self.assertEqual(code,2)
        self.assertFalse(json.loads(output.getvalue())["release_eligible"])
