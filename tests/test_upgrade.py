from __future__ import annotations
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from datetime import date
from unittest.mock import patch
from kiwi_code_audit.adapters import load_external, read_json
from kiwi_code_audit.policy import apply_policy, validate_policy, compare
from kiwi_code_audit.scanner import scan_project
from kiwi_code_audit.render import render_html, render_sarif
from kiwi_code_audit.paths import normalize_path, read_under
from kiwi_code_audit.rules import RULES


class Upgrade(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
    def put(self, name, text):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p
    def report(self, policy=None, imports=None, baseline=None, today=None):
        return apply_policy(scan_project(self.root), policy or {}, imports, baseline, today)
    def ids(self, filename, data):
        self.put(filename, data)
        return {x["id"] for x in scan_project(self.root)["findings"]}
    def adapter(self, engine, data):
        p = self.put("report.external", json.dumps(data))
        return load_external(engine,p,self.root)
    def sarif(self, result=None, driver="Example"):
        return {"version":"2.1.0","runs":[{"tool":{"driver":{"name":driver}},
                   "results": [result] if result else []}]}
    def location(self, uri="src/a.py"):
        return {"ruleId":"x","locations":[{"physicalLocation":{"artifactLocation":{"uri":uri},"region":{"startLine":2}}}]}

    def test_rule_catalog(self):
        self.assertEqual(len(RULES), 35)
    def test_provider_token(self):
        token = "ghp_" + "xY3a" * 10
        self.put("a.py", "x = " + repr(token))
        result = self.report()
        self.assertIn("KCA003", {f["id"] for f in result["findings"]})
        self.assertNotIn(token, json.dumps(result))
    def test_short_token_not_flagged(self):
        self.assertNotIn("KCA003", self.ids("a.py", "x='ghp_short'"))
    def test_credential_url(self):
        self.assertIn("KCA004", self.ids("a.py", "x='https://person:Zea22255qq123@example.org'"))
    def test_credential_url_safe(self):
        self.assertNotIn("KCA004", self.ids("a.py", "x='https://example.org'"))
    def test_os_shell(self):
        self.assertIn("KCA105", self.ids("a.py", "import os as o\no.system('example')"))
    def test_os_safe(self):
        self.assertNotIn("KCA105", self.ids("a.py", "import os\nos.getcwd()"))
    def test_tls_python(self):
        self.assertIn("KCA106", self.ids("a.py", "import requests as r\nr.get('https://example.org',verify=False)"))
    def test_tls_safe(self):
        self.assertNotIn("KCA106", self.ids("a.py", "import requests\nrequests.get('https://example.org',verify=True)"))
    def test_mktemp(self):
        self.assertIn("KCA107", self.ids("a.py", "import tempfile\ntempfile.mktemp()"))
    def test_temp_safe(self):
        self.assertNotIn("KCA107", self.ids("a.py", "import tempfile\ntempfile.NamedTemporaryFile()"))
    def test_legacy_hash(self):
        self.assertIn("KCA108", self.ids("a.py", "import hashlib\nhashlib.md5(b'x')"))
    def test_hash_nonsecurity(self):
        self.assertNotIn("KCA108", self.ids("a.py", "import hashlib\nhashlib.md5(b'x', usedforsecurity=False)"))
    def test_extract_review(self):
        self.assertIn("KCA109", self.ids("a.py", "archive.extractall('example')"))
    def test_extract_filter(self):
        self.assertNotIn("KCA109", self.ids("a.py", "archive.extractall(filter='data')"))
    def test_complex_function(self):
        self.assertIn("KCA110", self.ids("a.py", "def foo(x):\n" + "".join(f"    if x == {i}:\n        pass\n" for i in range(14))))
    def test_simple_function(self):
        self.assertNotIn("KCA110", self.ids("a.py", "def foo(x):\n    return x"))
    def test_js_html(self):
        self.assertIn("KCA203", self.ids("a.js", "target.innerHTML = data;"))
    def test_js_empty_clear_safe(self):
        for code in ('target.innerHTML = "";', "target.innerHTML = '';"):
            with self.subTest(code=code):
                self.assertNotIn("KCA203", self.ids("a.js",code))

    def test_js_empty_clear_ambiguous_still_candidate(self):
        for code in ('target.innerHTML = "" + data;', 'target.innerHTML = ""; other.innerHTML = data;',
                     'target.innerHTML = `\${data}`;', 'target.innerHTML = "not empty";'):
            with self.subTest(code=code):
                self.assertIn("KCA203",self.ids("a.js",code))

    def test_js_safe_text(self):
        self.assertNotIn("KCA203", self.ids("a.js", "target.textContent = data;"))
    def test_js_certificate(self):
        self.assertIn("KCA204", self.ids("a.ts", "const opts = {rejectUnauthorized: false};"))
    def test_js_certificate_safe(self):
        self.assertNotIn("KCA204", self.ids("a.ts", "const opts = {rejectUnauthorized: true};"))
    def test_rust_transmute(self):
        self.assertIn("KCA302", self.ids("a.rs", "let x = std::mem::transmute(a);"))
    def test_rust_conversion(self):
        self.assertNotIn("KCA302", self.ids("a.rs", "let x = u64::from(a);"))
    def test_csharp_hash(self):
        self.assertIn("KCA403", self.ids("a.cs", "var x = MD5.Create();"))
    def test_csharp_hash_safe(self):
        self.assertNotIn("KCA403", self.ids("a.cs", "var x = SHA256.Create();"))
    def test_workflow_perms(self):
        self.assertIn("KCA502", self.ids(".github/workflows/ci.yml", "permissions: write-all"))
    def test_workflow_read(self):
        self.assertNotIn("KCA502", self.ids(".github/workflows/ci.yml", "permissions: read-all"))
    def test_workflow_trigger(self):
        self.assertIn("KCA503", self.ids(".github/workflows/ci.yml", "on:\n  pull_request_target:"))
    def test_workflow_regular_pr(self):
        self.assertNotIn("KCA503", self.ids(".github/workflows/ci.yml", "on:\n  pull_request:"))
    def test_go_shell(self):
        self.assertIn("KCA601", self.ids("a.go", 'exec.Command("sh", "-c", x)'))
    def test_go_direct(self):
        self.assertNotIn("KCA601", self.ids("a.go", 'exec.Command("git", "status")'))
    def test_java_command(self):
        self.assertIn("KCA701", self.ids("a.java", "Runtime.getRuntime().exec(command);"))
    def test_java_simple(self):
        self.assertNotIn("KCA701", self.ids("a.java", "System.out.println(command);"))
    def test_docker_unpinned(self):
        self.assertIn("KCA801", self.ids("Dockerfile", "FROM alpine:latest"))
    def test_docker_digest_stage(self):
        self.assertNotIn("KCA801", self.ids("Dockerfile", "FROM alpine@sha256:"+"a"*64+" AS base\nFROM base"))
    def test_pep263(self):
        (self.root/"a.py").write_bytes(b"# coding: latin-1\nname = '\xe9'\n")
        self.assertTrue(self.report()["complete"])
    def test_source_changes_mark_incomplete(self):
        self.put("a.py","x=1")
        from kiwi_code_audit.paths import read_under as original
        def changed(root, relative, limit, identity):
            value=original(root,relative,limit,identity)
            (root/relative).write_text("x=123456")
            return value
        with patch("kiwi_code_audit.scanner.read_under", side_effect=changed):
            report=self.report()
        self.assertFalse(report["complete"])
        self.assertIn("source_changed_during_scan",report["incomplete_reasons"])

    def test_metrics_manifest(self):
        self.put("package-lock.json","{}\n")
        self.put("a.py","x=1\n")
        report=self.report()
        self.assertEqual(report["scope"]["dependency_manifests_seen"],1)
        self.assertEqual(report["scope"]["lines_scanned"],2)
    def test_path_encoded_traversal(self):
        with self.assertRaises(ValueError): normalize_path("%2e%2e/secret", uri=True)
    def test_path_bidi(self):
        with self.assertRaises(ValueError): normalize_path("test\u202e.py")
    def test_path_foreign_absolute(self):
        with self.assertRaises(ValueError): normalize_path("Z:/secret/a.py",self.root)
    def test_path_root_absolute(self):
        self.assertEqual(normalize_path(str(self.root/"src"/"a.py"),self.root),"src/a.py")
    def test_anchored_read(self):
        f=self.put("a.py","safe")
        st=self.root.stat()
        self.assertEqual(read_under(self.root,f.relative_to(self.root),100,(st.st_dev,st.st_ino)),b"safe")
        with self.assertRaises(ValueError): read_under(self.root,Path("../outside"),100,(st.st_dev,st.st_ino))
    def test_anchored_root_replaced(self):
        self.put("a.py","safe")
        with self.assertRaises(ValueError):
            read_under(self.root,Path("a.py"),100,(0,0))
    def test_read_symlink_parent(self):
        self.put("real/data.py","safe")
        try: (self.root/"link").symlink_to(self.root/"real", target_is_directory=True)
        except (OSError, NotImplementedError): self.skipTest("symlink unavailable")
        st=self.root.stat()
        with self.assertRaises((ValueError,OSError)):
            read_under(self.root,Path("link/data.py"),100,(st.st_dev,st.st_ino))
    def test_bandit_redaction(self):
        data={"errors":[],"results":[{"test_id":"B100","filename":"a.py","line_number":1,"issue_severity":"HIGH","issue_confidence":"MEDIUM","code":"PRIVATE raw content"}]}
        result=self.adapter("bandit",data)
        self.assertTrue(result["complete"])
        self.assertEqual(result["findings"][0]["severity"],"high")
        self.assertNotIn("PRIVATE raw content",json.dumps(result))
    def test_bandit_errors(self):
        self.assertFalse(self.adapter("bandit",{"errors":[{"reason":"secret"}],"results":[]})["complete"])
    def test_ruff_import(self):
        out=self.adapter("ruff",[{"code":"F401","filename":str(self.root/"a.py"),"location":{"row":3},"message":"hidden"}])
        self.assertEqual(out["findings"][0]["path"],"a.py")
        self.assertNotIn("hidden",json.dumps(out))
    def test_ruff_parse_error(self):
        self.assertFalse(self.adapter("ruff",[{"code":None}])["complete"])
    def test_eslint_import(self):
        out=self.adapter("eslint",[{"filePath":str(self.root/"a.js"),"messages":[{"ruleId":"no-unused-vars","severity":2,"line":2,"message":"hidden"}]}])
        self.assertEqual(out["findings"][0]["id"],"external:eslint:no-unused-vars")
    def test_eslint_fatal(self):
        out=self.adapter("eslint",[{"filePath":"a.js","messages":[{"fatal":True,"ruleId":None}]}])
        self.assertFalse(out["complete"])
    def test_gitleaks_redaction(self):
        out=self.adapter("gitleaks",[{"RuleID":"test","File":"a.js","StartLine":2,"Secret":"do not emit","Match":"do not emit"}])
        self.assertEqual(out["findings"][0]["severity"],"high")
        self.assertNotIn("do not emit",json.dumps(out))
    def test_sarif_named_engine(self):
        out=self.adapter("semgrep",self.sarif(self.location(),"Semgrep"))
        self.assertEqual(out["findings"][0]["source"],"semgrep")
    def test_sarif_mismatch(self):
        with self.assertRaises(ValueError): self.adapter("semgrep",self.sarif(self.location(),"Other"))
    def test_sarif_encoded_space(self):
        out=self.adapter("sarif",self.sarif(self.location("src/a%20b.py")))
        self.assertEqual(out["findings"][0]["path"],"src/a b.py")
    def test_sarif_false_invocation(self):
        x=self.sarif()
        x["runs"][0]["invocations"]=[{"executionSuccessful":False}]
        self.assertFalse(self.adapter("sarif",x)["complete"])
    def test_sarif_empty_runs(self):
        with self.assertRaises(ValueError): self.adapter("sarif",{"version":"2.1.0","runs":[]})
    def test_sarif_rule_default(self):
        x=self.sarif(self.location())
        x["runs"][0]["tool"]["driver"]["rules"]=[{"id":"x","defaultConfiguration":{"level":"error"}}]
        self.assertEqual(self.adapter("sarif",x)["findings"][0]["severity"],"high")
    def test_json_duplicate(self):
        f=self.put("report.external",'{"a":1,"a":2}')
        with self.assertRaises(ValueError): read_json(f)
    def test_json_nan(self):
        f=self.put("report.external",'{"a":NaN}')
        with self.assertRaises(ValueError): read_json(f)
    def test_policy_bad_keys(self):
        with self.assertRaises(ValueError): validate_policy({"failon":"high"})
    def test_required_engine_gate(self):
        self.put("a.py","x=1")
        r=self.report({"required_engines":["bandit"]})
        self.assertEqual(r["result"],"incomplete")
    def test_required_engine_present(self):
        self.put("a.py","x=1")
        r=self.report({"required_engines":["bandit"]},[self.adapter("bandit",{"errors":[],"results":[]})])
        self.assertTrue(r["complete"])
        self.assertEqual(r["result"],"pass")
    def test_policy_budget(self):
        self.put("a.py","eval(x)")
        self.assertEqual(self.report({"max_findings_at_or_above":1})["result"],"pass")
    def test_suppressions_expire(self):
        self.put("a.py","eval(x)")
        original=self.report()
        finger=original["findings"][0]["fingerprint"]
        p={"suppressions":[{"fingerprint":finger,"owner":"PRIVATE owner","reason":"PRIVATE reason","expires":"2027-01-01"}]}
        report=self.report(p,today=date(2026,12,23))
        self.assertEqual(report["result"],"pass")
        self.assertTrue(report["findings"][0]["suppressed"])
        self.assertNotIn("PRIVATE",json.dumps(report))
        report=self.report(p,today=date(2027,1,2))
        self.assertEqual(report["result"],"fail")
        self.assertEqual(report["suppression_summary"]["expired"],1)
    def test_baseline_new_and_existing(self):
        self.put("a.py","eval(x)")
        p={"project_id":"sample"}
        before=self.report(p)
        self.put("b.py","exec(x)")
        current=self.report({**p,"gate":"new"},baseline=before)
        self.assertEqual(current["result"],"fail")
        self.assertEqual(len(current["baseline"]["new"]),1)
        (self.root/"b.py").unlink()
        current=self.report({**p,"gate":"new"},baseline=before)
        self.assertEqual(current["result"],"pass")
        self.assertEqual(len(current["baseline"]["unchanged"]),1)
    def test_baseline_resolved(self):
        self.put("a.py","eval(x)")
        p={"project_id":"sample"}
        before=self.report(p)
        self.put("a.py","x=1")
        r=self.report(p,baseline=before)
        self.assertEqual(len(r["baseline"]["resolved"]),1)
    def test_baseline_missing_project_id(self):
        self.put("a.py","x=1")
        before=self.report()
        now=self.report(baseline=before)
        self.assertEqual(now["result"],"incomplete")
    def test_baseline_policy_changed(self):
        self.put("a.py","x=1")
        p={"project_id":"sample"}
        before=self.report(p)
        now=self.report({**p,"fail_on":"medium"},baseline=before)
        self.assertEqual(now["result"],"incomplete")
    def test_baseline_forged_identity(self):
        self.put("a.py","eval(x)")
        p={"project_id":"sample"}
        before=self.report(p)
        before["findings"][0]["fingerprint"]="0"*64
        now=self.report(p,baseline=before)
        self.assertEqual(now["result"],"incomplete")
    def test_baseline_required(self):
        self.put("a.py","x=1")
        self.assertEqual(self.report({"gate":"new","project_id":"p"})["result"],"incomplete")
    def test_html_escaped(self):
        self.put("a.py","eval(x)")
        report=self.report()
        report["findings"][0]["path"] = "<img onerror=x>.py"
        doc=render_html(report)
        self.assertNotIn("<img onerror",doc)
        self.assertIn("&lt;img",doc)
        self.assertIn("Content-Security-Policy",doc)
    def test_sarif_export(self):
        self.put("a b.py","eval(x)")
        report=self.report()
        sarif=render_sarif(report)
        result=sarif["runs"][0]["results"][0]
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],"a%20b.py")
        self.assertEqual(result["partialFingerprints"]["kiwiExactLocation/v1"],report["findings"][0]["fingerprint"])
    def test_cli_output_no_overwrite(self):
        self.put("a.py","x=1")
        f=self.put("existing.html","original")
        run=subprocess.run([sys.executable,"-m","kiwi_code_audit",str(self.root),"--format","html","--output",str(f)],capture_output=True,text=True)
        self.assertEqual(run.returncode,2)
        self.assertEqual(f.read_text(),"original")
    def test_cli_catalog(self):
        run=subprocess.run([sys.executable,"-m","kiwi_code_audit","--list-rules","--format","json"],capture_output=True,text=True)
        self.assertEqual(run.returncode,0)
        self.assertEqual(len(json.loads(run.stdout)),35)

if __name__=="__main__": unittest.main()
