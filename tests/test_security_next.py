from __future__ import annotations
import contextlib
import hashlib
import io
import json
import os
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from kiwi_code_audit.security import artifact_hash, github_alerts, osv_online, virustotal_lookup, virustotal_report
from kiwi_code_audit.executable import exe_preflight
from kiwi_code_audit.adapters import load_external
from kiwi_code_audit.scanner import scan_project
from kiwi_code_audit.insights_cli import main
from kiwi_code_audit.insights import verify_candidate

DIGEST="a"*64
COMMIT="b"*40

def vt_data(digest=DIGEST,malicious=0,suspicious=0,date=None):
    return {"data":{"type":"file","id":digest,"attributes":{"sha256":digest,
        "last_analysis_date":int(time.time()) if date is None else date,
        "last_analysis_stats":{"malicious":malicious,"suspicious":suspicious,"harmless":2,"undetected":55},
        "names":["PRIVATE_VALUE"],"last_analysis_results":{"engine":{"result":"PRIVATE_VALUE"}}}}}

def pe_bytes(certificate=False,writable=False):
    data=bytearray(1040 if certificate else 1024)
    data[:2]=b"MZ"
    struct.pack_into("<I",data,60,64)
    data[64:68]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",data,68,0x8664,1,0,0,0,240,2)
    optional=88
    struct.pack_into("<H",data,optional,0x20b)
    struct.pack_into("<I",data,optional+60,512)
    struct.pack_into("<I",data,optional+108,16)
    section=optional+240
    struct.pack_into("<II",data,section+16,512,512)
    struct.pack_into("<I",data,section+36,0x20000000 | (0x80000000 if writable else 0))
    if certificate:
        struct.pack_into("<II",data,optional+112+32,1024,16)
        struct.pack_into("<IHH",data,1024,16,0x200,2)
    return bytes(data)

class SecurityNextTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
    def write(self,name,data):
        path=self.root/name
        path.write_bytes(data if isinstance(data,bytes) else json.dumps(data).encode())
        return path
    def npm(self):
        self.write("package-lock.json",{"lockfileVersion":3,"packages":{"":{},"node_modules/demo":{"version":"1.0.0","resolved":"https://private.invalid/secret"}}})
    def py(self,text):
        (self.root/"app.py").write_text(text,encoding="utf-8")
        return {f["id"] for f in scan_project(self.root)["findings"]}
    def test_sql_local_input(self):
        self.assertIn("KCA115",self.py("x=input()\nq=f'SELECT {x}'\ncur.execute(q)"))
    def test_sql_parameterized_negative(self):
        self.assertNotIn("KCA115",self.py("x=input()\ncur.execute('SELECT ?', (x,))"))
    def test_sql_reassigned_negative(self):
        self.assertNotIn("KCA115",self.py("x=input()\nx='fixed'\ncur.execute(x)"))
    def test_shell_alias_and_sys_argv(self):
        self.assertIn("KCA116",self.py("import sys as s\nimport subprocess as sp\ncmd=s.argv[1]\nsp.run(cmd,shell=True)"))
    def test_shell_list_negative(self):
        self.assertNotIn("KCA116",self.py("import subprocess\nx=input()\nsubprocess.run(['app',x],shell=False)"))
    def test_eval_function(self):
        self.assertIn("KCA117",self.py("def example():\n x=input()\n eval(x)"))
    def test_shadowed_input(self):
        self.assertNotIn("KCA117",self.py("def example(input):\n x=input()\n eval(x)"))
    def test_flask_request(self):
        self.assertIn("KCA115",self.py("from flask import request\ndef f():\n q=request.args.get('x')\n cur.execute(q)"))
    def test_branch_candidate(self):
        self.assertIn("KCA117",self.py("a=input()\nif check():\n eval(a)"))
    def test_osv_denies_default(self):
        with patch("kiwi_code_audit.security._https") as call,self.assertRaises(ValueError):
            osv_online(self.root)
        call.assert_not_called()
    def test_osv_does_not_send_incomplete_inventory(self):
        with patch("kiwi_code_audit.security._https") as call:
            result=osv_online(self.root,True)
        call.assert_not_called()
        self.assertFalse(result["complete"])
    def test_osv_online_minimum_data(self):
        self.npm()
        with patch("kiwi_code_audit.security._https",return_value=(200,{"results":[{"vulns":[{"id":"CVE-2026-99999","modified":"PRIVATE"}]}]})) as call:
            result=osv_online(self.root,True)
        self.assertEqual(result["result"],"fail")
        host,path,method,body,headers=call.call_args.args
        self.assertEqual((host,path,method),("api.osv.dev","/v1/querybatch","POST"))
        self.assertEqual(json.loads(body),{"queries":[{"package":{"ecosystem":"npm","name":"demo"},"version":"1.0.0"}]})
        self.assertNotIn("PRIVATE",json.dumps(result))
    def test_osv_empty_review_and_pagination(self):
        self.npm()
        for data,status in [({"results":[{}]},"review"),({"results":[{"next_page_token":"secret"}]},"incomplete"),({"results":[]},"incomplete")]:
            with self.subTest(data=data),patch("kiwi_code_audit.security._https",return_value=(200,data)):
                self.assertEqual(osv_online(self.root,True)["result"],status)
    def test_osv_large_inventory_and_watch_coverage(self):
        from kiwi_code_audit.security import _watch_rows
        self.write("requirements.txt", "".join(f"example-{i}==1.0.0\n" for i in range(307)).encode())
        batches = []
        def respond(host, path, method, body, headers):
            queries = json.loads(body)["queries"]
            batches.append(queries)
            return 200, {"results": [{} for _ in queries]}
        with patch("kiwi_code_audit.security._https", side_effect=respond):
            result = osv_online(self.root, True)
        self.assertTrue(result["complete"])
        self.assertEqual(result["packages_observed"], 307)
        self.assertEqual(result["packages_queried"], 307)
        self.assertEqual([len(b) for b in batches], [50]*6+[7])
        self.assertEqual(len(_watch_rows(result)[2]), 0)

    def test_osv_large_inventory_over_budget_no_network(self):
        self.write("requirements.txt", "".join(f"example-{i}==1.0.0\n" for i in range(1001)).encode())
        with patch("kiwi_code_audit.security._https") as call:
            result = osv_online(self.root, True)
        call.assert_not_called()
        self.assertEqual(result["packages_queried"], 0)
        self.assertEqual(result["result"], "incomplete")

    def test_osv_partial_batches_not_clean(self):
        self.write("requirements.txt", "".join(f"example-{i}==1.0.0\n" for i in range(51)).encode())
        with patch("kiwi_code_audit.security._https", side_effect=[(200, {"results": [{}]*50}), (429, None)]):
            result = osv_online(self.root, True)
        self.assertEqual(result["packages_queried"], 50)
        self.assertEqual(result["result"], "incomplete")
        self.assertFalse(result["release_eligible"])

    def test_osv_http_error(self):
        self.npm()
        with patch("kiwi_code_audit.security._https",return_value=(429,None)) as call:
            self.assertFalse(osv_online(self.root,True)["complete"])
        self.assertEqual(call.call_count,1)
    def test_vt_report_redacts_names(self):
        path=self.write("vt.json",vt_data())
        result=virustotal_report(path,DIGEST)
        self.assertEqual(result["result"],"review")
        self.assertFalse(result["release_eligible"])
        self.assertNotIn("PRIVATE",json.dumps(result))
    def test_vt_scope_mismatch(self):
        path=self.write("vt.json",vt_data("c"*64))
        self.assertFalse(virustotal_report(path,DIGEST)["complete"])
    def test_vt_bad_type(self):
        data=vt_data();data["data"]["attributes"]["last_analysis_stats"]["malicious"]=True
        path=self.write("vt.json",data)
        self.assertFalse(virustotal_report(path,DIGEST)["complete"])
    def test_vt_query_requires_permissions(self):
        with patch("kiwi_code_audit.security._https") as call:
            with self.assertRaises(ValueError):virustotal_lookup(DIGEST)
            with self.assertRaises(ValueError):virustotal_lookup(DIGEST,True)
        call.assert_not_called()
    def test_vt_hash_only(self):
        with patch.dict(os.environ,{"KIWI_VT_API_KEY":"test_secret_value_12345"}),patch("kiwi_code_audit.security._https",return_value=(200,vt_data(malicious=1))) as call:
            result=virustotal_lookup(DIGEST,True,True)
        self.assertEqual(result["result"],"fail")
        self.assertEqual(call.call_args.args,("www.virustotal.com","/api/v3/files/"+DIGEST,"GET"))
        self.assertNotIn("test_secret",json.dumps(result))
    def test_vt_unknown_hash(self):
        with patch.dict(os.environ,{"KIWI_VT_API_KEY":"test_secret_value_12345"}),patch("kiwi_code_audit.security._https",return_value=(404,None)):
            result=virustotal_lookup(DIGEST,True,True)
        self.assertIn("hash_not_found",result["incomplete_reasons"])
        self.assertEqual(result["result"],"incomplete")
    def test_artifact_hash(self):
        p=self.write("artifact.exe",b"test")
        self.assertEqual(artifact_hash(p)["sha256"],hashlib.sha256(b"test").hexdigest())
    def test_exe_no_scan(self):
        p=self.write("artifact.exe",pe_bytes(certificate=True,writable=True))
        result=exe_preflight(p)
        self.assertEqual(result["result"],"incomplete")
        self.assertFalse(result["antivirus_scan_executed"])
        self.assertFalse(result["signature_verified"])
        self.assertTrue(result["pe"]["embedded_pkcs7_table_present"])
        self.assertEqual(result["pe"]["writable_executable_sections"],1)
    def test_exe_zero_hits_is_review_not_pass(self):
        data=pe_bytes()
        p=self.write("artifact.exe",data)
        report=self.write("vt.json",vt_data(hashlib.sha256(data).hexdigest()))
        result=exe_preflight(p,report)
        self.assertEqual(result["result"],"review")
        self.assertFalse(result["release_eligible"])
    def test_exe_detected(self):
        data=pe_bytes()
        p=self.write("artifact.exe",data)
        report=self.write("vt.json",vt_data(hashlib.sha256(data).hexdigest(),malicious=1))
        self.assertEqual(exe_preflight(p,report)["result"],"fail")
    def test_exe_stale_reputation(self):
        data=pe_bytes()
        p=self.write("artifact.exe",data)
        report=self.write("vt.json",vt_data(hashlib.sha256(data).hexdigest(),date=1500000000))
        self.assertIn("reputation_not_fresh",exe_preflight(p,report)["incomplete_reasons"])
    def test_exe_bad_bounds(self):
        data=bytearray(pe_bytes());struct.pack_into("<I",data,328+20,9999)
        p=self.write("artifact.exe",bytes(data))
        self.assertIsNone(exe_preflight(p)["pe"])
    def alert(self,**changes):
        return {"number":1,"state":"open","rule":{"id":"py/sql-injection","severity":"warning","security_severity_level":"critical","description":"PRIVATE"},
                "most_recent_instance":{"ref":"refs/heads/main","commit_sha":COMMIT,"state":"open","location":{"path":"a.py","start_line":2},"message":{"text":"PRIVATE"}},**changes}
    def test_github_alert_open(self):
        p=self.write("alerts.json",[self.alert()])
        result=github_alerts([p],"refs/heads/main",COMMIT)
        self.assertEqual(result["alerts"][0]["severity"],"critical")
        self.assertNotIn("PRIVATE",json.dumps(result))
        self.assertFalse(result["release_eligible"])
    def test_github_stale_ref_or_commit(self):
        p=self.write("alerts.json",[self.alert()])
        self.assertFalse(github_alerts([p],"refs/heads/other",COMMIT)["complete"])
        self.assertFalse(github_alerts([p],"refs/heads/main","c"*40)["complete"])
    def test_github_untrusted_path(self):
        a=self.alert();a["most_recent_instance"]["location"]["path"]="../private"
        p=self.write("alerts.json",[a])
        self.assertFalse(github_alerts([p],"refs/heads/main",COMMIT)["complete"])
    def test_github_empty_not_certification(self):
        p=self.write("alerts.json",[])
        result=github_alerts([p],"refs/heads/main",COMMIT)
        self.assertEqual(result["result"],"review")
        self.assertFalse(result["release_eligible"])
    def sarif(self,score,precision="very-high"):
        return self.write("codeql.json",{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"py/test","properties":{"security-severity":score,"precision":precision}}]}},"results":[{"ruleId":"py/test","level":"warning","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":1}}}]}]}]})
    def test_sarif_security_severity(self):
        for score,severity in [("9.0","critical"),("7.0","high"),("4.0","medium"),("0.1","low")]:
            with self.subTest(score=score):
                r=load_external("codeql",self.sarif(score),self.root)
                self.assertEqual(r["findings"][0]["severity"],severity)
                self.assertEqual(r["findings"][0]["confidence"],"high")
    def test_sarif_bad_score_incomplete(self):
        self.assertFalse(load_external("codeql",self.sarif("12.0"),self.root)["complete"])
    def test_candidate_verification_new_high(self):
        a,b=self.root/"before",self.root/"after"
        a.mkdir();b.mkdir()
        (a/"a.py").write_text("x=1",encoding="utf-8")
        (b/"a.py").write_text("eval(input())",encoding="utf-8")
        result=verify_candidate(a,b,"demo")
        self.assertEqual(result["result"],"fail")
        self.assertGreater(result["current_high_count"],0)
        self.assertFalse(result["release_eligible"])

    def test_candidate_verification_incomplete(self):
        a,b=self.root/"before",self.root/"after"
        a.mkdir();b.mkdir()
        (a/"a.py").write_text("x=",encoding="utf-8")
        (b/"a.py").write_text("x=1",encoding="utf-8")
        self.assertFalse(verify_candidate(a,b,"demo")["complete"])
        with self.assertRaises(ValueError):
            verify_candidate(a,a,"demo")

    def test_global_shadowed_input(self):
        self.assertNotIn("KCA117",self.py("def input():\n return 'fixed'\ndef f():\n eval(input())"))

    def test_exe_live_lookup_same_digest(self):
        data=pe_bytes()
        path=self.write("app.exe",data)
        digest=hashlib.sha256(data).hexdigest()
        with patch.dict(os.environ,{"KIWI_VT_API_KEY":"synthetic_test_key_12345"}),patch("kiwi_code_audit.security._https",return_value=(200,vt_data(digest))) as call:
            result=exe_preflight(path,lookup=True,allow_network=True,confirm_permitted_use=True)
            self.assertEqual(result["result"],"review")
            self.assertFalse(result["release_eligible"])
            self.assertEqual(call.call_args.args[:3],("www.virustotal.com","/api/v3/files/"+digest,"GET"))
            self.assertEqual(path.read_bytes(),data)

    def test_exe_live_lookup_no_consent_or_invalid_pe(self):
        path=self.write("app.exe",b"not an exe")
        with patch("kiwi_code_audit.security._https") as call:
            with self.assertRaises(ValueError):
                exe_preflight(path,lookup=True)
            result=exe_preflight(path,lookup=True,allow_network=True,confirm_permitted_use=True)
            self.assertFalse(result["complete"])
            call.assert_not_called()

    def test_exe_live_lookup_conflicting_sources(self):
        path=self.write("app.exe",pe_bytes())
        report=self.write("report.json",vt_data())
        with self.assertRaises(ValueError):
            exe_preflight(path,report,lookup=True,allow_network=True,confirm_permitted_use=True)

    def test_cli_vt_requires_opt_in(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["vt-lookup","--sha256",DIGEST]),2)
        self.assertFalse(json.loads(out.getvalue())["complete"])
