from __future__ import annotations
import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from kiwi_code_audit.release_evidence import release_manifest,verify_release
from kiwi_code_audit.security import virustotal_report
from test_security_next import vt_data

class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        self.dist=self.root/"dist";self.dist.mkdir()
        self.artifact=self.dist/"demo.whl";self.artifact.write_bytes(b"synthetic package")
        self.digest=hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.manifest=self.write("manifest.json",release_manifest(self.dist))
    def write(self,name,data):
        p=self.root/name;p.write_text(json.dumps(data));return p
    def av(self,**extra):
        return {"schema_version":"1","kind":"artifact_antivirus_review","complete":True,"incomplete_reasons":{},
                "release_eligible":False,"sha256":self.digest,"size_bytes":self.artifact.stat().st_size,
                "engine":"ClamAV","scan_attempted":True,"scanner_exit_code":0,"scanned_files":1,
                "infected_files":0,"known_signatures":100,"database_max_age_days_requested":3,
                "scan_completed_epoch":int(time.time()),"scope":"synthetic evidence","result":"review",**extra}
    def sig(self,**extra):
        return {"schema_version":"1","kind":"authenticode_review","complete":True,"incomplete_reasons":{},
                "release_eligible":False,"sha256":self.digest,"size_bytes":self.artifact.stat().st_size,
                "expected_signer_sha256":"a"*64,"signer_sha256":"a"*64,"windows_status":"Valid","timestamp_present":True,
                "checked_epoch":int(time.time()),"scope":"synthetic evidence","result":"review",**extra}
    def verify(self,*items,**kwargs):
        return verify_release(self.dist,self.manifest,list(items),**kwargs)
    def test_manifest_hash_and_all_files(self):
        (self.dist/"LICENSE").write_text("demo")
        (self.dist/"nested").mkdir();(self.dist/"nested"/"doc.txt").write_text("a")
        r=release_manifest(self.dist)
        self.assertTrue(r["complete"])
        self.assertEqual([x["path"] for x in r["artifacts"]],["LICENSE","demo.whl","nested/doc.txt"])
        self.assertEqual(r["artifacts"][1]["sha256"],self.digest)
    def test_exact_evidence_advisory_only(self):
        r=self.verify(self.write("av.json",self.av()))
        self.assertTrue(r["complete"]);self.assertTrue(r["manifest_matches"])
        self.assertEqual(r["result"],"review");self.assertFalse(r["release_eligible"]);self.assertFalse(r["evidence_provenance_verified"])
    def test_missing_evidence(self):
        r=self.verify();self.assertFalse(r["complete"]);self.assertEqual(r["artifacts"][0]["checks"]["antivirus"],"missing")
    def test_changed_artifact(self):
        self.artifact.write_bytes(b"different")
        r=self.verify();self.assertFalse(r["manifest_matches"]);self.assertEqual(r["changed"],["demo.whl"]);self.assertEqual(r["result"],"fail")
    def test_injected_file(self):
        (self.dist/"unknown.exe").write_bytes(b"synthetic")
        self.assertEqual(self.verify()["added"],["unknown.exe"])
    def test_missing_file(self):
        self.artifact.unlink();self.assertEqual(self.verify()["missing"],["demo.whl"])
    def test_empty_directory_incomplete(self):
        self.artifact.unlink();self.assertFalse(release_manifest(self.dist)["complete"])
    def test_expired_av(self):
        r=self.verify(self.write("av.json",self.av(scan_completed_epoch=1000)))
        self.assertFalse(r["complete"])
    def test_av_without_timestamp(self):
        r=self.av();del r["scan_completed_epoch"]
        self.assertFalse(self.verify(self.write("av.json",r))["complete"])
    def test_av_flagged_overrides_clean_evidence(self):
        r=self.verify(self.write("good.json",self.av()),self.write("bad.json",self.av(infected_files=1,scanner_exit_code=1,result="fail")))
        self.assertEqual(r["artifacts"][0]["checks"]["antivirus"],"flagged")
        self.assertEqual(r["result"],"fail")
    def test_hash_and_size_mismatch(self):
        for extra in ({"sha256":"f"*64},{"size_bytes":999}):
            r=self.verify(self.write("avr.json",self.av(**extra)))
            self.assertFalse(r["complete"])
    def test_reputation_required(self):
        av=self.write("av.json",self.av())
        self.assertFalse(self.verify(av,require_reputation=True)["complete"])
        raw=self.write("vt.json",vt_data(self.digest))
        rep=self.write("parsed.json",virustotal_report(raw,self.digest))
        self.assertTrue(self.verify(av,rep,require_reputation=True)["complete"])
    def test_reputation_flagged(self):
        av=self.write("av.json",self.av())
        raw=self.write("vt.json",vt_data(self.digest,malicious=1))
        rep=self.write("parsed.json",virustotal_report(raw,self.digest))
        self.assertEqual(self.verify(av,rep)["result"],"fail")
    def test_windows_requires_approved_signer(self):
        self.artifact.rename(self.dist/"demo.exe");self.artifact=self.dist/"demo.exe"
        self.manifest=self.write("manifest.json",release_manifest(self.dist))
        av=self.write("av.json",self.av());sig=self.write("sig.json",self.sig())
        self.assertFalse(self.verify(av,sig)["complete"])
        self.assertTrue(self.verify(av,sig,expected_signer_sha256="a"*64)["complete"])
        self.assertFalse(self.verify(av,sig,expected_signer_sha256="b"*64)["complete"])
    def test_wrong_signature_flagged(self):
        self.artifact.rename(self.dist/"demo.exe");self.artifact=self.dist/"demo.exe"
        self.manifest=self.write("manifest.json",release_manifest(self.dist))
        r=self.verify(self.write("av.json",self.av()),self.write("sig.json",self.sig(signer_sha256="b"*64)),expected_signer_sha256="a"*64)
        self.assertEqual(r["result"],"fail")
    def test_manifest_invalid_traversal(self):
        d=release_manifest(self.dist);d["artifacts"][0]["path"]="../demo.whl"
        self.manifest=self.write("manifest.json",d)
        with self.assertRaises(ValueError):self.verify()
    def test_manifest_duplicate_case(self):
        d=release_manifest(self.dist);d["artifacts"].append(dict(d["artifacts"][0],path="DEMO.WHL"))
        self.manifest=self.write("manifest.json",d)
        with self.assertRaises(ValueError):self.verify()
    def test_nested_signature_substitution_denied(self):
        self.artifact.rename(self.dist/"demo.exe");self.artifact=self.dist/"demo.exe"
        self.manifest=self.write("manifest.json",release_manifest(self.dist))
        fake={"schema_version":"1","kind":"exe_preflight","sha256":self.digest,"size_bytes":self.artifact.stat().st_size,
              "release_eligible":False,"complete":True,"incomplete_reasons":{},"result":"review","antivirus":self.sig()}
        self.assertFalse(self.verify(self.write("av.json",self.av()),self.write("nested.json",fake),expected_signer_sha256="a"*64)["complete"])
    def test_incomplete_parent_preflight_remains_incomplete(self):
        preflight={"schema_version":"1","kind":"exe_preflight","sha256":self.digest,"size_bytes":self.artifact.stat().st_size,
                   "release_eligible":False,"complete":False,"incomplete_reasons":{"executable_not_parsed":1},
                   "result":"incomplete","antivirus":self.av()}
        r=self.verify(self.write("preflight.json",preflight))
        self.assertFalse(r["complete"]);self.assertEqual(r["artifacts"][0]["checks"]["preflight"],"incomplete")
    def test_manifest_link_denied(self):
        try: (self.dist/"linked").symlink_to(self.artifact)
        except (OSError,NotImplementedError):self.skipTest("symlinks unavailable")
        self.assertFalse(release_manifest(self.dist)["complete"])
    def test_boolean_metrics_not_counts(self):
        r=self.verify(self.write("av.json",self.av(scanned_files=True)))
        self.assertFalse(r["complete"])
