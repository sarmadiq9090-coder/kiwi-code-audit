from __future__ import annotations
import hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from kiwi_code_audit.security import watch_osv
from kiwi_code_audit.rule_pack import review_rule_pack

class UpdateTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
        self.project=self.root/"project";self.project.mkdir()
        self.lock=self.project/"requirements.txt";self.lock.write_text("demo==1.2.3")
    def run_watch(self,ids=None,previous=None,broken=False):
        raw={"results":[{"vulns":[{"id":i} for i in ids or []]}]} if not broken else {"results":[]}
        with patch("kiwi_code_audit.security._https",return_value=(200,raw)):
            return watch_osv(self.project,previous,True)
    def save(self,report):
        path=self.root/"previous.json";path.write_text(json.dumps(report));return path
    def test_no_network_without_confirmation(self):
        with patch("kiwi_code_audit.security._https") as call:
            with self.assertRaises(ValueError):watch_osv(self.project)
            call.assert_not_called()
    def test_first_snapshot(self):
        r=self.run_watch(["CVE-2026-1000"])
        self.assertEqual(r["baseline_status"],"not_supplied");self.assertTrue(r["complete"])
        self.assertEqual(r["result"],"fail");self.assertFalse(r["release_eligible"])
    def test_new_advisory_same_inventory(self):
        prev=self.save(self.run_watch(["CVE-2026-1000"]))
        r=self.run_watch(["CVE-2026-1000","CVE-2026-1001"],prev)
        self.assertEqual(r["baseline_status"],"comparable")
        self.assertEqual([x["advisory_id"] for x in r["newly_reported"]],["CVE-2026-1001"])
    def test_absent_advisory_not_fix(self):
        prev=self.save(self.run_watch(["CVE-2026-1000"]))
        r=self.run_watch([],prev)
        self.assertEqual(r["result"],"review")
        self.assertEqual(r["no_longer_reported"][0]["advisory_id"],"CVE-2026-1000")
        self.assertFalse(r["release_eligible"])
    def test_changed_inventory_does_not_invent_fixed(self):
        prev=self.save(self.run_watch(["CVE-2026-1000"]))
        self.lock.write_text("demo==1.2.4")
        r=self.run_watch([],prev)
        self.assertEqual(r["baseline_status"],"inventory_changed")
        self.assertFalse(r["complete"]);self.assertEqual(r["no_longer_reported"],[])
    def test_unavailable_service_not_clear(self):
        prev=self.save(self.run_watch(["CVE-2026-1000"]))
        r=self.run_watch([],prev,broken=True)
        self.assertFalse(r["complete"]);self.assertEqual(r["no_longer_reported"],[])
    def test_invalid_prior_report(self):
        prev=self.save({"complete":True})
        self.assertFalse(self.run_watch([],prev)["complete"])
    def test_prior_query_coverage_conflict(self):
        prior=self.run_watch(["CVE-2026-1000"])["current"]
        prior["packages_observed"]=prior["packages_queried"]=2
        r=self.run_watch([],self.save(prior))
        self.assertFalse(r["complete"]);self.assertEqual(r["no_longer_reported"],[])
    def write_pack(self,rules):
        p=self.root/"pack.json";p.write_text(json.dumps({"schema_version":"1","rules":rules}))
        return p,hashlib.sha256(p.read_bytes()).hexdigest()
    def sample(self,**kwargs):
        return {"id":"LOCAL-TEST","language":"python","severity":"high","literal":"PRIVATE_PATTERN",**kwargs}
    def test_rule_pack_data_only_and_redacted(self):
        (self.project/"app.py").write_text("x='PRIVATE_PATTERN'")
        p,h=self.write_pack([self.sample()])
        r=review_rule_pack(self.project,p,h)
        self.assertEqual(r["result"],"fail");self.assertTrue(r["complete"]);self.assertNotIn("PRIVATE_PATTERN",json.dumps(r))
    def test_rule_pack_digest_mismatch(self):
        p,h=self.write_pack([self.sample()]);p.write_text("{}")
        with self.assertRaises(ValueError):review_rule_pack(self.project,p,h)
    def test_duplicate_ids_rejected(self):
        p,h=self.write_pack([self.sample(),self.sample()])
        with self.assertRaises(ValueError):review_rule_pack(self.project,p,h)
    def test_executable_fields_rejected(self):
        p,h=self.write_pack([self.sample(command="PRIVATE")])
        with self.assertRaises(ValueError):review_rule_pack(self.project,p,h)
    def test_regex_is_literal_only(self):
        (self.project/"app.py").write_text("pattern='ABCDEFGHIJK'")
        p,h=self.write_pack([self.sample(literal=".*[A-Z]+.*")])
        r=review_rule_pack(self.project,p,h)
        self.assertTrue(r["complete"]);self.assertEqual(r["findings"],[])
    def test_malformed_source_encoding_incomplete(self):
        (self.project/"app.py").write_bytes(b"# coding: invalid-encoding\nx=1")
        p,h=self.write_pack([self.sample()])
        self.assertFalse(review_rule_pack(self.project,p,h)["complete"])
    def test_high_match_after_storage_limit_still_flagged(self):
        (self.project/"app.py").write_text("PRIVATE_PATTERN\n"*251+"SECOND_PATTERN")
        p,h=self.write_pack([self.sample(severity="low"),self.sample(id="LOCAL-HIGH",literal="SECOND_PATTERN")])
        r=review_rule_pack(self.project,p,h)
        self.assertFalse(r["complete"]);self.assertEqual(r["result"],"fail")
    def test_no_language_coverage_incomplete(self):
        p,h=self.write_pack([self.sample(language="rust")])
        self.assertFalse(review_rule_pack(self.project,p,h)["complete"])
