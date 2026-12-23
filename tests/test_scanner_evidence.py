from __future__ import annotations
import json,tempfile,unittest
from pathlib import Path
from kiwi_code_audit.scanner_evidence import scanner_vulnerabilities,component_inventory

class ScannerEvidenceTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
    def write(self,data):
        p=self.root/"report.json";p.write_text(json.dumps(data));return p
    def grype(self,level="High"):
        return {"descriptor":{"name":"grype","version":"0.0.0"},"source":{"target":"PRIVATE"},
                "matches":[{"artifact":{"name":"demo","version":"1:2.3-4"},
                            "vulnerability":{"id":"CVE-2025-1234","severity":level,
                                             "description":"PRIVATE","fix":{"versions":["1:2.3-5"]}}}],"ignoredMatches":[]}
    def trivy(self,level="LOW"):
        return {"SchemaVersion":2,"ArtifactName":"PRIVATE","Results":[{"Class":"lang-pkgs","Target":"PRIVATE",
                "Vulnerabilities":[{"PkgName":"demo","InstalledVersion":"1.0.0","VulnerabilityID":"GHSA-aaaa-bbbb-cccc",
                "Severity":level,"FixedVersion":"1.1.0, 1.2.0","Description":"PRIVATE"}]}]}
    def bom(self):
        return {"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"PRIVATE-ROOT"}},
                "components":[{"bom-ref":"PRIVATE-A","name":"one","version":"1.2.0","purl":"pkg:pypi/one@1.2.0",
                               "licenses":[{"license":{"id":"MIT"}}]},
                              {"bom-ref":"PRIVATE-B","name":"two","version":"2.0",
                               "purl":"pkg:npm/two@2.0"}],
                "dependencies":[{"ref":"PRIVATE-ROOT","dependsOn":["PRIVATE-A"]},{"ref":"PRIVATE-A","dependsOn":["PRIVATE-B"]},{"ref":"PRIVATE-B","dependsOn":[]}]}
    def test_grype_high_redacted(self):
        r=scanner_vulnerabilities("grype",self.write(self.grype()))
        self.assertTrue(r["complete"]);self.assertEqual(r["result"],"fail");self.assertNotIn("PRIVATE",json.dumps(r));self.assertFalse(r["release_eligible"])
    def test_grype_suppressed_incomplete(self):
        d=self.grype("Low");d["ignoredMatches"]=[{"reason":"PRIVATE"}]
        self.assertFalse(scanner_vulnerabilities("grype",self.write(d))["complete"])
    def test_grype_empty_explicit(self):
        d=self.grype();d["matches"]=[]
        self.assertTrue(scanner_vulnerabilities("grype",self.write(d))["complete"])
    def test_trivy_low_review(self):
        r=scanner_vulnerabilities("trivy",self.write(self.trivy()))
        self.assertTrue(r["complete"]);self.assertEqual(r["findings"][0]["fixed_versions"],["1.1.0","1.2.0"]);self.assertNotIn("PRIVATE",json.dumps(r))
    def test_trivy_missing_vulns_incomplete(self):
        d=self.trivy();del d["Results"][0]["Vulnerabilities"]
        self.assertFalse(scanner_vulnerabilities("trivy",self.write(d))["complete"])
    def test_trivy_secret_redacted(self):
        d=self.trivy();d["Results"][0]["Secrets"]=[{"Match":"PRIVATE"}]
        r=scanner_vulnerabilities("trivy",self.write(d))
        self.assertFalse(r["complete"]);self.assertNotIn("PRIVATE",json.dumps(r))
    def test_unknown_severity_incomplete(self):
        r=scanner_vulnerabilities("grype",self.write(self.grype("Unknown")))
        self.assertFalse(r["complete"])
    def test_conflicting_duplicates_preserve_high(self):
        d=self.grype();d["matches"]+=self.grype("Low")["matches"]
        r=scanner_vulnerabilities("grype",self.write(d))
        self.assertFalse(r["complete"]);self.assertEqual(r["findings"][0]["severity"],"high");self.assertEqual(r["result"],"fail")
    def test_cyclonedx_components_graph(self):
        r=component_inventory(self.write(self.bom()))
        self.assertTrue(r["complete"]);self.assertEqual(len(r["components"]),2);self.assertEqual(len(r["relationships"]),2)
        self.assertNotIn("PRIVATE",json.dumps(r));self.assertFalse(r["provenance_verified"])
    def test_cyclonedx_dangling_ref(self):
        d=self.bom();d["dependencies"][1]["dependsOn"]=["missing"]
        self.assertFalse(component_inventory(self.write(d))["complete"])
    def test_cyclonedx_malformed_declarations(self):
        for kind in ("missing_root","invalid_compositions","invalid_licenses","invalid_purl"):
            d=self.bom()
            if kind=="missing_root":d["dependencies"].pop(0)
            elif kind=="invalid_compositions":d["compositions"]={}
            elif kind=="invalid_licenses":d["components"][0]["licenses"]={}
            else:d["components"][0]["purl"]="not-a-purl"
            with self.subTest(kind=kind):
                self.assertFalse(component_inventory(self.write(d))["complete"])
    def test_cyclonedx_missing_graph(self):
        d=self.bom();del d["dependencies"]
        self.assertFalse(component_inventory(self.write(d))["complete"])
    def test_cyclonedx_declared_incomplete(self):
        d=self.bom();d["compositions"]=[{"aggregate":"incomplete"}]
        self.assertFalse(component_inventory(self.write(d))["complete"])
    def test_cyclonedx_nested_unsupported(self):
        d=self.bom();d["components"][0]["components"]=[{"name":"nested"}]
        self.assertFalse(component_inventory(self.write(d))["complete"])
