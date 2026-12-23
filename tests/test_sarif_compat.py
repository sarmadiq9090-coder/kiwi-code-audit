from __future__ import annotations
import json
import tempfile
import unittest
from pathlib import Path
from kiwi_code_audit.adapters import load_external
from kiwi_code_audit.paths import normalize_path


class SarifCompatibility(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.report = self.root / "external.json"

    def import_result(self, location, *, artifacts=(), rules=(), result_fields=None):
        result = {"ruleId": "demo", "locations": [{"physicalLocation": {"artifactLocation": location}}]}
        if result_fields:
            result.update(result_fields)
        data = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "osv-scanner", "rules": list(rules)}},
                "artifacts": list(artifacts), "results": [result]}]}
        self.report.write_text(json.dumps(data), encoding="utf-8")
        return load_external("osv", self.report, self.root)

    def test_local_file_uri(self):
        uri = (self.root / "sub folder" / "lock.json").as_uri()
        self.assertEqual(self.import_result({"uri": uri})["findings"][0]["path"], "sub folder/lock.json")

    def test_file_uri_requires_root(self):
        with self.assertRaises(ValueError):
            normalize_path((self.root / "a").as_uri(), uri=True)

    def test_outside_file_uri(self):
        with self.assertRaises(ValueError):
            self.import_result({"uri": (self.root.parent / "private.txt").as_uri()})

    def test_denied_uri_shapes(self):
        for uri in ["https://example.com/a", "file://remote/a", "file:relative", "file:////remote/a",
                    "file:///tmp/%2e%2e/private", "a%252eb", "//remote/a", "a?b", "a#b",
                    "file:///tmp/a?b=1", "file:///tmp/a#section", "%2f%2fremote/a"]:
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                self.import_result({"uri": uri})

    def test_source_root_encoded_absolute_denied(self):
        with self.assertRaises(ValueError):
            self.import_result({"uri": "%2f" + self.root.as_posix().lstrip("/") + "/a", "uriBaseId": "%SRCROOT%"})

    def test_indexed_artifact(self):
        self.assertEqual(self.import_result({"index": 0}, artifacts=[{"location": {"uri": "manifest.json"}}])["findings"][0]["path"], "manifest.json")

    def test_indexed_artifact_conflict(self):
        with self.assertRaises(ValueError):
            self.import_result({"index": 0, "uri": "other.json"}, artifacts=[{"location": {"uri": "manifest.json"}}])

    def test_indexed_artifact_cycle(self):
        with self.assertRaises(ValueError):
            self.import_result({"index": 0}, artifacts=[{"location": {"index": 0, "uri": "manifest.json"}}])

    def test_invalid_artifact_indices(self):
        for index in [-2, True, 0, 999]:
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.import_result({"index": index})

    def test_unspecified_index(self):
        self.assertEqual(self.import_result({"index": -1, "uri": "a.json"}, result_fields={"ruleIndex": -1})["findings"][0]["path"], "a.json")

    def test_rule_index(self):
        result = self.import_result({"uri": "manifest.json"}, rules=[{"id": "demo", "defaultConfiguration": {"level": "error"}}], result_fields={"ruleId": None, "ruleIndex": 0})
        self.assertEqual(result["findings"][0]["severity"], "high")

    def test_rule_index_conflict(self):
        with self.assertRaises(ValueError):
            self.import_result({"uri": "a.json"}, rules=[{"id": "other"}], result_fields={"ruleIndex": 0})

    def test_rule_index_out_of_bounds(self):
        with self.assertRaises(ValueError):
            self.import_result({"uri": "a.json"}, result_fields={"ruleIndex": 2})

    def test_ambiguous_duplicate_rule(self):
        with self.assertRaises(ValueError):
            self.import_result({"uri": "a.json"}, rules=[{"id": "demo"}, {"id": "demo"}])
