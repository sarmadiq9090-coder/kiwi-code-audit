from __future__ import annotations
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from kiwi_code_audit.evidence import dependencies, junit
from kiwi_code_audit.insights_cli import main
from kiwi_code_audit.supply_chain import review_advisories, review_licenses, _semver_affected


class SupplyChainTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/"project"
        self.root.mkdir()
        self.artifact=Path(self.temp.name)/"advisory.json"

    def npm(self,version="1.2.3",license_value="MIT",name="demo",**extras):
        (self.root/"package-lock.json").write_text(json.dumps({"lockfileVersion":3,"packages":{"":{},"node_modules/"+name:{"version":version,"license":license_value,**extras}}}),encoding="utf-8")

    def advisory(self,versions=None,ranges=None,ecosystem="npm",name="demo",**extras):
        entry={"package":{"ecosystem":ecosystem,"name":name}}
        if versions is not None:
            entry["versions"]=versions
        if ranges is not None:
            entry["ranges"]=ranges
        self.artifact.write_text(json.dumps({"id":"CVE-2026-99999","affected":[entry],"summary":"Never include this raw text",**extras}),encoding="utf-8")

    def review(self):
        return review_advisories(self.root,[self.artifact])

    def test_exact_version_match(self):
        self.npm()
        self.advisory(versions=["1.2.3"])
        result=self.review()
        self.assertEqual(result["result"],"fail")
        self.assertEqual(result["matches"][0]["advisory_id"],"CVE-2026-99999")
        self.assertFalse(result["release_eligible"])
        self.assertNotIn("Never include",json.dumps(result))

    def test_no_match_is_advisory(self):
        self.npm("2.0.0")
        self.advisory(versions=["1.2.3"])
        self.assertEqual(self.review()["result"],"review")

    def test_pypi_normalized_name(self):
        (self.root/"requirements.txt").write_text("Foo_Bar==1.0",encoding="utf-8")
        self.advisory(versions=["1.0"],ecosystem="PyPI",name="foo-bar")
        self.assertEqual(self.review()["result"],"fail")

    def test_semver(self):
        self.npm("1.2.3")
        self.advisory(ranges=[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.4"}]}])
        self.assertEqual(self.review()["result"],"fail")

    def test_semver_boundaries(self):
        ev=[{"introduced":"0"},{"fixed":"1.2.3"},{"introduced":"2.0.0-alpha.2"},{"last_affected":"2.0.0"}]
        for version,expected in [("0.0.0",True),("1.2.3",False),("2.0.0-alpha.1",False),("2.0.0-alpha.10",True),("2.0.0+abc",True),("2.0.1",False)]:
            with self.subTest(version=version):
                self.assertEqual(_semver_affected(version,ev),expected)

    def test_seeded_semver_release_intervals(self):
        import random
        rng=random.Random(400)
        for _ in range(150):
            lo,hi=sorted(rng.sample(range(100),2))
            value=rng.randrange(100)
            events=[{"introduced":f"1.0.{lo}"},{"fixed":f"1.0.{hi}"}]
            self.assertEqual(_semver_affected(f"1.0.{value}",events),lo<=value<hi)

    def test_open_and_limit(self):
        self.assertTrue(_semver_affected("5.0.0",[{"introduced":"1.0.0"}]))
        self.assertTrue(_semver_affected("5.0.0",[{"introduced":"1.0.0"},{"limit":"*"}]))

    def test_unsupported_range_incomplete(self):
        self.npm()
        self.advisory(ranges=[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}])
        result=self.review()
        self.assertEqual(result["result"],"incomplete")
        self.assertIn("unresolved_version_range",result["incomplete_reasons"])

    def test_bad_semver_timeline_incomplete(self):
        self.npm()
        self.advisory(ranges=[{"type":"SEMVER","events":[{"fixed":"1.0.0"}]}])
        self.assertFalse(self.review()["complete"])

    def test_malformed_advisory(self):
        self.npm()
        self.artifact.write_text('{"id":"CVE-2026-99999","id":"CVE-2026-99998"}',encoding="utf-8")
        self.assertFalse(self.review()["complete"])

    def test_withdrawn(self):
        self.npm()
        self.advisory(versions=["1.2.3"],withdrawn="2026-01-01T00:00:00Z")
        self.assertEqual(self.review()["matches"],[])
        self.advisory(versions=["1.2.3"],withdrawn=True)
        self.assertFalse(self.review()["complete"])

    def test_inventory_partial_does_not_pass(self):
        self.npm()
        (self.root/"pnpm-lock.yaml").write_text("lockfileVersion: 9",encoding="utf-8")
        self.advisory(versions=["1.2.3"])
        result=self.review()
        self.assertFalse(result["complete"])
        self.assertEqual(len(result["matches"]),1)

    def test_licenses_explicit_allow(self):
        self.npm(license_value="MIT")
        self.assertEqual(review_licenses(self.root,["MIT"])["result"],"review")
        self.assertEqual(review_licenses(self.root,["ISC"])["result"],"fail")
        with self.assertRaises(ValueError):
            review_licenses(self.root,["made-up"])

    def test_license_unknown_redacted(self):
        self.npm(license_value="SEE LICENSE IN private/path")
        result=review_licenses(self.root,["MIT"])
        self.assertEqual(result["result"],"incomplete")
        self.assertIsNone(result["packages"][0]["declared_license"])
        self.assertNotIn("private/path",json.dumps(result))

    def test_npm_alias_fails_closed(self):
        self.npm()
        p=self.root/"package-lock.json"
        doc=json.loads(p.read_text())
        doc["packages"]["node_modules/demo"]["name"]="other"
        p.write_text(json.dumps(doc),encoding="utf-8")
        self.assertFalse(dependencies(self.root)["complete"])

    def test_nested_junit_aggregate_mismatch(self):
        with self.assertRaises(ValueError):
            junit(b'<testsuites><testsuite tests="2"><testsuite><testcase/></testsuite></testsuite></testsuites>')

    def test_nested_junit_valid(self):
        result=junit(b'<testsuites tests="1"><testsuite tests="1"><testsuite><testcase/></testsuite></testsuite></testsuites>')
        self.assertEqual(result["tests"],1)

    def test_unexpected_junit_case(self):
        with self.assertRaises(ValueError):
            junit(b'<testsuites><testsuite><testcase/></testsuite><elsewhere><testcase><failure/></testcase></elsewhere></testsuites>')

    def test_cli_advisory_and_license(self):
        self.npm()
        self.advisory(versions=["1.2.3"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["advisories",str(self.root),"--osv",str(self.artifact)]),1)
        self.assertEqual(json.loads(out.getvalue())["kind"],"local_osv_review")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["licenses",str(self.root),"--allow","MIT"]),0)
        self.assertEqual(json.loads(out.getvalue())["kind"],"declared_license_review")
