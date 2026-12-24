"""Focused regressions for scheduled advisory refresh, without live disclosure."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kiwi_code_audit.update_history import refresh_osv


class UpdateHistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.project = Path(temp.name) / "project"
        self.history = Path(temp.name) / "history"
        self.project.mkdir()
        self.history.mkdir()
        self.manifest = self.project / "requirements.txt"
        self.manifest.write_text("example==1.2.3\n")

    def check(self, *ids, broken=False):
        reply = {"results": [] if broken else [{"vulns": [{"id": i} for i in ids]}]}
        with patch("kiwi_code_audit.security._https", return_value=(200, reply)) as api:
            report = refresh_osv(self.project, self.history, True)
            api.assert_called_once()
        return report

    def files(self):
        return sorted(self.history.glob("*.json"))

    def test_append_only_and_failure_retains_last_complete_baseline(self):
        first = self.check("CVE-2026-1000")
        saved = self.files()[0]
        original = saved.read_bytes()
        self.assertTrue(first["complete"])
        self.assertFalse(self.check(broken=True)["complete"])
        next_report = self.check("CVE-2026-1000", "CVE-2026-1001")
        self.assertEqual(next_report["baseline_status"], "comparable")
        self.assertEqual([row["advisory_id"] for row in next_report["newly_reported"]], ["CVE-2026-1001"])
        self.assertEqual(next_report["result"], "fail")
        self.assertEqual(len(self.files()), 3)
        self.assertEqual(saved.read_bytes(), original)
        self.assertEqual(json.loads(self.files()[-1].read_bytes()), next_report)

    def test_new_inventory_starts_new_baseline_without_claiming_fix(self):
        self.check("CVE-2026-1000")
        self.manifest.write_text("example==1.2.4\n")
        changed = self.check()
        self.assertFalse(changed["complete"])
        self.assertEqual(changed["baseline_status"], "inventory_changed")
        self.assertEqual(changed["no_longer_reported"], [])
        later = self.check("CVE-2026-1001")
        self.assertEqual(later["baseline_status"], "comparable")
        self.assertEqual(len(later["newly_reported"]), 1)

    def test_requires_explicit_network_and_separate_directory(self):
        with patch("kiwi_code_audit.security._https") as api:
            with self.assertRaises(ValueError):
                refresh_osv(self.project, self.history)
            inside = self.project / "history"
            inside.mkdir()
            with self.assertRaises(ValueError):
                refresh_osv(self.project, inside, True)
            api.assert_not_called()
        self.assertEqual(self.files(), [])

    def test_corrupt_history_and_overlap_fail_before_network(self):
        self.check()
        target = self.files()[0]
        original = target.read_bytes()
        target.write_bytes(b"{")
        with patch("kiwi_code_audit.security._https") as api:
            with self.assertRaises(ValueError):
                refresh_osv(self.project, self.history, True)
            api.assert_not_called()
        target.write_bytes(original)
        lock = target.with_name(target.name.rsplit("-", 2)[0] + "-refresh.lock")
        lock.touch()
        with patch("kiwi_code_audit.security._https") as api:
            with self.assertRaises(FileExistsError):
                refresh_osv(self.project, self.history, True)
            api.assert_not_called()
        self.assertTrue(lock.exists())
        self.assertEqual(target.read_bytes(), original)

    def test_shared_directory_does_not_mix_projects(self):
        self.check("CVE-2026-1000")
        other = self.project.with_name("other")
        other.mkdir()
        (other / "requirements.txt").write_text("example==1.2.3\n")
        with patch("kiwi_code_audit.security._https", return_value=(200, {"results": [{}]})):
            report = refresh_osv(other, self.history, True)
        self.assertEqual(report["baseline_status"], "not_supplied")
        self.assertEqual(report["no_longer_reported"], [])
        self.assertEqual(len(self.files()), 2)
