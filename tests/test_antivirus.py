"""Synthetic runner contract tests; absolutely not malware detection tests."""
from __future__ import annotations
import contextlib
import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kiwi_code_audit.antivirus import scan_artifact, _parse_log
from kiwi_code_audit.insights_cli import main
from kiwi_code_audit.executable import exe_preflight
from test_security_next import pe_bytes, vt_data


def log(verdict="OK", infected=0, scanned=1, signatures=125000, prefix="artifact.bin"):
    return (f"{prefix}: {verdict}\n\n----------- SCAN SUMMARY -----------\n"
            f"Known viruses: {signatures}\nEngine version: 1.4.3\n"
            f"Scanned files: {scanned}\nInfected files: {infected}\n").encode()


class AntivirusTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "input"
        self.source.mkdir()
        self.tool = self.root / "trusted"
        self.tool.mkdir()
        self.scanner = self.tool / ("clamscan.exe" if os.name == "nt" else "clamscan")
        self.scanner.write_bytes(b"synthetic scanner placeholder")
        self.scanner.chmod(0o700)
        self.artifact = self.source / "not_a_real_program.exe"
        self.data = pe_bytes()
        self.artifact.write_bytes(self.data)

    def fake(self, raw=None, code=0, **opts):
        raw = log() if raw is None else raw
        def run(command, **kw):
            snapshot = Path(kw["cwd"]) / command[-1]
            self.assertEqual(snapshot.read_bytes(), self.data)
            self.assertNotIn(str(self.artifact), command)
            self.assertEqual(command[-1], "artifact.bin")
            self.assertIn("--official-db-only=yes", command)
            self.assertIn("--fail-if-cvd-older-than=3", command)
            self.assertIn("--alert-exceeds-max=yes", command)
            self.assertIn("--alert-encrypted=yes", command)
            self.assertFalse(kw["shell"])
            self.assertNotIn("KIWI_VT_API_KEY", kw["env"])
            self.assertNotIn("PRIVATE_CREDENTIAL", kw["env"])
            if opts.get("timeout"):
                raise subprocess.TimeoutExpired(command, 1)
            if opts.get("mutate"):
                snapshot.write_bytes(b"changed")
            if opts.get("change_original"):
                self.artifact.write_bytes(b"changed")
            kw["stdout"].write(raw)
            return subprocess.CompletedProcess(command, code)
        return run

    def scan(self, **opts):
        with patch.dict(os.environ, {"KIWI_VT_API_KEY":"private_key", "PRIVATE_CREDENTIAL":"private_value"}), \
             patch("kiwi_code_audit.antivirus.subprocess.run",side_effect=self.fake(**opts)):
            return scan_artifact(self.artifact,self.tool,isolated_runner=True)

    def test_requires_explicit_isolated_runner(self):
        with patch("kiwi_code_audit.antivirus.subprocess.run") as call:
            with self.assertRaises(ValueError):
                scan_artifact(self.artifact,self.tool)
            call.assert_not_called()

    def test_exact_snapshot_zero_detection_advisory(self):
        r=self.scan()
        self.assertTrue(r["complete"])
        self.assertTrue(r["scan_attempted"])
        self.assertEqual(r["result"],"review")
        self.assertFalse(r["release_eligible"])
        self.assertEqual(r["sha256"],hashlib.sha256(self.data).hexdigest())
        self.assertEqual(r["infected_files"],0)
        self.assertEqual(self.artifact.read_bytes(),self.data)

    def test_detection_redacted(self):
        r=self.scan(raw=log("PRIVATE_PATTERN FOUND",infected=1),code=1)
        self.assertTrue(r["complete"])
        self.assertEqual(r["result"],"fail")
        self.assertNotIn("PRIVATE_PATTERN",json.dumps(r))

    def test_zero_exit_without_evidence_incomplete(self):
        self.assertFalse(self.scan(raw=b"")["complete"])

    def test_zero_exit_with_detection_is_flagged(self):
        r=self.scan(raw=log("PRIVATE_PATTERN FOUND",infected=1),code=0)
        self.assertFalse(r["complete"])
        self.assertEqual(r["result"],"fail")

    def test_missing_signatures_and_skipped_file_incomplete(self):
        for raw in (log(signatures=0),log(scanned=0),log()+b"Total errors: 1\n",
                    log()+b"Scanned files: 1\n",log()+b"WARNING: scanner issue\n"):
            with self.subTest(raw=raw):
                self.assertFalse(self.scan(raw=raw)["complete"])

    def test_error_code_incomplete(self):
        r=self.scan(code=2)
        self.assertFalse(r["complete"])
        self.assertEqual(r["result"],"incomplete")

    def test_timeout(self):
        self.assertIn("scanner_timeout",self.scan(timeout=True)["incomplete_reasons"])

    def test_large_log_rejected(self):
        self.assertFalse(self.scan(raw=b"x"*131073)["complete"])

    def test_snapshot_changed(self):
        self.assertIn("snapshot_changed",self.scan(mutate=True)["incomplete_reasons"])

    def test_original_changed_since_snapshot(self):
        self.assertIn("original_changed_since_snapshot",self.scan(change_original=True)["incomplete_reasons"])

    def test_missing_tool(self):
        self.scanner.unlink()
        with patch("kiwi_code_audit.antivirus.subprocess.run") as call:
            self.assertFalse(scan_artifact(self.artifact,self.tool,isolated_runner=True)["complete"])
            call.assert_not_called()

    def test_scanner_in_artifact_directory_denied(self):
        shadow=self.source/self.scanner.name
        shadow.write_bytes(b"not a scanner")
        shadow.chmod(0o700)
        with patch("kiwi_code_audit.antivirus.subprocess.run") as call:
            self.assertFalse(scan_artifact(self.artifact,self.source,isolated_runner=True)["complete"])
            call.assert_not_called()

    def test_exact_absolute_snapshot_label(self):
        self.assertEqual(_parse_log(log(prefix="/tmp/private/artifact.bin"),0,"artifact.bin","/tmp/private/artifact.bin")[0],{})

    def test_exe_combines_same_byte_evidence(self):
        report=self.source/"vt.json"
        report.write_text(json.dumps(vt_data(hashlib.sha256(self.data).hexdigest())))
        with patch("kiwi_code_audit.antivirus.subprocess.run",side_effect=self.fake()):
            r=exe_preflight(self.artifact,report,clamav_dir=self.tool,isolated_runner=True)
        self.assertTrue(r["complete"])
        self.assertTrue(r["antivirus_scan_executed"])
        self.assertEqual(r["antivirus"]["sha256"],r["sha256"])
        self.assertFalse(r["signature_verified"])
        self.assertFalse(r["release_eligible"])

    def test_exe_flags_detection_even_with_missing_reputation(self):
        with patch("kiwi_code_audit.antivirus.subprocess.run",side_effect=self.fake(log("TEST_PATTERN FOUND",1),1)):
            r=exe_preflight(self.artifact,clamav_dir=self.tool,isolated_runner=True)
        self.assertFalse(r["complete"])
        self.assertEqual(r["result"],"fail")

    def test_exe_requires_isolation(self):
        with self.assertRaises(ValueError):
            exe_preflight(self.artifact,clamav_dir=self.tool)

    def test_cli_rejects_no_isolation(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            code=main(["scan-artifact",str(self.artifact),"--clamav-dir",str(self.tool)])
        self.assertEqual(code,2)
        self.assertFalse(json.loads(out.getvalue())["complete"])

    @unittest.skipUnless(os.name=="posix","POSIX synthetic process harness")
    def test_actual_process_contract_not_actual_antivirus(self):
        # This trusted test script emits a synthetic summary. It never runs the
        # artifact, proves argv/working-directory/stdio behavior only.
        self.scanner.write_text("#!/bin/sh\n"
                                "test -f artifact.bin || exit 2\n"
                                "printf '%s\\n' 'artifact.bin: OK' 'Known viruses: 123' "
                                "'Scanned files: 1' 'Infected files: 0'\n",encoding="utf-8")
        self.scanner.chmod(0o700)
        r=scan_artifact(self.artifact,self.tool,isolated_runner=True)
        self.assertTrue(r["complete"])
        self.assertEqual(r["result"],"review")
        self.assertEqual(r["sha256"],hashlib.sha256(self.data).hexdigest())
