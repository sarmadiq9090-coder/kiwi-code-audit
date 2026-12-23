"""Opt-in ClamAV review of one private bounded artifact copy, never execution."""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path

from .external_runner import trusted_tool
from .insights_common import envelope
from .paths import safe_read

MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
MAX_LOG_BYTES = 128 * 1024
MAX_DATABASE_AGE_DAYS = 3


def _parse_log(raw: bytes, code: int, snapshot_name: str, absolute_name: str | None = None) -> tuple[Counter, bool, dict]:
    """Cross-check a single file verdict and engine summary; never return raw text."""
    errors = Counter()
    metrics = {"scanned_files": None, "infected_files": None, "known_signatures": None}
    flagged = code == 1
    try:
        lines = raw.decode("utf-8", errors="strict").splitlines()
        prefixes = {"Scanned files:": "scanned_files", "Infected files:": "infected_files",
                    "Known viruses:": "known_signatures", "Total errors:": "total_errors"}
        found = {}
        verdicts = []
        for line in lines:
            line = line.strip()
            for label in (snapshot_name, absolute_name):
                if label is not None and line.startswith(label + ": "):
                    verdicts.append(line[len(label)+2:])
                    break
            for prefix, key in prefixes.items():
                if line.startswith(prefix):
                    value = line[len(prefix):].strip()
                    if key in found or not re.fullmatch(r"[0-9]{1,12}", value):
                        raise ValueError("Ambiguous summary")
                    found[key] = int(value)
            if re.search(r"(?:^|\s)(?:ERROR|WARNING)(?::|\s|$)", line, re.I):
                errors["scanner_warning_or_error"] += 1
        metrics.update({k: found.get(k) for k in metrics})
        if found.get("scanned_files") != 1 or not found.get("known_signatures") or found.get("total_errors", 0):
            errors["scan_summary_incomplete"] += 1
        detected = any(v.endswith(" FOUND") for v in verdicts)
        flagged |= detected or bool(found.get("infected_files"))
        if code == 0:
            consistent = verdicts == ["OK"] and found.get("infected_files") == 0
        elif code == 1:
            consistent = len(verdicts) == 1 and detected and found.get("infected_files") == 1
        else:
            consistent = False
        if not consistent:
            errors["scanner_verdict_unconfirmed"] += 1
    except (UnicodeError, ValueError):
        errors["invalid_scanner_log"] += 1
    return errors, flagged, metrics


def _scan_bytes(data: bytes, original: Path, tool_dir: Path, *, isolated_runner: bool,
                timeout: int = 120) -> dict:
    """Scan a copy of already-read bytes; this is not an OS sandbox."""
    if isolated_runner is not True:
        raise ValueError("Use a trusted isolated credential-free runner")
    if type(timeout) is not int or not 1 <= timeout <= 180:
        raise ValueError("Invalid timeout")
    if not data or len(data) > MAX_ARTIFACT_BYTES:
        raise ValueError("Artifact is empty or exceeds the byte limit")
    digest = hashlib.sha256(data).hexdigest()
    errors = Counter()
    attempted = False
    exit_code = None
    flagged = False
    metrics = {"scanned_files": None, "infected_files": None, "known_signatures": None}
    try:
        original = Path(original).resolve(strict=True)
        executable = trusted_tool(tool_dir, original.parent, "clamscan").resolve(strict=True)
        if executable == original:
            raise ValueError("Artifact must not be the scanner")
        with tempfile.TemporaryDirectory(prefix="kiwi-av-") as folder:
            temp = Path(folder).resolve()
            snapshot = temp / "artifact.bin"
            with snapshot.open("xb") as stream:
                stream.write(data)
            home = temp / "home"
            home.mkdir()
            # The scanner never sees the original name or path. No shell,
            # inherited credentials, custom flags, quarantine, move or remove.
            env = {"HOME": str(home), "USERPROFILE": str(home),
                   "PATH": str(executable.parent) + os.pathsep + os.defpath,
                   "TMPDIR": str(temp), "TMP": str(temp), "TEMP": str(temp),
                   "LC_ALL": "C", "LANG": "C"}
            if os.name == "nt":
                for key in ("SystemRoot", "WINDIR"):
                    if key in os.environ:
                        env[key] = os.environ[key]
            command = [str(executable), "--stdout", "--official-db-only=yes",
                       "--fail-if-cvd-older-than=" + str(MAX_DATABASE_AGE_DAYS),
                       "--alert-exceeds-max=yes", "--alert-encrypted=yes",
                       "--alert-broken=yes", "--max-filesize=128M", "--max-scansize=512M",
                       "--max-files=20000", "--max-recursion=24", "--max-scantime=90000",
                       "--tempdir=" + str(temp), snapshot.name]
            log = temp / "scanner.log"
            with log.open("xb") as stream:
                attempted = True
                process = subprocess.run(command, cwd=temp, env=env, stdout=stream,
                                         stderr=subprocess.STDOUT, timeout=timeout, check=False,
                                         stdin=subprocess.DEVNULL, shell=False)
            exit_code = process.returncode if process.returncode in (0, 1, 2) else None
            flagged = process.returncode == 1
            detail, detected, metrics = _parse_log(safe_read(log, MAX_LOG_BYTES), process.returncode,
                                                   snapshot.name, str(snapshot))
            errors.update(detail)
            flagged |= detected
            if safe_read(snapshot, MAX_ARTIFACT_BYTES) != data:
                errors["snapshot_changed"] += 1
            if safe_read(original, MAX_ARTIFACT_BYTES) != data:
                errors["original_changed_since_snapshot"] += 1
            if process.returncode not in (0, 1):
                errors["scanner_exit_error"] += 1
    except subprocess.TimeoutExpired:
        errors["scanner_timeout"] += 1
    except (OSError, ValueError, MemoryError):
        errors["scanner_or_evidence_unavailable"] += 1
    return {**envelope("artifact_antivirus_review", errors),
            "sha256": digest, "size_bytes": len(data), "engine": "ClamAV",
            "scan_attempted": attempted, "scanner_exit_code": exit_code,
            "database_max_age_days_requested": MAX_DATABASE_AGE_DAYS,
            "scan_completed_epoch": int(time.time()) if attempted and not errors else None,
            **metrics,
            "scope": "One exact byte snapshot; scanner and signature database trusted by operator, bounded scanning, no absence-of-malware claim",
            "result": "fail" if flagged else "incomplete" if errors else "review"}


def scan_artifact(path: Path, tool_dir: Path, *, isolated_runner: bool = False,
                  timeout: int = 120) -> dict:
    if isolated_runner is not True:
        raise ValueError("Explicit isolated-runner acknowledgement required")
    return _scan_bytes(safe_read(Path(path), MAX_ARTIFACT_BYTES), Path(path), tool_dir,
                       isolated_runner=isolated_runner, timeout=timeout)
