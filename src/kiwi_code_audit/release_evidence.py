"""Bounded release directory hashes and declared security evidence cross-checks.

This never builds, signs, publishes, executes, or authenticates a target.
"""
from __future__ import annotations
import hashlib
import os
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from .adapters import read_json
from .insights_common import envelope
from .paths import is_link, normalize_path, read_under

MAX_FILES = 100
MAX_ENTRIES = 1000
MAX_FILE = 128 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}\Z")
WINDOWS = {".exe", ".dll", ".msi", ".msix", ".msixbundle"}
PACKAGES = WINDOWS | {".apk", ".aab", ".whl", ".zip", ".dmg", ".pkg", ".appimage", ".deb", ".rpm", ".tar", ".gz", ".7z", ".jar"}


def release_manifest(root: Path) -> dict:
    """Hash every regular file in a dedicated selected output directory."""
    root = Path(root)
    errors = Counter()
    items = []
    if not root.is_dir() or is_link(root):
        raise ValueError("Select a real dedicated release directory")
    root = root.resolve(strict=True)
    st = root.stat()
    identity = (st.st_dev, st.st_ino)
    pending = [root]
    entries = total = 0
    seen = set()
    observations = []
    while pending:
        folder = pending.pop()
        try:
            current = root
            for part in folder.relative_to(root).parts:
                current = current / part
                if is_link(current) or not current.is_dir():
                    raise ValueError("Unsafe directory")
            info = root.stat()
            if is_link(root) or (info.st_dev, info.st_ino) != identity:
                raise ValueError("Root changed")
            ds=folder.stat()
            observations.append((folder,(ds.st_dev,ds.st_ino,ds.st_size,ds.st_mtime_ns)))
            with os.scandir(folder) as listing:
                for e in listing:
                    entries += 1
                    if entries > MAX_ENTRIES:
                        errors["entry_limit"] += 1
                        pending.clear()
                        break
                    path = Path(e.path)
                    try:
                        if e.is_symlink() or is_link(path):
                            raise ValueError("Link denied")
                        rel = path.relative_to(root).as_posix()
                        if normalize_path(rel) != rel or rel.casefold() in seen:
                            raise ValueError("Ambiguous path")
                        seen.add(rel.casefold())
                        if e.is_dir(follow_symlinks=False):
                            pending.append(path)
                            continue
                        if not e.is_file(follow_symlinks=False):
                            raise ValueError("Not regular")
                        if len(items) >= MAX_FILES:
                            errors["file_limit"] += 1
                            pending.clear()
                            break
                        if total >= MAX_TOTAL:
                            errors["byte_limit"] += 1
                            pending.clear()
                            break
                        fs=path.lstat()
                        observations.append((path,(fs.st_dev,fs.st_ino,fs.st_size,fs.st_mtime_ns)))
                        data = read_under(root, Path(rel), min(MAX_FILE, MAX_TOTAL-total), identity)
                        total += len(data)
                        items.append({"path":rel,"sha256":hashlib.sha256(data).hexdigest(),
                                      "size_bytes":len(data)})
                    except (OSError, ValueError, MemoryError):
                        errors["file_not_observed"] += 1
        except (OSError, ValueError):
            errors["directory_not_observed"] += 1
    for path,before in observations:
        try:
            after=path.lstat()
            if is_link(path) or (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns)!=before:
                errors["release_changed_during_read"] += 1
        except OSError:
            errors["release_changed_during_read"] += 1
    if not items:
        errors["no_artifacts"] += 1
    try:
        info = root.stat()
        if is_link(root) or (info.st_dev, info.st_ino) != identity:
            errors["root_changed"] += 1
    except OSError:
        errors["root_changed"] += 1
    return {**envelope("release_manifest",errors),"artifacts":sorted(items,key=lambda x:x["path"]),
            "scope":"Every regular file in the explicitly chosen release directory; bounded snapshot, no publication",
            "result":"incomplete" if errors else "review"}


def _manifest_rows(doc):
    if not isinstance(doc,dict) or doc.get("kind")!="release_manifest" or doc.get("schema_version")!="1" or doc.get("complete") is not True or doc.get("incomplete_reasons")!={} or doc.get("release_eligible") is not False or doc.get("result")!="review":
        raise ValueError("Incomplete or invalid manifest")
    rows = doc["artifacts"]
    if not isinstance(rows,list) or not 1<=len(rows)<=MAX_FILES:
        raise ValueError("Invalid artifact set")
    out = {}
    seen = set()
    total = 0
    for row in rows:
        if not isinstance(row,dict) or set(row)!={"path","sha256","size_bytes"}:
            raise ValueError("Invalid artifact record")
        path,digest,size = row["path"],row["sha256"],row["size_bytes"]
        if not isinstance(path,str) or normalize_path(path)!=path or path.casefold() in seen or not isinstance(digest,str) or not SHA.fullmatch(digest) or type(size) is not int or not 0<=size<=MAX_FILE:
            raise ValueError("Invalid artifact identity")
        seen.add(path.casefold())
        total += size
        out[path] = (digest,size)
    if total>MAX_TOTAL:
        raise ValueError("Manifest byte limit")
    return out


def _digest(value):
    if not isinstance(value,str) or not SHA.fullmatch(value):
        raise ValueError("Invalid hash")
    return value


def _count(value):
    if type(value) is not int or not 0<=value<=10**12:
        raise ValueError("Invalid count")
    return value


def _review(doc, epoch):
    """Yield digest, evidence type and status; reject incomplete/contradictory data."""
    if not isinstance(doc,dict) or doc.get("schema_version")!="1" or doc.get("release_eligible") is not False:
        raise ValueError("Invalid evidence envelope")
    digest = _digest(doc["sha256"])
    kind = doc["kind"]
    complete = doc.get("complete") is True and doc.get("incomplete_reasons")=={}
    result = doc.get("result")
    if result not in ("review","fail","incomplete"):
        raise ValueError("Invalid evidence status")
    if kind == "exe_preflight":
        # The nested reports must point to these exact bytes. Shape-only evidence
        # is never used as proof that an engine ran or that a signature is valid.
        for key in ("antivirus","reputation"):
            child = doc.get(key)
            if child is not None:
                if not isinstance(child,dict) or child.get("kind")!=("artifact_antivirus_review" if key=="antivirus" else "virustotal_hash_review") or child.get("sha256")!=digest or (key=="antivirus" and child.get("size_bytes")!=doc.get("size_bytes")):
                    raise ValueError("Nested digest mismatch")
                yield from _review(child,epoch)
        if result=="fail":
            yield digest,"preflight","flagged"
        elif not complete or result!="review":
            # Healthy nested evidence does not erase an incomplete parent
            # (for example a PE parse failure).
            yield digest,"preflight","incomplete"
        return
    if kind == "artifact_antivirus_review":
        if doc.get("engine")!="ClamAV":
            raise ValueError("Unknown antivirus engine")
        infected = doc.get("infected_files")
        scanned = doc.get("scanned_files")
        signatures = doc.get("known_signatures")
        if infected is not None and _count(infected)>0 or result=="fail" or doc.get("scanner_exit_code")==1:
            status = "flagged"
        elif complete and result=="review" and doc.get("scan_attempted") is True and type(doc.get("scanner_exit_code")) is int and doc["scanner_exit_code"]==0 and _count(scanned)==1 and _count(infected)==0 and _count(signatures)>0 and doc.get("database_max_age_days_requested")==3 and type(doc.get("scan_completed_epoch")) is int and epoch-3*86400<=doc["scan_completed_epoch"]<=epoch+300:
            status = "observed"
        else:
            status = "incomplete"
        yield digest,"antivirus",status
    elif kind == "virustotal_hash_review":
        stats = doc.get("stats")
        if not isinstance(stats,dict):
            yield digest,"reputation","incomplete"
            return
        malicious,suspicious,harmless,undetected = (_count(stats[k]) for k in ("malicious","suspicious","harmless","undetected"))
        stamp = doc.get("last_analysis_epoch")
        if malicious or suspicious or result=="fail":
            status = "flagged"
        elif complete and result=="review" and harmless+undetected>0 and type(stamp) is int and epoch-30*86400<=stamp<=epoch+300:
            status = "observed"
        else:
            status = "incomplete"
        yield digest,"reputation",status
    elif kind == "defender_review":
        if result=="fail":
            status="flagged"
        elif complete and result=="review" and type(doc.get("scan_exit_code")) is int and doc["scan_exit_code"]==0 and doc.get("operator_confirmed_no_detection") is True and doc.get("active_mode") is True and _count(doc.get("signature_age_days"))<=3 and type(doc.get("checked_epoch")) is int and epoch-3*86400<=doc["checked_epoch"]<=epoch+300:
            status="observed"
        else:
            status="incomplete"
        yield digest,"defender",status
    elif kind == "authenticode_review":
        expected = _digest(doc["expected_signer_sha256"])
        actual = doc.get("signer_sha256")
        if actual is not None:
            _digest(actual)
        if result=="fail" or (actual is not None and actual!=expected):
            status = "flagged"
        elif complete and result=="review" and doc.get("windows_status")=="Valid" and actual==expected and doc.get("timestamp_present") is True and type(doc.get("checked_epoch")) is int and epoch-3*86400<=doc["checked_epoch"]<=epoch+300:
            status = "observed"
        else:
            status = "incomplete"
        yield digest,"signature",status
    else:
        raise ValueError("Unsupported release evidence")


def verify_release(root: Path, manifest_file: Path, evidence_files: list[Path], require_reputation: bool = False,
                   expected_signer_sha256: str | None = None) -> dict:
    if type(require_reputation) is not bool or len(evidence_files)>MAX_FILES*3:
        raise ValueError("Invalid evidence selection")
    if expected_signer_sha256 is not None:
        _digest(expected_signer_sha256)
    before = _manifest_rows(read_json(Path(manifest_file),2*1024*1024))
    actual = release_manifest(root)
    errors = Counter(actual["incomplete_reasons"])
    now = int(time.time())
    observed = {row["path"]:(row["sha256"],row["size_bytes"]) for row in actual["artifacts"]}
    added = sorted(set(observed)-set(before))
    missing = sorted(set(before)-set(observed))
    changed = sorted(p for p in set(observed)&set(before) if observed[p]!=before[p])
    digests = {d for d,_ in observed.values()}
    sizes = {d:s for d,s in observed.values()}
    evidence = defaultdict(set)
    for path in evidence_files:
        try:
            doc = read_json(Path(path),4*1024*1024)
            # Owner supplied expected certificate hash independently of the report.
            if doc.get("kind")=="authenticode_review" and (expected_signer_sha256 is None or doc.get("expected_signer_sha256")!=expected_signer_sha256):
                raise ValueError("Unapproved signer")
            if doc.get("kind") in {"artifact_antivirus_review","exe_preflight","authenticode_review","defender_review"} and (doc.get("sha256") not in sizes or type(doc.get("size_bytes")) is not int or doc["size_bytes"]!=sizes[doc["sha256"]]):
                raise ValueError("Evidence byte length mismatch")
            for digest,kind,state in _review(doc,now):
                if digest not in digests:
                    errors["evidence_hash_not_in_release"] += 1
                    continue
                evidence[(digest,kind)].add(state)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,MemoryError):
            errors["invalid_evidence"] += 1
    checks = []
    flagged = False
    for p,(digest,size) in sorted(observed.items()):
        suffix = Path(p).suffix.lower()
        required = ["antivirus"] if suffix in PACKAGES else []
        if suffix in WINDOWS:
            required.append("signature")
        if suffix in PACKAGES and require_reputation:
            required.append("reputation")
        types = sorted(set(required)|{k for d,k in evidence if d==digest})
        row = {"path":p,"sha256":digest,"size_bytes":size,"checks":{}}
        for kind in types:
            states = evidence.get((digest,kind),set())
            status = "flagged" if "flagged" in states else "incomplete" if "incomplete" in states else "observed" if "observed" in states else "missing"
            row["checks"][kind] = status
            flagged |= status=="flagged"
            if (kind in required and status in {"missing","incomplete"}) or status=="incomplete":
                errors["required_or_supplied_evidence_incomplete"] += 1
        checks.append(row)
    if not any(Path(p).suffix.lower() in PACKAGES for p in observed):
        errors["no_recognized_package"] += 1
    return {**envelope("release_verification",errors),"manifest_matches":not (added or missing or changed) and actual["complete"],
            "added":added,"missing":missing,"changed":changed,"artifacts":checks,
            "evidence_provenance_verified":False,"require_reputation":require_reputation,
            "scope":"Exact chosen directory and explicit declared evidence; no authentication, release authorization or malware-free claim",
            "result":"fail" if flagged or added or missing or changed else "incomplete" if errors else "review"}
