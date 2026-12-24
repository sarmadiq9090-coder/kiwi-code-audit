"""Compact, machine-readable review tasks without arbitrary source text."""
from __future__ import annotations
from collections import defaultdict
from pathlib import PurePosixPath
from .rules import RULES
from .scanner import SEVERITIES

VERIFY = {
    "KCA001": "Confirm whether a real credential was exposed; rotate it if needed and re-run secret scanning.",
    "KCA005": "Verify the variable receives only the approved secret and no key material is embedded or logged.",
    "KCA301": "Inspect the unsafe contract, FFI assumptions and bounds; test the relevant invariants.",
    "KCA302": "Verify type layout, valid bit patterns, alignment and lifetimes; test safe alternatives.",
    "KCA002": "Verify no private key material remains in shared source; rotate any exposed real key.",
    "KCA101": "Review the origin of every executed string and add a regression test for untrusted inputs; trusted fixtures need explicit reviewed policy, not a blanket exemption.",
    "KCA108": "Verify every reviewed digest is non-security-sensitive or uses a modern algorithm; distinguish identifiers from trust checks.",
    "KCA203": "Trace untrusted values through markup creation; test escaping and context-specific rendering before accepting the candidate.",
    "KCA102": "Add a regression test for untrusted command arguments and re-run the Python security scan.",
    "KCA110": "Test behavior on all important branches before and after refactoring.",
    "KCA501": "Verify the pinned commit belongs to the reviewed upstream release and re-run CI.",
    "KCA502": "Verify CI succeeds with only the minimum reviewed permissions.",
}


def test_location(path: str) -> bool:
    """A path hint only; a test filename never establishes a trust boundary."""
    p = PurePosixPath(path)
    return "tests" in p.parts[:-1] or p.name.startswith("test_") or p.name.endswith("_test.py")


def source_context(path: str) -> str:
    """Advisory path hint, never a reason to suppress or lower severity."""
    p = PurePosixPath(path)
    if any(part.lower() in {"vendor", "third_party", "third-party", "thirdparty"} for part in p.parts[:-1]):
        return "vendor"
    if test_location(path):
        return "test"
    return "other"


def compact_review(report: dict, max_groups: int = 15, max_locations: int = 3) -> dict:
    if type(max_groups) is not int or not 1 <= max_groups <= 40:
        raise ValueError("Invalid task budget")
    if type(max_locations) is not int or not 1 <= max_locations <= 5:
        raise ValueError("Invalid location budget")
    groups = defaultdict(list)
    for f in report.get("findings", []):
        if not f.get("suppressed"):
            groups[(f["id"], f["source"])].append(f)
    ordered = sorted(groups.items(), key=lambda row: (-max(SEVERITIES[f["severity"]] for f in row[1]), -len(row[1]), row[0]))
    tasks = []
    for (rule_id, source), rows in ordered[:max_groups]:
        ranked = sorted(rows, key=lambda f: (-SEVERITIES[f["severity"]],
                         source == "kiwi" and rule_id == "KCA101" and test_location(f["path"]),
                         ({"other": 0, "test": 1, "vendor": 2}[source_context(f["path"])]
                          if source == "kiwi" and rule_id in {"KCA301", "KCA302"} else 0),
                         f["path"], f["line"]))
        rule = RULES.get(rule_id) if source == "kiwi" else None
        action = rule.remediation if rule else "Confirm the diagnostic at its source location and make a minimal reviewed fix."
        if source == "kiwi" and rule_id == "KCA101":
            test_count = sum(test_location(f["path"]) for f in rows)
            action += f" Test-path candidates: {test_count}/{len(rows)}. Path context is advisory; all findings and gate severity remain unchanged."
        if source == "kiwi" and rule_id in {"KCA301", "KCA302"}:
            vendor = sum(source_context(f["path"]) == "vendor" for f in rows)
            tests = sum(source_context(f["path"]) == "test" for f in rows)
            action += (f" Vendor-path candidates: {vendor}/{len(rows)}; test-path candidates: {tests}/{len(rows)}; "
                       f"other paths: {len(rows)-vendor-tests}/{len(rows)}. "
                       "Path hints are not ownership evidence; all candidates and gate severity remain unchanged.")
        tasks.append({"rule": rule_id, "engine": source, "severity": ranked[0]["severity"],
                      "confidence": ranked[0]["confidence"], "occurrences": len(rows),
                      "locations": [{k:f[k] for k in ("path","line","fingerprint")} for f in ranked[:max_locations]],
                      "omitted_locations": max(0, len(rows)-max_locations),
                      "review": rule.title if rule else "Review imported diagnostic using authoritative engine documentation.",
                      "suggested_action": action,
                      "verify": VERIFY.get(rule_id, "Run a focused regression test and repeat the full audit with the same policy.")})
    return {"schema_version":"advisor-1", "scan_mode":report.get("scope",{}).get("scan_mode","full"),
            "audit_result": report.get("result","incomplete"), "audit_complete": report.get("complete",False),
            "files_scanned":report.get("scope",{}).get("files_scanned",0),
            "summary":report.get("summary",{}), "total_groups":len(ordered),
            "omitted_groups":max(0,len(ordered)-max_groups),
            "tasks":tasks, "review_only":True,
            "guardrail":"Review candidates, not proof. Do not auto-fix or treat this abbreviated response as a release decision."}
