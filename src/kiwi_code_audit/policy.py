"""Explicit policy gates; no automatic suppression or baseline trust."""
from __future__ import annotations
import hashlib
import json
import re
from collections import Counter
from datetime import date, timezone, datetime
from pathlib import Path
from typing import Any
from . import __version__
from .adapters import ENGINES, read_json
from .scanner import SEVERITIES
from .paths import normalize_path

HEX = re.compile(r"^[0-9a-f]{64}$")
PROJECT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
DEFAULT = {"version": 1, "project_id": None, "fail_on": "high", "gate": "all",
           "max_findings_at_or_above": 0, "required_engines": [], "suppressions": []}


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def fingerprint(finding: dict[str, Any]) -> str:
    # Location identity, not a hash of secret/source text. Line moves may change it.
    return digest([finding["source"], finding["id"], finding["path"], finding["line"]])


def validate_policy(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - set(DEFAULT):
        raise ValueError("Invalid policy keys")
    p = {**DEFAULT, **value}
    if type(p["version"]) is not int or p["version"] != 1:
        raise ValueError("Invalid policy version")
    if p["project_id"] is not None and (not isinstance(p["project_id"], str) or not PROJECT_ID.fullmatch(p["project_id"])):
        raise ValueError("Invalid project ID")
    if p["fail_on"] not in SEVERITIES or p["gate"] not in {"all", "new"}:
        raise ValueError("Invalid gate")
    if type(p["max_findings_at_or_above"]) is not int or not 0 <= p["max_findings_at_or_above"] <= 5000:
        raise ValueError("Invalid finding budget")
    engines = p["required_engines"]
    if not isinstance(engines, list) or len(engines) > len(ENGINES) or any(not isinstance(e, str) or e not in ENGINES for e in engines) or len(set(engines)) != len(engines):
        raise ValueError("Invalid required engines")
    p["required_engines"] = sorted(engines)
    suppressions = p["suppressions"]
    if not isinstance(suppressions, list) or len(suppressions) > 1000:
        raise ValueError("Invalid suppression list")
    used = set()
    for s in suppressions:
        if not isinstance(s, dict) or set(s) != {"fingerprint","reason","owner","expires"}:
            raise ValueError("Invalid suppression fields")
        if not isinstance(s["fingerprint"], str) or not HEX.fullmatch(s["fingerprint"]) or s["fingerprint"] in used:
            raise ValueError("Invalid or duplicate suppression fingerprint")
        used.add(s["fingerprint"])
        for key in ("reason","owner"):
            if not isinstance(s[key], str) or not s[key].strip() or len(s[key]) > 300:
                raise ValueError("Missing suppression justification")
        if not isinstance(s["expires"], str) or len(s["expires"]) != 10:
            raise ValueError("Invalid suppression expiry")
        expiry = date.fromisoformat(s["expires"])
        if expiry.isoformat() != s["expires"]:
            raise ValueError("Invalid suppression expiry")
    p["suppressions"] = sorted(suppressions, key=lambda s: s["fingerprint"])
    return p


def load_policy(path: Path | None, overrides: dict[str, Any]) -> dict[str, Any]:
    raw = read_json(path, 256*1024) if path else {}
    if not isinstance(raw, dict):
        raise ValueError("Invalid policy")
    return validate_policy({**raw, **overrides})


def mark_incomplete(report: dict, reason: str) -> None:
    report["complete"] = False
    issues = report.setdefault("incomplete_reasons", {})
    issues[reason] = issues.get(reason, 0) + 1


def apply_policy(report: dict, policy: dict, imports: list[dict] | None = None,
                 baseline: dict | None = None, today: date | None = None) -> dict:
    p = validate_policy(policy)
    if report.get("scope",{}).get("scan_mode") == "changed" and report.get("complete") is True:
        mark_incomplete(report,"partial_scope")
    imports = imports or []
    today = today or datetime.now(timezone.utc).date()
    observed = {x["engine"] for x in imports if x["complete"]}
    report["external_reports"] = [{k: v for k, v in x.items() if k != "findings"} for x in imports]
    for item in imports:
        if not item["complete"]:
            mark_incomplete(report, "external_report_incomplete")
        report["findings"].extend(item["findings"])
    missing = sorted(set(p["required_engines"]) - observed)
    if missing:
        mark_incomplete(report, "required_engine_missing")
    report["missing_engines"] = missing

    # Deduplicate exact location identities; keep strongest severity, then confidence.
    conf = {"unknown": 0, "low": 1, "medium": 2, "high": 3}
    dedup: dict[str, dict] = {}
    for f in report["findings"]:
        f["fingerprint"] = fingerprint(f)
        previous = dedup.get(f["fingerprint"])
        if previous is None or (SEVERITIES[f["severity"]],conf[f["confidence"]]) > (SEVERITIES[previous["severity"]],conf[previous["confidence"]]):
            dedup[f["fingerprint"]] = f
    if len(dedup) > 10_000:
        mark_incomplete(report, "aggregate_finding_limit")
    findings = sorted(dedup.values(), key=lambda f: (-SEVERITIES[f["severity"]], f["path"], f["line"], f["id"]))[:10_000]
    report["findings"] = findings

    active = {s["fingerprint"] for s in p["suppressions"] if date.fromisoformat(s["expires"]) >= today}
    expired = {s["fingerprint"] for s in p["suppressions"]} - active
    for f in findings:
        f["suppressed"] = f["fingerprint"] in active
    report["suppression_summary"] = {"applied": sum(f["suppressed"] for f in findings), "expired": len(expired),
                                      "unmatched": len(active - set(dedup))}
    # Do not copy suppression reasons/owners to shared output.
    report["policy"] = {k: v for k, v in p.items() if k != "suppressions"}
    report["policy_digest"] = digest(p)
    report["comparison_scope"] = digest({
        "project_id": p["project_id"], "policy": digest({k: v for k, v in p.items() if k != "gate"}), "tool_version": __version__,
        "scan_mode": report["scope"].get("scan_mode", "full"), "limits": report["scope"]["limits"], "excluded": report["scope"]["excluded_directory_names"],
        "engines": sorted({item["engine"] for item in imports}),
    })
    report["baseline"] = None
    if baseline is not None:
        try:
            report["baseline"] = compare(baseline, report)
        except (ValueError, KeyError, TypeError):
            mark_incomplete(report, "baseline_incompatible")
    if p["gate"] == "new" and report["baseline"] is None:
        mark_incomplete(report, "baseline_required")
    levels = Counter(f["severity"] for f in findings if not f["suppressed"])
    report["summary"] = {level: levels[level] for level in SEVERITIES}
    candidates = [f for f in findings if not f["suppressed"]]
    if p["gate"] == "new":
        ids = set(report["baseline"]["new"] + report["baseline"]["worsened"]) if report["baseline"] else set()
        candidates = [f for f in candidates if f["fingerprint"] in ids]
    blocked = sum(SEVERITIES[f["severity"]] >= SEVERITIES[p["fail_on"]] for f in candidates)
    report["gate_findings"] = blocked
    report["result"] = "incomplete" if not report["complete"] else ("fail" if blocked > p["max_findings_at_or_above"] else "pass")
    return report


def validate_snapshot(report: Any) -> dict:
    if not isinstance(report, dict) or report.get("schema_version") != "2" or report.get("tool_version") != __version__ or report.get("complete") is not True:
        raise ValueError("Incomplete or incompatible snapshot")
    if report.get("scope",{}).get("scan_mode","full") != "full":
        raise ValueError("Partial snapshot cannot be a baseline")
    if not isinstance(report.get("comparison_scope"), str) or not HEX.fullmatch(report["comparison_scope"]):
        raise ValueError("Invalid scope")
    rows = report.get("findings")
    if not isinstance(rows, list) or len(rows) > 10_000:
        raise ValueError("Invalid findings")
    by_id = {}
    for f in rows:
        if not isinstance(f, dict) or f.get("severity") not in SEVERITIES or type(f.get("suppressed")) is not bool:
            raise ValueError("Malformed finding")
        if not isinstance(f.get("id"), str) or len(f["id"]) > 200 or not isinstance(f.get("source"), str):
            raise ValueError("Invalid identity")
        if normalize_path(f["path"]) != f["path"] or type(f.get("line")) is not int or f["line"] < 1:
            raise ValueError("Invalid location")
        identity = fingerprint(f)
        if f.get("fingerprint") != identity or identity in by_id:
            raise ValueError("Forged or duplicate fingerprint")
        by_id[identity] = f
    return by_id


def compare(previous: dict, current: dict) -> dict:
    if not current.get("policy", {}).get("project_id") or previous.get("policy", {}).get("project_id") != current["policy"]["project_id"]:
        raise ValueError("A matching explicit project ID is required")
    if previous.get("comparison_scope") != current.get("comparison_scope"):
        raise ValueError("Policy or scanning scope changed")
    before, after = validate_snapshot(previous), validate_snapshot(current)
    a = {k: v for k, v in before.items() if not v["suppressed"]}
    b = {k: v for k, v in after.items() if not v["suppressed"]}
    return {"new": sorted(b.keys() - a.keys()), "resolved": sorted(a.keys() - b.keys()),
            "unchanged": sorted(k for k in a.keys() & b.keys() if a[k]["severity"] == b[k]["severity"]),
            "worsened": sorted(k for k in a.keys() & b.keys() if SEVERITIES[b[k]["severity"]] > SEVERITIES[a[k]["severity"]]),
            "improved": sorted(k for k in a.keys() & b.keys() if SEVERITIES[b[k]["severity"]] < SEVERITIES[a[k]["severity"]]),
            "identity": "exact-location-v1", "provenance_verified": False}
