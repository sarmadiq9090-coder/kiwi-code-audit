"""Import explicit, bounded artifacts. Never execute or download analyzers."""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Any
from .paths import SAFE_ID, normalize_path, safe_read

ENGINES = {"sarif", "bandit", "ruff", "eslint", "gitleaks", "semgrep", "codeql", "osv", "dotnet", "clippy"}
SARIF_ENGINES = {"sarif", "semgrep", "codeql", "osv", "dotnet"}
LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
MAX_RESULTS = 5000


def _object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("Duplicate JSON key")
        out[key] = value
    return out


def _not_constant(_value):
    raise ValueError("Invalid JSON constant")


def read_json(path: Path, limit: int = 4 * 1024 * 1024) -> Any:
    return json.loads(safe_read(path, limit), object_pairs_hook=_object, parse_constant=_not_constant)


def _map(value):
    if not isinstance(value, dict):
        raise ValueError("Invalid report object")
    return value


def _array(value):
    if not isinstance(value, list):
        raise ValueError("Invalid report array")
    return value


def _id(value):
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value):
        raise ValueError("Invalid rule ID")
    return value


def _line(value):
    if type(value) is not int or not 1 <= value <= 10_000_000:
        raise ValueError("Invalid source line")
    return value


def _index(value, size):
    # SARIF uses -1 (or omitted) for an unspecified index.
    if type(value) is not int or value < -1 or value >= size and value != -1:
        raise ValueError("Invalid SARIF index")
    return None if value == -1 else value


def _sarif_path(artifact, artifacts, root):
    artifact = _map(artifact)
    index = _index(artifact.get("index", -1), len(artifacts))
    base = artifact.get("uriBaseId")
    uri = artifact.get("uri")
    def normalize(value, source_base):
        if source_base is not None:
            if source_base not in {"%SRCROOT%", "SRCROOT"}:
                raise ValueError("Unsupported SARIF source base")
            # With a base marker, only relative paths are accepted, including
            # after percent decoding. Supplied base URIs are never opened.
            return normalize_path(value, None, uri=True)
        return normalize_path(value, root, uri=True)
    if index is None:
        return normalize(uri, base)
    reference = _map(_map(artifacts[index]).get("location"))
    if _index(reference.get("index", -1), len(artifacts)) is not None:
        raise ValueError("Nested SARIF artifact reference")
    resolved = normalize(reference.get("uri"), reference.get("uriBaseId"))
    if uri is not None and normalize(uri, base if base is not None else reference.get("uriBaseId")) != resolved:
        raise ValueError("Conflicting SARIF artifact locations")
    if uri is None and base is not None and base != reference.get("uriBaseId"):
        raise ValueError("Conflicting SARIF artifact bases")
    return resolved


def load_external(engine: str, file: Path, root: Path | None, limit: int = 4 * 1024 * 1024) -> dict[str, Any]:
    if engine not in ENGINES:
        raise ValueError("Unsupported analyzer format")
    if engine == "clippy":
        lines = safe_read(file, limit).decode("utf-8-sig").splitlines()
        data = [json.loads(line, object_pairs_hook=_object, parse_constant=_not_constant) for line in lines if line.strip()]
    else:
        data = read_json(file, limit)
    findings = []
    incomplete = 0
    visits = 0
    seen = set()

    def add(rule, path, line, severity, confidence="unknown", uri=False):
        nonlocal visits
        visits += 1
        if visits > MAX_RESULTS:
            raise ValueError("External result limit exceeded")
        rule = _id(rule)
        path = normalize_path(path, root, uri)
        line = _line(line)
        if severity not in {"info","low","medium","high","critical"} or confidence not in {"low","medium","high","unknown"}:
            raise ValueError("Invalid external severity")
        identifier = "external:" + (rule if engine == "sarif" else f"{engine}:{rule}")
        key = (identifier, path, line, severity, confidence)
        if key in seen:
            return
        seen.add(key)
        findings.append({"id": identifier, "severity": severity, "confidence": confidence,
                         "title": "Imported analyzer finding", "remediation": "Review the original analyzer report privately and verify the finding.",
                         "path": path, "line": line, "source": engine})

    if engine in SARIF_ENGINES:
        obj = _map(data)
        runs = _array(obj.get("runs"))
        if obj.get("version") != "2.1.0" or not runs:
            raise ValueError("Expected an observed SARIF 2.1.0 run")
        for run in runs:
            run = _map(run)
            driver = _map(_map(run.get("tool", {})).get("driver", {}))
            driver_name = driver.get("name", "")
            if engine != "sarif":
                expected = {"osv": ("osv",), "semgrep": ("semgrep",), "codeql": ("codeql",),
                            "dotnet": ("c# compiler", "roslyn", "csc", "dotnet")}[engine]
                if not isinstance(driver_name, str) or not any(x in driver_name.lower() for x in expected):
                    raise ValueError("Declared analyzer does not match report driver")
            if engine == "sarif" and driver_name:
                # Namespaced generic SARIF results prevent cross-engine ID collisions.
                namespace = re_namespace(driver_name) + ":"
            else:
                namespace = ""
            for invocation in _array(run.get("invocations", [])):
                invocation = _map(invocation)
                if invocation.get("executionSuccessful") is False:
                    incomplete += 1
                if invocation.get("toolExecutionNotifications"):
                    for note in _array(invocation["toolExecutionNotifications"]):
                        if _map(note).get("level") == "error":
                            incomplete += 1
            defaults = {}
            security_levels = {}
            precisions = {}
            rule_ids = []
            for rule in _array(driver.get("rules", [])):
                rule = _map(rule)
                rule_id = _id(rule.get("id"))
                if rule_id in defaults:
                    raise ValueError("Duplicate SARIF rule")
                rule_ids.append(rule_id)
                defaults[rule_id] = _map(rule.get("defaultConfiguration", {})).get("level")
                props = _map(rule.get("properties",{}))
                if "security-severity" in props:
                    score = props["security-severity"]
                    if not isinstance(score,str) or not re.fullmatch(r"(?:[0-9]|10)(?:\.[0-9]{1,6})?",score) or not 0<float(score)<=10:
                        incomplete += 1
                    else:
                        numeric = float(score)
                        security_levels[rule_id] = "critical" if numeric>=9 else "high" if numeric>=7 else "medium" if numeric>=4 else "low"
                precision = props.get("precision")
                if precision in ("very-high","high","medium","low"):
                    precisions[rule_id] = "high" if precision=="very-high" else precision
            artifacts = _array(run.get("artifacts", []))
            for item in _array(run.get("results")):
                item = _map(item)
                rule_index = _index(item.get("ruleIndex", -1), len(rule_ids))
                raw_rule = item.get("ruleId")
                if rule_index is not None:
                    if raw_rule is not None and raw_rule != rule_ids[rule_index]:
                        raise ValueError("Conflicting SARIF rule references")
                    raw_rule = rule_ids[rule_index]
                raw_rule = _id(raw_rule)
                level = item.get("level", defaults.get(raw_rule) or "warning")
                if level not in LEVELS:
                    raise ValueError("Unsupported SARIF level")
                locations = _array(item.get("locations"))
                if not locations:
                    raise ValueError("Missing SARIF location")
                # Keep each physical location rather than silently dropping secondary ones.
                for location in locations:
                    physical = _map(_map(location).get("physicalLocation"))
                    artifact = _map(physical.get("artifactLocation"))
                    region = _map(physical.get("region", {}))
                    path = _sarif_path(artifact, artifacts, root)
                    add(namespace + raw_rule, path, region.get("startLine", 1), security_levels.get(raw_rule,LEVELS[level]), precisions.get(raw_rule,"unknown"))
    elif engine == "bandit":
        obj = _map(data)
        incomplete += len(_array(obj.get("errors")))
        for item in _array(obj.get("results")):
            item = _map(item)
            severity = item.get("issue_severity")
            confidence = item.get("issue_confidence")
            if severity not in {"LOW","MEDIUM","HIGH","UNDEFINED"} or confidence not in {"LOW","MEDIUM","HIGH","UNDEFINED"}:
                raise ValueError("Invalid Bandit severity/confidence")
            add(item.get("test_id"), item.get("filename"), item.get("line_number"),
                "medium" if severity == "UNDEFINED" else severity.lower(),
                "unknown" if confidence == "UNDEFINED" else confidence.lower())
    elif engine == "ruff":
        for item in _array(data):
            item = _map(item)
            code = item.get("code")
            if code is None or code == "invalid-syntax":
                incomplete += 1
                continue
            # Ruff lint findings do not have a calibrated security severity.
            add(code, item.get("filename"), _map(item.get("location")).get("row"), "medium")
    elif engine == "eslint":
        if isinstance(data, dict):
            data = data.get("results")
        for item in _array(data):
            item = _map(item)
            for msg in _array(item.get("messages")):
                msg = _map(msg)
                if msg.get("fatal") is True or msg.get("ruleId") is None:
                    incomplete += 1
                    continue
                if type(msg.get("severity")) is not int or msg["severity"] not in {1,2}:
                    raise ValueError("Invalid ESLint severity")
                add(msg["ruleId"], item.get("filePath"), msg.get("line"), "high" if msg["severity"] == 2 else "medium")
    elif engine == "clippy":
        completed = 0
        for event in _array(data):
            event = _map(event)
            reason = event.get("reason")
            if reason == "build-finished":
                completed += 1
                if event.get("success") is not True:
                    incomplete += 1
            if reason != "compiler-message":
                continue
            msg = _map(event.get("message"))
            level = msg.get("level")
            if level not in {"error", "warning"}:
                continue
            if level == "error":
                incomplete += 1
            code = _map(msg.get("code") or {}).get("code") or "compiler-diagnostic"
            spans = [_map(span) for span in _array(msg.get("spans"))]
            primary = [span for span in spans if span.get("is_primary") is True]
            if not primary:
                incomplete += 1
            for span in primary:
                add(code, span.get("file_name"), span.get("line_start"), "high" if level == "error" else "medium")
        if completed != 1:
            incomplete += 1
    else:  # Gitleaks JSON: ignore Secret, Match, author and all arbitrary text.
        for item in _array(data):
            item = _map(item)
            add(item.get("RuleID"), item.get("File"), item.get("StartLine"), "high")
    findings.sort(key=lambda x: (x["source"], x["id"], x["path"], x["line"], x["severity"]))
    return {"engine": engine, "complete": incomplete == 0, "reported_errors": incomplete, "findings": findings,
            "observed_results": visits, "unique_results": len(findings), "provenance_verified": False}


def re_namespace(value):
    if not isinstance(value, str):
        raise ValueError("Invalid SARIF driver name")
    # Never copy unrestricted names. Replace whitespace and punctuation, bound length.
    cleaned = "".join(ch.lower() if ch.isascii() and ch.isalnum() else "-" for ch in value)[:30].strip("-")
    return cleaned or "unknown"
