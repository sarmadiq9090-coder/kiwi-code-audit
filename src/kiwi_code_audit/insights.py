"""Bounded, advisory metadata for developers and agents. No target execution."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import tokenize
from collections import Counter, defaultdict, deque
from pathlib import Path, PurePosixPath
from .paths import ReadLimitExceeded, is_link, normalize_path, read_under
from .planner import inventory
from .policy import apply_policy
from .scanner import Limits, scan_project

STRUCTURE_LIMITS = Limits(max_files=3000, max_total_bytes=24*1024*1024, max_entries=30000)
PAGE_LIMITS = Limits()
STRUCTURE_EDGE_LIMIT = 20000


def envelope(kind: str, errors: Counter) -> dict:
    return {"schema_version": "1", "kind": kind, "complete": not errors,
            "incomplete_reasons": dict(sorted(errors.items())), "release_eligible": False}


def project_inventory(root: Path, max_entries: int = 10000):
    root = Path(root)
    if is_link(root) or not root.is_dir():
        raise ValueError("Invalid project root")
    root = root.resolve(strict=True)
    info = root.stat()
    observed = inventory(root, max_entries=max_entries)
    return root, (info.st_dev, info.st_ino), observed, Counter(observed["errors"])


def canonical_paths(paths: list[str], limit: int = 200) -> list[str]:
    if not paths or len(paths) > limit or any(normalize_path(p) != p for p in paths) or len(set(paths)) != len(paths):
        raise ValueError("Invalid path selection")
    return sorted(paths)


def module_key(path: str, root_package: str = "") -> str:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if not root_package and parts[0] == "src" and len(parts) > 1:
        parts.pop(0)
    if parts[-1] == "__init__":
        parts.pop()
    if root_package:
        parts.insert(0,root_package)
    return ".".join(parts) if all(p.isidentifier() for p in parts) else ""


def cyclic_components(nodes, edges):
    """Iterative Kosaraju, deterministic; no recursion on repository depth."""
    outgoing, incoming = defaultdict(set), defaultdict(set)
    for a,b in edges:
        outgoing[a].add(b)
        incoming[b].add(a)
    seen, order = set(), []
    for start in sorted(nodes):
        stack = [(start, False)]
        while stack:
            node, done = stack.pop()
            if done:
                order.append(node)
            elif node not in seen:
                seen.add(node)
                stack.append((node, True))
                stack.extend((child, False) for child in sorted(outgoing[node], reverse=True) if child not in seen)
    seen.clear()
    components = []
    for start in reversed(order):
        if start in seen:
            continue
        group, queue = [], [start]
        seen.add(start)
        while queue:
            node = queue.pop()
            group.append(node)
            for parent in sorted(incoming[node]):
                if parent not in seen:
                    seen.add(parent)
                    queue.append(parent)
        if len(group) > 1 or (start,start) in edges:
            components.append(sorted(group))
    return sorted(components)


def structure(root: Path, limits: Limits = STRUCTURE_LIMITS, edge_limit: int = STRUCTURE_EDGE_LIMIT) -> dict:
    limits.validate()
    if type(edge_limit) is not int or not 1 <= edge_limit <= 20000:
        raise ValueError("Invalid structure edge limit")
    if limits.max_entries > 30000:
        raise ValueError("Invalid structure inventory limit")
    root, identity, observed, errors = project_inventory(root, limits.max_entries)
    all_paths = [p for p in observed["sources"] if p.endswith(".py")]
    paths = all_paths[:limits.max_files]
    if not paths:
        errors["no_python_files"] += 1
    if len(all_paths) > len(paths):
        errors["file_limit"] += 1
    root_package = root.name if "__init__.py" in paths and root.name.isidentifier() else ""
    modules = defaultdict(list)
    for path in paths:
        key = module_key(path,root_package)
        if key:
            modules[key].append(path)
    if any(len(v) > 1 for v in modules.values()):
        errors["ambiguous_module"] += 1
    edges, parsed, metrics = set(), [], []
    total, external, dynamic = 0, 0, 0
    for index, path in enumerate(paths):
        remaining = limits.max_total_bytes - total
        if remaining <= 0:
            errors["byte_limit"] += len(paths) - index
            break
        try:
            data = read_under(root,Path(path),min(remaining,limits.max_file_bytes),identity)
        except ReadLimitExceeded:
            if remaining < limits.max_file_bytes:
                errors["byte_limit"] += len(paths) - index
                break
            errors["file_byte_limit"] += 1
            continue
        except (OSError, ValueError):
            errors["python_read_error"] += 1
            continue
        total += len(data)
        try:
            encoding,_ = tokenize.detect_encoding(io.BytesIO(data).readline)
            tree = ast.parse(data.decode(encoding))
        except (ValueError, SyntaxError, UnicodeError, LookupError, RecursionError, MemoryError):
            errors["python_unparsed"] += 1
            continue
        parsed.append(path)
        key = module_key(path,root_package)
        package = key.split(".") if PurePosixPath(path).name == "__init__.py" else key.split(".")[:-1]
        counts = Counter()
        for node in ast.walk(tree):
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                counts["functions"] += 1
            elif isinstance(node,ast.ClassDef):
                counts["classes"] += 1
            elif isinstance(node,(ast.If,ast.For,ast.AsyncFor,ast.While,ast.Try,ast.IfExp,ast.Match)):
                counts["branch_nodes"] += 1
            candidates = []
            if isinstance(node,ast.Import):
                candidates = [a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom):
                if node.level and (not package or node.level > len(package)):
                    external += 1
                    continue
                prefix = ".".join(package[:len(package)-node.level+1]) if node.level else ""
                base = ".".join(x for x in (prefix,node.module) if x)
                candidates = [base] + [base+"."+a.name for a in node.names if base and a.name != "*"]
            elif isinstance(node,ast.Call) and (
                isinstance(node.func,ast.Name) and node.func.id == "__import__" or
                isinstance(node.func,ast.Attribute) and node.func.attr == "import_module"):
                dynamic += 1
            if not candidates:
                continue
            matched = False
            for candidate in candidates:
                # Importing a child also initializes its known parent packages.
                parts = candidate.split(".")
                for i in range(1,len(parts)+1):
                    targets = modules.get(".".join(parts[:i]), ())
                    if len(targets) == 1:
                        matched = True
                        target = targets[0]
                        if target != path:
                            if len(edges) < edge_limit:
                                edges.add((path,target))
                            elif (path,target) not in edges:
                                errors["edge_limit"] = 1
            external += not matched
        metrics.append({"path":path,"functions":counts["functions"],"classes":counts["classes"],
                        "branch_nodes":counts["branch_nodes"]})
    try:
        info = root.stat()
        if is_link(root) or (info.st_dev,info.st_ino) != identity:
            errors["root_changed"] += 1
    except OSError:
        errors["root_changed"] += 1
    return {**envelope("python_structure",errors),"scope":"static Python imports only; no runtime resolution",
            "languages":observed["languages"],"files":parsed,"metrics":metrics,
            "edges":[{"from":a,"to":b} for a,b in sorted(edges)],
            "cycles":cyclic_components(paths,edges),"unresolved_import_statements":external,
            "dynamic_import_candidates":dynamic}


def impact(root: Path, changed: list[str], limits: Limits = STRUCTURE_LIMITS, edge_limit: int = STRUCTURE_EDGE_LIMIT) -> dict:
    changed = canonical_paths(changed)
    graph = structure(root, limits, edge_limit)
    errors = Counter(graph["incomplete_reasons"])
    known = set(graph["files"])
    if any(p not in known for p in changed):
        errors["unknown_or_non_python_change"] += 1
    reverse = defaultdict(set)
    for edge in graph["edges"]:
        reverse[edge["to"]].add(edge["from"])
    seen, pending = set(changed), deque(changed)
    while pending:
        for item in sorted(reverse[pending.popleft()]):
            if item not in seen:
                seen.add(item)
                pending.append(item)
    return {**envelope("python_impact",errors),"changed":changed,"impacted":sorted(seen-set(changed)),
            "scope":"static Python reverse imports only; do not use to skip required tests",
            "dynamic_import_candidates":graph["dynamic_import_candidates"],
            "unresolved_import_statements":graph["unresolved_import_statements"]}


def findings_page(root: Path, offset: int = 0, limit: int = 25,
                  max_bytes: int = 16000, expected_snapshot: str | None = None,
                  severity: str | None = None) -> dict:
    if (type(offset) is not int or not 0 <= offset <= PAGE_LIMITS.max_findings or type(limit) is not int or not 1 <= limit <= 100
        or type(max_bytes) is not int or not 1024 <= max_bytes <= 64000 or severity not in {None,"critical","high","medium","low","info"}
        or (offset and not expected_snapshot)):
        raise ValueError("Invalid page arguments")
    report = apply_policy(scan_project(root,PAGE_LIMITS),{})
    # Only fixed rule metadata and identifier facts, never file contents.
    items = [{k:f[k] for k in ("id","source","severity","confidence","path","line","fingerprint","suppressed")}
             for f in report["findings"] if severity is None or f["severity"] == severity]
    rank = {"critical":0,"high":1,"medium":2,"low":3,"info":4}
    items.sort(key=lambda f:(rank.get(f["severity"],5),f["path"],f["line"],f["id"]))
    digest = hashlib.sha256(json.dumps([severity,report["complete"],items],sort_keys=True,ensure_ascii=True).encode()).hexdigest()
    errors = Counter({"scan_incomplete":1}) if not report["complete"] else Counter()
    if expected_snapshot is not None and expected_snapshot != digest:
        return {**envelope("findings_page",Counter({"snapshot_changed":1})),"snapshot":digest,"items":[],"next_offset":None}
    if offset > len(items):
        raise ValueError("Offset beyond snapshot")
    result = {**envelope("findings_page",errors),"snapshot":digest,"total":len(items),
              "offset":offset,"items":[],"next_offset":None,"severity":severity}
    for item in items[offset:offset+limit]:
        result["items"].append(item)
        result["next_offset"] = offset+len(result["items"]) if offset+len(result["items"]) < len(items) else None
        if len(json.dumps(result,ensure_ascii=True).encode()) + 1 > max_bytes:
            result["items"].pop()
            result["next_offset"] = offset+len(result["items"])
            break
    if not result["items"] and offset < len(items):
        result.update(envelope("findings_page",Counter({"page_byte_limit":1})))
        result["next_offset"] = None
    return result


def relocation_review(previous: dict, current: dict) -> dict:
    """Heuristic line moves only; exact comparison is unchanged."""
    from .policy import compare, validate_snapshot
    delta = compare(previous,current)
    before, after = validate_snapshot(previous),validate_snapshot(current)
    def group(ids, table):
        groups = defaultdict(list)
        for identity in ids:
            row = table[identity]
            groups[(row["source"],row["id"],row["path"])].append(identity)
        return groups
    olds,news = group(delta["resolved"],before),group(delta["new"],after)
    hints = [{"before":old[0],"after":news[key][0]} for key,old in sorted(olds.items())
             if len(old)==1 and len(news.get(key,()))==1]
    return {**envelope("relocation_review",Counter()),"exact_comparison":delta,
            "possible_line_moves":hints,"guardrail":"Hints are not identity, suppression, or release decisions."}


def doctor() -> dict:
    import importlib.util
    import shutil
    import sys
    from . import __version__
    tools = ("ruff","bandit","gitleaks","semgrep","osv-scanner","git","dotnet","cargo","node")
    return {**envelope("doctor",Counter()),"version":__version__,
            "python_version":".".join(map(str,sys.version_info[:3])),
            "mcp_available":importlib.util.find_spec("mcp") is not None,
            "cargo_lock_parser_available":sys.version_info >= (3,11),
            "commands_available":{name:shutil.which(name) is not None for name in tools},
            "scope":"Availability only; no commands run or versions authenticated."}

def bounded_agent_result(result: dict, max_bytes: int = 64000) -> dict:
    if len(json.dumps(result,ensure_ascii=True).encode()) <= max_bytes:
        return result
    return {**envelope(result["kind"],Counter({"agent_response_limit":1})),
            "detail":"Use the local CLI for the full bounded artifact."}
