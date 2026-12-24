"""Bounded local scanning. Results never contain source excerpts."""
from __future__ import annotations

import ast
import io
import tokenize
import os
import stat
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .rules import SEVERITIES, RULES, extended_line_rules, extended_python_rules
from .paths import safe_read, read_under, is_link, normalize_path

EXTENSIONS = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "javascript", ".tsx": "javascript", ".rs": "rust", ".cs": "csharp", ".c":"cpp", ".h":"cpp", ".cpp":"cpp", ".cc":"cpp", ".cxx":"cpp", ".hpp":"cpp", ".dart":"dart", ".php":"php", ".rb":"ruby", ".swift":"swift", ".json": "config", ".toml": "config", ".ini": "config", ".yaml": "config", ".yml": "config", ".env": "config", ".go": "go", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".gradle": "config", ".sh": "config", ".ps1": "config", ".xml": "config", ".csproj": "config", ".props": "config", ".targets": "config"}
IGNORED = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "target", "bin", "obj", "dist", "build", "__pycache__", ".pytest_cache", ".mypy_cache", "coverage", ".idea"}


@dataclass(frozen=True)
class Limits:
    max_files: int = 3000
    max_file_bytes: int = 512 * 1024
    max_total_bytes: int = 24 * 1024 * 1024
    max_entries: int = 30000
    max_findings: int = 1500

    def validate(self) -> None:
        ceilings = (10000, 2 * 1024 * 1024, 64 * 1024 * 1024, 100000, 5000)
        for value, ceiling in zip(asdict(self).values(), ceilings):
            if type(value) is not int or not 1 <= value <= ceiling:
                raise ValueError("Invalid scan limit")


def language_for(relative: Path) -> str | None:
    if relative.name.lower() == "dockerfile" or relative.name.lower().startswith("dockerfile."):
        return "dockerfile"
    if relative.name in {"requirements.txt", "Cargo.lock", "Gemfile", "Pipfile", "poetry.lock", "uv.lock", "Pipfile.lock","composer.lock","pubspec.lock","conan.lock","go.mod","go.sum"}:
        return "config"
    if relative.name == ".env" or relative.name.startswith(".env."):
        return "dotenv"
    if relative.name == "AndroidManifest.xml":
        return "android_manifest"
    lang = EXTENSIONS.get(relative.suffix.lower())
    if lang == "config" and relative.parts[:2] == (".github", "workflows") and relative.suffix.lower() in {".yml", ".yaml"}:
        return "workflow"
    return lang


def scan_project(root: Path | str, limits: Limits = Limits(), exclude_dirs: tuple[str, ...] = (), *, selected_paths: tuple[str, ...] | None = None) -> dict[str, Any]:
    limits.validate()
    root = Path(root)
    if not root.is_dir() or is_link(root):
        raise ValueError("Scan root must be a real directory")
    root = root.resolve(strict=True)
    if any(not isinstance(x, str) or not x or "/" in x or "\\" in x or x in {".", ".."} for x in exclude_dirs):
        raise ValueError("Exclusions must be exact directory names")
    identity = root.stat()
    root_identity = (identity.st_dev, identity.st_ino)
    ignored = IGNORED | set(exclude_dirs)
    findings: list[dict[str, Any]] = []
    issue_counts: Counter[str] = Counter()
    languages: Counter[str] = Counter()
    skipped: Counter[str] = Counter()
    entries = attempted = scanned = total_bytes = total_lines = 0
    manifest_count = 0
    observations: list[tuple[Path, tuple[int, int, int, int]]] = []
    partial = False
    seen: set[tuple[str, str, int]] = set()

    def incomplete(reason: str) -> None:
        nonlocal partial
        partial = True
        issue_counts[reason] += 1

    def add(rule_id: str, path: str, line: int) -> None:
        key = (rule_id, path, line)
        if key in seen:
            return
        if len(findings) >= limits.max_findings:
            incomplete("finding_limit")
            return
        seen.add(key)
        findings.append({**asdict(RULES[rule_id]), "path": path, "line": line, "source": "kiwi"})

    def scan_file(path: Path, relative: Path, lang: str) -> None:
        nonlocal attempted, scanned, total_bytes, total_lines, manifest_count
        if attempted >= limits.max_files or total_bytes >= limits.max_total_bytes:
            incomplete("file_or_byte_limit")
            return
        attempted += 1
        try:
            if '\\' in relative.as_posix():
                raise ValueError("Unsupported source name")
            display = normalize_path(relative.as_posix())
            # Check every parent before accessing a leaf; read_under also anchors
            # directory handles on POSIX and checks containment on Windows.
            parent = root
            for part in relative.parts[:-1]:
                parent = parent / part
                if is_link(parent) or not parent.is_dir():
                    raise ValueError("Unsafe source parent")
            before_stat = path.lstat()
            if not stat.S_ISREG(before_stat.st_mode) or is_link(path):
                raise ValueError("Not a regular source")
            observed = (before_stat.st_dev, before_stat.st_ino, before_stat.st_size, before_stat.st_mtime_ns)
            data = read_under(root, relative, min(limits.max_file_bytes, limits.max_total_bytes - total_bytes), root_identity)
            total_bytes += len(data)
            encoding = tokenize.detect_encoding(io.BytesIO(data).readline)[0] if lang == "python" else "utf-8-sig"
            source = data.decode(encoding, errors="strict")
        except (OSError, ValueError, UnicodeError, SyntaxError, LookupError):
            incomplete("source_not_read")
            return
        observations.append((path, observed))
        scanned += 1
        languages[lang] += 1
        total_lines += len(source.splitlines())
        if relative.name in {"requirements.txt","Cargo.lock","package-lock.json","pnpm-lock.yaml","poetry.lock","uv.lock","go.sum","Pipfile.lock","packages.lock.json","pom.xml"}:
            manifest_count += 1
        for rule_id, line in extended_line_rules(source, lang):
            add(rule_id, display, line)
        if lang == "python":
            try:
                tree = ast.parse(source, filename="<source>")
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                incomplete("python_parse_error")
                return
            try:
                for rule_id, line in extended_python_rules(tree):
                    add(rule_id, display, line)
            except (RecursionError, MemoryError):
                incomplete("python_analysis_error")

    if selected_paths is not None:
        if len(selected_paths) > min(1000, limits.max_entries):
            raise ValueError("Too many selected paths")
        if any(not isinstance(name, str) or normalize_path(name) != name or "\\" in name for name in selected_paths):
            raise ValueError("Noncanonical changed path")
        if len(set(selected_paths)) != len(selected_paths):
            raise ValueError("Duplicate changed path")
        for name in sorted(selected_paths):
            entries += 1
            relative = Path(name)
            if any(part in ignored for part in relative.parts[:-1]):
                incomplete("selected_path_excluded")
                continue
            lang = language_for(relative)
            if lang is None:
                skipped["unsupported_file"] += 1
                continue
            scan_file(root / relative, relative, lang)
        if not scanned:
            incomplete("no_supported_selected_sources")
    else:
        # Every directory enumeration is bounded, including non-source files.
        pending = [root]
        while pending and entries < limits.max_entries and attempted < limits.max_files and total_bytes < limits.max_total_bytes:
            directory = pending.pop()
            try:
                if not directory.is_dir() or is_link(directory):
                    incomplete("directory_changed")
                    continue
                with os.scandir(directory) as it:
                    children = []
                    for entry in it:
                        if entries >= limits.max_entries:
                            incomplete("entry_limit")
                            break
                        entries += 1
                        children.append(entry)
            except OSError:
                incomplete("directory_read_error")
                continue
            for entry in sorted(children, key=lambda x: x.name):
                path = Path(entry.path)
                try:
                    if entry.is_symlink() or is_link(path):
                        skipped["symlink"] += 1
                        incomplete("symlink_not_scanned")
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name in ignored:
                            skipped["excluded_directory"] += 1
                        else:
                            pending.append(path)
                        continue
                    relative = path.relative_to(root)
                    lang = language_for(relative)
                    if lang is None:
                        skipped["unsupported_file"] += 1
                        continue
                    if attempted >= limits.max_files or total_bytes >= limits.max_total_bytes:
                        incomplete("file_or_byte_limit")
                        break
                    if not entry.is_file(follow_symlinks=False):
                        attempted += 1
                        incomplete("non_regular_source")
                        continue
                    scan_file(path, relative, lang)
                except OSError:
                    incomplete("entry_error")
        if pending:
            incomplete("scan_budget_exhausted")
        if not scanned:
            incomplete("no_supported_sources")
    # Detect changes visible in file metadata after the read. Not a filesystem snapshot.
    for path, old in observations:
        try:
            current = path.lstat()
            if is_link(path) or old != (current.st_dev,current.st_ino,current.st_size,current.st_mtime_ns):
                incomplete("source_changed_during_scan")
        except OSError:
            incomplete("source_changed_during_scan")
    try:
        current_root = root.stat()
        if is_link(root) or root_identity != (current_root.st_dev,current_root.st_ino):
            incomplete("root_changed_during_scan")
    except OSError:
        incomplete("root_changed_during_scan")
    selection_complete = not partial
    if selected_paths is not None:
        # A selected-file scan can review differences but never prove a full release.
        incomplete("partial_scope")
    findings.sort(key=lambda f: (-SEVERITIES[f["severity"]], f["path"], f["line"], f["id"]))
    return {
        "schema_version": "2", "tool_version": __version__, "complete": not partial,
        "scope": {"scan_mode": "changed" if selected_paths is not None else "full",
                  **({"selection_complete": selection_complete, "selected_paths_count": len(selected_paths)} if selected_paths is not None else {}),
                  "languages": dict(sorted(languages.items())), "files_scanned": scanned,
                  "files_attempted": attempted, "bytes_read": total_bytes, "entries_seen": entries,
                  "lines_scanned": total_lines, "dependency_manifests_seen": manifest_count,
                  "excluded_directory_names": sorted(ignored), "skipped": dict(sorted(skipped.items())),
                  "limits": asdict(limits)},
        "incomplete_reasons": dict(sorted(issue_counts.items())),
        "findings": findings,
    }


def import_sarif(path: Path, limit: int = 4 * 1024 * 1024) -> list[dict[str, Any]]:
    from .adapters import load_external
    report = load_external("sarif", path, None, limit)
    if not report["complete"]:
        raise ValueError("External report incomplete")
    return report["findings"]


def summarize(report: dict[str, Any], threshold: str) -> dict[str, Any]:
    """Compatibility entry point; use the same versioned policy engine."""
    from .policy import apply_policy
    return apply_policy(report, {"fail_on": threshold})
