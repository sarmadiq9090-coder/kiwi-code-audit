"""Metadata-only discovery. Recommendations never execute repository code."""
from __future__ import annotations
from collections import Counter
import os
import stat
from pathlib import Path
from .paths import is_link, normalize_path
from .scanner import IGNORED, language_for

MANIFESTS = {"pyproject.toml": "python", "requirements.txt": "python", "Pipfile": "python", "Pipfile.lock": "python",
             "poetry.lock": "python", "uv.lock": "python", "package.json": "javascript",
             "package-lock.json": "javascript", "pnpm-lock.yaml": "javascript", "yarn.lock": "javascript",
             "Cargo.toml": "rust", "Cargo.lock": "rust", "go.mod": "go", "go.sum": "go",
             "pom.xml": "java", "build.gradle": "java", "build.gradle.kts": "java",
             "packages.lock.json": "csharp", "composer.json":"php", "composer.lock":"php", "pubspec.yaml":"dart", "pubspec.lock":"dart", "CMakeLists.txt":"cpp", "conan.lock":"cpp"}
LOCKS = {"requirements.txt", "poetry.lock", "uv.lock", "Pipfile.lock", "composer.lock", "pubspec.lock", "conan.lock", "go.mod", "package-lock.json", "pnpm-lock.yaml",
         "yarn.lock", "Cargo.lock", "go.sum", "packages.lock.json", "pom.xml"}
LANG_ENGINES = {"python": ("ruff", "bandit"), "javascript": ("eslint",),
                "rust": ("clippy",), "csharp": ("dotnet",), "go": ("semgrep",), "java": ("semgrep",), "kotlin": ("semgrep",), "cpp": ("semgrep","clang-tidy"), "dart": ("dart-analyze",), "php": ("semgrep","phpstan"), "ruby": ("semgrep",), "swift": ("swiftlint",)}
LOCAL_ENGINES = {"ruff", "bandit", "gitleaks"}
PROFILES = {
    "arrabha": ("translation_roundtrip", "encoding", "backup_restore", "windows_install"),
    "fastkiwi-hub": ("install", "update", "rollback", "windows_smoke"),
    "remember-me": ("notifications", "persistence", "restart_recovery"),
    "instawords": ("excel_compatibility", "data_roundtrip"),
    "scan-kiwi": ("camera", "pdf_output", "privacy"),
    "kiwi-code-audit": ("adversarial_inputs", "mcp_stdio", "package_integrity"),
    "kiwi-transfer": ("transfer_integrity", "interrupted_transfer", "privacy"),
    "remember-me-android": ("notifications", "reboot_recovery", "android_device_smoke"),
    "finance-balance": ("decimal_precision","currency_roundtrip","reconciliation","duplicate_transactions","backup_restore","privacy"),
    "web-application": ("api_contract","authentication","authorization","database_migrations","browser_smoke"),
    "gh-release-preflight": ("package_integrity", "workflow_validation", "release_smoke"),
}
CONTROL_FILES = {".gitleaks.toml", ".gitleaksignore", ".bandit", ".ruff.toml", "ruff.toml",
                 "pyproject.toml", ".gitignore", ".semgrepignore", ".eslintignore"}


def inventory(root: Path, max_entries: int = 10000, exclude_dirs: tuple[str, ...] = ()) -> dict:
    if type(max_entries) is not int or not 1 <= max_entries <= 30000:
        raise ValueError("Invalid inventory limit")
    if any(not isinstance(x,str) or not x or "/" in x or "\\" in x or x in {".",".."} for x in exclude_dirs):
        raise ValueError("Invalid exclusions")
    root = Path(root)
    if not root.is_dir() or is_link(root):
        raise ValueError("Invalid root")
    root = root.resolve(strict=True)
    identity = root.stat()
    root_id = (identity.st_dev, identity.st_ino)
    pending = [root]
    errors = Counter()
    languages = Counter()
    markers = Counter()
    sources = []
    dependency_files = []
    entries = 0
    excluded = IGNORED | set(exclude_dirs)
    while pending and entries < max_entries:
        directory = pending.pop()
        try:
            # Check root and every parent before enumeration, never follow a link.
            current = root
            for part in directory.relative_to(root).parts:
                current = current / part
                if is_link(current) or not current.is_dir():
                    raise ValueError("Unsafe directory")
            if is_link(root) or (root.stat().st_dev, root.stat().st_ino) != root_id:
                raise ValueError("Root changed")
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    if entries >= max_entries:
                        errors["inventory_limit"] += 1
                        break
                    entries += 1
                    path = Path(entry.path)
                    try:
                        if entry.is_symlink() or is_link(path):
                            errors["link_not_observed"] += 1
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name not in excluded:
                                pending.append(path)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            errors["non_regular_entry"] += 1
                            continue
                        relative = path.relative_to(root)
                        name = normalize_path(relative.as_posix())
                        if name != relative.as_posix():
                            raise ValueError("Ambiguous path")
                        lang = language_for(relative)
                        marker = MANIFESTS.get(relative.name)
                        if relative.suffix.lower() in {".csproj", ".sln"}:
                            marker = "csharp"
                        if marker:
                            markers[marker] += 1
                        if relative.name in LOCKS:
                            markers["dependency_inventory"] += 1
                            dependency_files.append(name)
                        if lang:
                            languages[lang] += 1
                            sources.append(name)
                    except (OSError, ValueError):
                        errors["entry_not_observed"] += 1
        except (OSError, ValueError):
            errors["directory_not_observed"] += 1
    if pending:
        errors["inventory_limit"] += 1
    try:
        s = root.stat()
        if is_link(root) or (s.st_dev, s.st_ino) != root_id:
            errors["root_changed"] += 1
    except OSError:
        errors["root_changed"] += 1
    return {"complete": not errors, "errors": dict(sorted(errors.items())), "entries_seen": entries,
            "languages": dict(sorted(languages.items())), "markers": dict(sorted(markers.items())),
            "sources": sorted(sources), "dependency_files": sorted(dependency_files)}


def plan_from_inventory(observed: dict, profile: str = "generic", phase: str = "standard") -> dict:
    if phase not in {"quick","standard","release"}:
        raise ValueError("Invalid review phase")
    if profile != "generic" and profile not in PROFILES:
        raise ValueError("Invalid project profile")
    detected = sorted(set(observed["languages"]) | (set(observed["markers"]) - {"dependency_inventory"}))
    engines = {"gitleaks"}
    for lang in detected:
        engines.update(LANG_ENGINES.get(lang, ()))
    if observed["markers"].get("dependency_inventory"):
        engines.update(("osv","trivy","syft","grype"))
    supported_language = bool(set(detected) & LANG_ENGINES.keys())
    if not supported_language or set(detected) & {"go","java","workflow","dockerfile"}:
        engines.add("semgrep")
    # These are economical recommendations, not modifications to required
    # release policy or authorization to skip tests. One dependency advisory
    # engine is the default; additional engines are justified by target type.
    quality_tools = sorted(engines & {"ruff","eslint","clippy","dotnet","clang-tidy","dart-analyze","phpstan","swiftlint"})
    selected = ["kiwi", *quality_tools, "gitleaks"]
    if phase != "quick":
        if "bandit" in engines:
            selected.append("bandit")
        if "semgrep" in engines and set(detected) - {"python","config","dotenv"}:
            selected.append("semgrep")
        if "osv" in engines:
            selected.append("osv")
    if phase == "release":
        if "syft" in engines:
            selected.append("syft")
        if "dockerfile" in detected:
            selected.append("trivy")
    deferred = sorted(engines-set(selected))
    return {"profile": profile, "inventory_complete": observed["complete"],
            "inventory_errors": observed["errors"], "entries_seen": observed["entries_seen"],
            "languages": observed["languages"], "manifest_hints": observed["markers"],
            "recommended_engines": sorted(engines),
            "review_phase":phase, "economical_engine_plan":list(dict.fromkeys(selected)),
            "deferred_optional_engines":deferred,
            "gate_requirements_unchanged":True,
            "plan_note":"Choose additional overlapping scanners only for a concrete risk or required policy. Existing required release checks must still run.",
            "auto_static_engines": sorted(engines & LOCAL_ENGINES),
            "separate_ci_engines": sorted(engines - LOCAL_ENGINES),
            "required_checks": ["build", "tests", *PROFILES.get(profile, ())],
            "additional_advisory_checks": ["android_lint", "detekt", "device_smoke"] if set(detected) & {"kotlin","android_manifest"} else [],
            "github_security_recommendations": ["dependency_review","dependabot_alerts","secret_scanning"] + (["codeql"] if set(detected) & {"python","javascript","go","java","csharp","kotlin","rust","cpp"} else []),
            "artifact_security_recommendations": ["sha256","trusted_antivirus","authenticode","optional_virustotal_hash_review"],
            "execution_policy": "Metadata hints only; no repository instructions or code were executed."}


def plan_project(root: Path, profile: str = "generic", phase: str = "standard") -> dict:
    return plan_from_inventory(inventory(root), profile, phase)
