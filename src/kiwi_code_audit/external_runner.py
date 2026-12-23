"""Opt-in static analyzer probes of bounded copies, only on an isolated runner.

This is not an OS sandbox. The caller must supply a trusted installation directory
outside the project, an isolated credential-free runner, and approved project input.
No project commands, builds, plugins, dependency installers or arbitrary arguments.
"""
from __future__ import annotations
import os
from pathlib import Path
import subprocess
import tempfile
from .adapters import load_external
from .paths import is_link, read_under
from .planner import inventory, plan_from_inventory, LOCAL_ENGINES
from .scanner import language_for, Limits


def incomplete(engine: str, reason: str) -> dict:
    return {"engine":engine, "complete":False, "reported_errors":1, "observed_results":0,
            "unique_results":0, "findings":[], "provenance_verified":False, "runner_error":reason,
            "execution_mode":"bounded_static_snapshot"}


def trusted_tool(directory: Path, root: Path, engine: str) -> Path:
    directory = Path(directory)
    if not directory.is_absolute() or not directory.is_dir() or is_link(directory):
        raise ValueError("Use an explicit trusted executable directory")
    directory = directory.resolve(strict=True)
    if directory.is_relative_to(root):
        raise ValueError("Analyzer installation must be outside the audited project")
    name = engine + (".exe" if os.name == "nt" else "")
    path = directory / name
    if not path.is_file():
        raise FileNotFoundError("Analyzer is not installed")
    resolved = path.resolve(strict=True)
    if resolved.is_relative_to(root):
        raise ValueError("Analyzer resolves inside project")
    if os.name != "nt" and not os.access(resolved, os.X_OK):
        raise ValueError("Analyzer is not executable")
    return path


def prepare_snapshot(root: Path, dest: Path, observed: dict, limits: Limits) -> None:
    if not observed["complete"]:
        raise ValueError("Incomplete inventory")
    if len(observed["sources"]) > limits.max_files:
        raise ValueError("Snapshot exceeds file budget")
    initial = root.stat()
    identity = (initial.st_dev, initial.st_ino)
    total = 0
    for name in observed["sources"]:
        relative = Path(name)
        # Do not activate analyzer ignore/config files in the snapshot.
        if relative.name in {".gitleaksignore", ".gitleaks.toml", ".bandit"}:
            continue
        remaining = limits.max_total_bytes - total
        if remaining <= 0:
            raise ValueError("Snapshot byte limit")
        data = read_under(root, relative, min(limits.max_file_bytes, remaining), identity)
        total += len(data)
        output = dest / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("xb") as file:
            file.write(data)


def command_for(engine: str, executable: Path, snapshot: Path, report_path: Path, tmp: Path) -> list[str]:
    if engine == "ruff":
        return [str(executable), "check", "--isolated", "--no-cache", "--select", "F,E9",
                "--output-format", "json", str(snapshot)]
    if engine == "bandit":
        return [str(executable), "-q", "-r", "-f", "json", str(snapshot)]
    if engine == "gitleaks":
        # Fixed local config extends upstream defaults, never reads repo config.
        config = tmp / "gitleaks.toml"
        config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
        return [str(executable), "dir", "--config", str(config), "--redact=100", "--report-format", "json",
                "--report-path", str(report_path), str(snapshot)]
    raise ValueError("Unsupported static analyzer")


def run_one(engine: str, executable: Path, snapshot: Path, temporary: Path, timeout: int) -> dict:
    report = temporary / (engine + ".json")
    command = command_for(engine, executable, snapshot, report, temporary)
    # Minimize inherited environment. No credentials, proxy or project variables.
    home = temporary / "home"
    home.mkdir(exist_ok=True)
    env = {"HOME": str(home), "USERPROFILE": str(home), "PATH": str(executable.parent) + os.pathsep + os.defpath,
           "TMPDIR": str(temporary), "TEMP": str(temporary), "TMP": str(temporary),
           "PYTHONNOUSERSITE":"1", "NO_COLOR":"1"}
    if os.name == "nt":
        for k in ("SystemRoot", "WINDIR", "COMSPEC"):
            if k in os.environ:
                env[k] = os.environ[k]
    try:
        if engine == "gitleaks":
            process = subprocess.run(command, cwd=snapshot, env=env, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, timeout=timeout, check=False)
        else:
            with report.open("xb") as stream:
                process = subprocess.run(command, cwd=snapshot, env=env, stdout=stream,
                                         stderr=subprocess.DEVNULL, timeout=timeout, check=False)
        if process.returncode not in {0,1}:
            return incomplete(engine,"unexpected_exit")
        result = load_external(engine, report, snapshot)
        result["execution_mode"] = "bounded_static_snapshot"
        # Never infer clean analysis from an absent, malformed or contradictory report.
        if (process.returncode == 1 and not result["findings"]) or (process.returncode == 0 and result["findings"]):
            result["complete"] = False
            result["reported_errors"] += 1
            result["runner_error"] = "report_exit_mismatch"
        return result
    except subprocess.TimeoutExpired:
        return incomplete(engine,"timeout")
    except (OSError, ValueError, TypeError, MemoryError, RecursionError):
        return incomplete(engine,"invalid_or_missing_report")


def run_static(root: Path, tool_dir: Path, *, engines: list[str] | None = None,
               isolated_runner: bool = False, timeout: int = 120,
               limits: Limits = Limits(max_files=1500,max_total_bytes=16*1024*1024)) -> dict:
    if isolated_runner is not True:
        raise ValueError("Explicit isolated-runner acknowledgement required")
    if type(timeout) is not int or not 1 <= timeout <= 180:
        raise ValueError("Invalid timeout")
    limits.validate()
    root = Path(root)
    if not root.is_dir() or is_link(root):
        raise ValueError("Invalid project root")
    root = root.resolve(strict=True)
    observed = inventory(root, min(limits.max_entries,30000))
    plan = plan_from_inventory(observed)
    chosen = plan["auto_static_engines"] if engines is None else engines
    if not isinstance(chosen,list) or not chosen or len(chosen)>3 or any(x not in LOCAL_ENGINES for x in chosen) or len(set(chosen))!=len(chosen):
        raise ValueError("Invalid static engine selection")
    results = []
    # Temporary private copies prevent analyzers from reading repository config or
    # writing into the project. They still require external OS-level isolation.
    with tempfile.TemporaryDirectory(prefix="kiwi-static-") as directory:
        temporary = Path(directory).resolve()
        snapshot = temporary / "snapshot"
        snapshot.mkdir()
        try:
            prepare_snapshot(root, snapshot, observed, limits)
        except (OSError, ValueError, MemoryError):
            results = [incomplete(engine,"snapshot_incomplete") for engine in chosen]
        else:
            for engine in sorted(chosen):
                try:
                    executable = trusted_tool(tool_dir,root,engine)
                    if engine in {"ruff","bandit"} and not any(language_for(Path(p))=="python" for p in observed["sources"]):
                        results.append(incomplete(engine,"no_python_sources"))
                    else:
                        results.append(run_one(engine,executable,snapshot,temporary,timeout))
                except (OSError, ValueError):
                    results.append(incomplete(engine,"trusted_executable_unavailable"))
    complete = all(r["complete"] for r in results)
    return {"schema_version":"static-1","complete":complete,"result":"review" if complete else "incomplete",
            "release_eligible":False,"plan":plan,"reports":results,
            "scope":"Supported source files only; no Git history, repository config, build or dependency execution.",
            "provenance_verified":False}
