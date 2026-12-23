"""CI-only probes executing installed analyzers on fixtures generated here.

Never accept a project path or run audited project code. These probes exercise
tool process exit codes *and* the importer; production scanning remains read-only.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from kiwi_code_audit.adapters import load_external


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(root, command, allowed, output=None):
    completed = subprocess.run(command, cwd=root, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=180, check=False)
    require(completed.returncode in allowed,
            f"{Path(command[0]).name}: unexpected exit {completed.returncode}")
    if output is not None:
        output.write_bytes(completed.stdout)
    return completed.returncode


def check(root, report, engine, rule):
    result = load_external(engine, report, root)
    require(result["complete"], f"{engine}: incomplete report")
    require(any(item["id"] == f"external:{engine}:{rule}" for item in result["findings"]),
            f"{engine}: expected diagnostic missing")
    require(not result["provenance_verified"], "Import provenance must not be inferred")
    print(f"{engine}: OK ({result['unique_results']} unique findings)")


def probe(root, engine):
    report = root / "result.json"
    if engine == "ruff":
        (root / "example.py").write_text("import os\n", encoding="utf-8")
        run(root, ["ruff", "check", "--isolated", "--no-cache", "--select", "F401",
                   "--output-format", "json", "example.py"], {1}, report)
        check(root, report, engine, "F401")
    elif engine == "bandit":
        (root / "example.py").write_text("import subprocess\nsubprocess.run('echo demo', shell=True)\n", encoding="utf-8")
        run(root, ["bandit", "-q", "-f", "json", "example.py"], {1}, report)
        check(root, report, engine, "B602")
    elif engine == "semgrep":
        (root / "example.py").write_text("eval('1 + 1')\n", encoding="utf-8")
        (root / "rules.yml").write_text(
            "rules:\n  - id: kiwi-eval\n    languages: [python]\n    message: Synthetic test\n"
            "    severity: ERROR\n    pattern: eval($X)\n", encoding="utf-8")
        run(root, ["semgrep", "scan", "--config", "rules.yml", "--metrics=off",
                   "--disable-version-check", "--no-git-ignore", "--no-rewrite-rule-ids", "--sarif", "--error", "example.py"], {1}, report)
        check(root, report, engine, "kiwi-eval")
    elif engine == "eslint":
        (root / "example.js").write_text("const unused = 42;\n", encoding="utf-8")
        eslint = os.environ.get("KIWI_ESLINT")
        command = ["node", eslint] if eslint else ["eslint"]
        run(root, command + ["--no-config-lookup", "--rule", "no-unused-vars:error",
                            "--format", "json", "example.js"], {1}, report)
        check(root, report, engine, "no-unused-vars")
    elif engine == "gitleaks":
        # A deliberately invented token, with no connection to a real credential.
        (root / "example.txt").write_text("KIWI_TEST_ABCDEFGHIJKLMNOP\n", encoding="utf-8")
        cfg = root / "config.toml"
        cfg.write_text('[[rules]]\nid = "kiwi-synthetic"\ndescription = "Synthetic test"\nregex = "KIWI_TEST_[A-Z0-9]{16}"\n', encoding="utf-8")
        run(root, ["gitleaks", "dir", "--config", str(cfg), "--redact=100",
                   "--report-format", "json", "--report-path", str(report), str(root / "example.txt")], {1})
        check(root, report, engine, "kiwi-synthetic")
    elif engine == "clippy":
        (root / "src").mkdir()
        (root / "Cargo.toml").write_text('[package]\nname = "kiwi_fixture"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
        (root / "src/main.rs").write_text(
            '#![warn(clippy::bool_comparison)]\nfn main() {\n'
            '    let enabled = std::env::args().len() > 1;\n'
            '    if enabled == true { println!("demo"); }\n}\n', encoding="utf-8")
        run(root, ["cargo", "+1.85.1", "clippy", "--offline", "--message-format=json"], {0}, report)
        check(root, report, engine, "clippy::bool_comparison")
    elif engine == "dotnet":
        (root / "Fixture.csproj").write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework>'
            '<ErrorLog>result.json,version=2.1</ErrorLog><TreatWarningsAsErrors>false</TreatWarningsAsErrors>'
            '</PropertyGroup></Project>', encoding="utf-8")
        (root / "NuGet.Config").write_text('<configuration><packageSources><clear /></packageSources></configuration>', encoding="utf-8")
        (root / "Example.cs").write_text('#warning Synthetic kiwi diagnostic\nclass Example {}\n', encoding="utf-8")
        run(root, ["dotnet", "build", "Fixture.csproj", "--nologo"], {0})
        check(root, report, engine, "CS1030")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", choices=("ruff","bandit","semgrep","eslint","gitleaks","clippy","dotnet"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kiwi-probe-") as tmp:
        probe(Path(tmp).resolve(), args.engine)


if __name__ == "__main__":
    main()
