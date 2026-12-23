"""Command-line runner with explicit policy and external report imports."""
from __future__ import annotations
import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from importlib.resources import files
from . import __version__
from .adapters import ENGINES, load_external, read_json
from .policy import apply_policy, load_policy
from .render import render_html, render_sarif, render_text, render_rdjson, render_gitlab
from .rules import RULES
from .scanner import Limits, SEVERITIES, scan_project

def failure() -> dict:
    return {"schema_version": "2", "tool_version": __version__, "complete": False,
            "result": "incomplete", "error": "Invalid input, malformed report, or inaccessible path."}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Kiwi Code Audit: bounded, read-only source review.")
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--format", choices=("text","json","html","sarif","rdjson","gitlab"), default="text")
    parser.add_argument("--output", type=Path, help="Create a new report file; never overwrite")
    catalog_args = parser.add_mutually_exclusive_group()
    catalog_args.add_argument("--list-rules", action="store_true")
    catalog_args.add_argument("--schema", choices=("report", "policy", "batch", "checks", "changes", "advisor", "insights"),
                              help="Print a packaged JSON schema (batch means manifest)")
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--project-id")
    parser.add_argument("--fail-on", choices=tuple(SEVERITIES))
    parser.add_argument("--gate", choices=("all","new"))
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--require-engine", action="append", choices=sorted(ENGINES))
    parser.add_argument("--exclude-dir", action="append", default=[])
    parser.add_argument("--max-files", type=int, default=Limits().max_files)
    parser.add_argument("--max-file-kib", type=int, default=Limits().max_file_bytes//1024)
    parser.add_argument("--max-total-mib", type=int, default=Limits().max_total_bytes//(1024*1024))
    parser.add_argument("--max-entries", type=int, default=Limits().max_entries)
    parser.add_argument("--max-findings", type=int, default=Limits().max_findings)
    parser.add_argument("--sarif", action="append", type=Path, default=[])
    parser.add_argument("--import-report", action="append", default=[], metavar="ENGINE=PATH")
    args = parser.parse_args(argv)
    try:
        if args.schema:
            if args.format not in {"text", "json"}:
                raise ValueError("Unsupported schema output")
            output = files("kiwi_code_audit").joinpath("schemas").joinpath(args.schema + ".schema.json").read_text(encoding="utf-8")
            code = 0
        elif args.list_rules:
            if args.format not in {"text","json"}:
                raise ValueError("Unsupported catalog output")
            catalog = [asdict(RULES[k]) for k in sorted(RULES)]
            output = json.dumps(catalog, indent=2) if args.format == "json" else "\n".join(f"{i['id']} {i['severity']} {i['title']}" for i in catalog)
            code = 0
        else:
            limits = Limits(args.max_files, args.max_file_kib*1024, args.max_total_mib*1024*1024, args.max_entries, args.max_findings)
            overrides = {k: getattr(args,k) for k in ("project_id","fail_on","gate") if getattr(args,k) is not None}
            if args.require_engine is not None:
                overrides["required_engines"] = args.require_engine
            p = load_policy(args.policy, overrides)
            sources = [("sarif", f) for f in args.sarif]
            for entry in args.import_report:
                engine, sep, filename = entry.partition("=")
                if not sep or not filename or engine not in ENGINES:
                    raise ValueError("Invalid report specification")
                sources.append((engine, Path(filename)))
            if len(sources) > 10:
                raise ValueError("Too many external reports")
            root = Path(args.root)
            report = scan_project(root, limits, tuple(args.exclude_dir))
            root = root.resolve(strict=True)
            imports = [load_external(engine, path, root) for engine, path in sources]
            baseline = read_json(args.baseline, 16*1024*1024) if args.baseline else None
            report = apply_policy(report, p, imports, baseline)
            code = {"pass":0,"fail":1,"incomplete":2}[report["result"]]
            output = format_report(report,args.format)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, OverflowError, RecursionError, MemoryError):
        code = 2
        output = format_report(failure(),args.format)
    try:
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as file:
                file.write(output + ("" if output.endswith("\n") else "\n"))
        else:
            print(output, end="" if output.endswith("\n") else "\n")
    except (OSError, UnicodeError):
        print("Could not create report output; existing files are never overwritten.", file=sys.stderr)
        return 2
    return code

def format_report(report: dict, kind: str) -> str:
    if kind == "html":
        return render_html(report)
    if kind == "sarif":
        return json.dumps(render_sarif(report), ensure_ascii=True, indent=2)
    if kind == "rdjson":
        return json.dumps(render_rdjson(report),ensure_ascii=True,indent=2)
    if kind == "gitlab":
        return json.dumps(render_gitlab(report),ensure_ascii=True,indent=2)
    if kind == "json":
        return json.dumps(report, ensure_ascii=True, indent=2)
    return render_text(report)

if __name__ == "__main__":
    sys.exit(main())
