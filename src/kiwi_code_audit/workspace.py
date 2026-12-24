"""Multi-project planning, focused AI review, and fail-closed local release gates."""
from __future__ import annotations
import argparse
import html
import json
import re
import sys
from pathlib import Path
from . import __version__
from .adapters import ENGINES, load_external, read_json
from .advisor import compact_review
from .batch import audit_manifest
from .external_runner import run_static
from .planner import PROFILES, plan_project
from .policy import apply_policy, load_policy, mark_incomplete
from .scanner import Limits, SEVERITIES, scan_project

SHA = re.compile(r"^[0-9a-f]{40}$")
CHECK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
STATUSES = {"success", "failure", "queued", "in_progress", "cancelled", "skipped", "timed_out", "neutral"}


def review_project(root: Path, *, changed_paths: list[str] | None = None,
                   max_groups: int = 15, max_locations: int = 3,
                   limits: Limits = Limits()) -> dict:
    if changed_paths is not None and (not isinstance(changed_paths,list) or len(changed_paths)>1000):
        raise ValueError("Invalid changed files")
    report = apply_policy(scan_project(root, limits, selected_paths=None if changed_paths is None else tuple(changed_paths)),
                          {"fail_on":"high"})
    selection_complete = (report["scope"].get("selection_complete",False) if changed_paths is not None else report["complete"])
    return {"schema_version":"review-1","tool_version":__version__,
            "result":"review" if selection_complete else "incomplete","release_eligible":False,
            "coverage":{"scan_mode":report["scope"]["scan_mode"],"files_scanned":report["scope"]["files_scanned"],
                        "files_attempted":report["scope"]["files_attempted"],"bytes_read":report["scope"]["bytes_read"],
                        "skipped":report["scope"]["skipped"],"incomplete_reasons":report["incomplete_reasons"]},
            "advisor":compact_review(report,max_groups,max_locations)}


def validate_check_evidence(evidence: dict, commit: str, required: list[str]) -> dict:
    if not isinstance(commit,str) or not SHA.fullmatch(commit):
        raise ValueError("Expected full commit SHA")
    if not isinstance(evidence,dict) or set(evidence)!={"version","commit","checks"} or type(evidence["version"]) is not int or evidence["version"]!=1 or evidence["commit"]!=commit:
        raise ValueError("Invalid or mismatched check evidence")
    checks = evidence["checks"]
    if not isinstance(checks,list) or len(checks)>200:
        raise ValueError("Invalid check list")
    observed = {}
    for row in checks:
        if not isinstance(row,dict) or set(row)!={"name","status"}:
            raise ValueError("Invalid check entry")
        name,status = row["name"],row["status"]
        if not isinstance(name,str) or not CHECK.fullmatch(name) or name in observed or not isinstance(status,str) or status not in STATUSES:
            raise ValueError("Invalid check name or state")
        observed[name]=status
    missing = sorted(set(required)-set(observed))
    non_success = [{"name":n,"status":s} for n,s in sorted(observed.items()) if s!="success"]
    terminal_failure = any(x["status"] in {"failure","cancelled","timed_out"} for x in non_success)
    result = "fail" if terminal_failure else ("incomplete" if missing or non_success else "pass")
    # Evidence is supplied by the operator. Its authenticity and source revision
    # cannot be established by an offline checker.
    return {"commit":commit, "required":sorted(required), "missing":missing,
            "non_success":non_success, "observed_count":len(observed), "result":result,
            "provenance_verified":False}


def release_gate(root: Path, profile: str, commit: str, evidence: dict,
                 imports: list[tuple[str,Path]], policy_path: Path | None = None,
                 additional_checks: tuple[str,...] = ()) -> dict:
    if any(not isinstance(x,str) or not CHECK.fullmatch(x) for x in additional_checks) or len(additional_checks)>40:
        raise ValueError("Invalid required check")
    plan = plan_project(root, profile)
    policy = load_policy(policy_path,{})
    if policy["gate"]!="all" or policy["max_findings_at_or_above"] != 0 or SEVERITIES[policy["fail_on"]]>SEVERITIES["high"]:
        raise ValueError("Release gate requires all findings and zero budget at high or stricter threshold")
    policy["required_engines"] = sorted(set(policy["required_engines"]) | set(plan["recommended_engines"]))
    if len(imports)>10 or len({e for e,_ in imports})!=len(imports):
        raise ValueError("Duplicate or too many external reports")
    root = Path(root)
    raw = scan_project(root)
    if not plan["inventory_complete"]:
        mark_incomplete(raw,"inventory_incomplete")
    imported = [load_external(engine,path,root.resolve(strict=True)) for engine,path in imports]
    report = apply_policy(raw,policy,imported)
    checks = validate_check_evidence(evidence,commit,sorted(set(plan["required_checks"])|set(additional_checks)))
    states = {report["result"],checks["result"]}
    result = "incomplete" if "incomplete" in states else ("fail" if "fail" in states else "pass")
    return {"schema_version":"release-gate-1","tool_version":__version__,"result":result,
            "local_gate_passed":result=="pass","published":False,"provenance_verified":False,
            "plan":plan,"checks":checks,"audit":report,
            "limitations":"Requires full source scan and declared check evidence. Imported artifacts and commit provenance are not authenticated. No release action is performed."}


def dashboard(root: Path, manifest: dict) -> dict:
    batch = audit_manifest(root,manifest)
    projects = []
    for row in batch["projects"]:
        report = row["report"]
        projects.append({"name":row["name"],"result":report["result"],"complete":report["complete"],
                         "files_scanned":report.get("scope",{}).get("files_scanned",0),
                         "summary":report.get("summary",{}),"gate_findings":report.get("gate_findings",0),
                         "missing_engines":report.get("missing_engines",[]),
                         "advisor":compact_review(report,3,1)})
    return {"schema_version":"dashboard-1","tool_version":__version__,"result":batch["result"],
            "summary":batch["summary"],"projects":projects,"release_decision":False}


def dashboard_html(report: dict) -> str:
    esc = lambda x: html.escape(str(x),quote=True)
    rows = []
    for row in report.get("projects",[]):
        summary = row["summary"]
        rows.append(f'<tr><th scope="row">{esc(row["name"])}</th><td class="{esc(row["result"])}">{esc(row["result"])}</td>'
                    f'<td>{row["files_scanned"]}</td><td>{summary.get("critical",0)}</td><td>{summary.get("high",0)}</td>'
                    f'<td>{summary.get("medium",0)}</td><td>{summary.get("low",0)}</td><td>{row["gate_findings"]}</td>'
                    f'<td>{esc(", ".join(row["missing_engines"]) or "None required/missing")}</td></tr>')
    summary = report.get("summary",{})
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>FastKiwi quality dashboard</title><style>
:root{{color-scheme:light dark;--bg:#f1f5f3;--panel:#fff;--ink:#142620;--line:#d8e3dc;--success:#087c48;--fail:#a32435;--warn:#966010}}
@media(prefers-color-scheme:dark){{:root{{--bg:#101816;--panel:#192722;--ink:#f0f7f3;--line:#31453b;--success:#70dd9a;--fail:#ff969b;--warn:#ffcc7a}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,sans-serif}}main{{margin:auto;max-width:1160px;padding:24px 16px}}h1{{font-size:clamp(23px,4vw,36px);margin:0}}.summary{{display:grid;grid-template-columns:repeat(auto-fit,minmax(100px,1fr));gap:12px;margin:20px 0}}.metric{{border:1px solid var(--line);border-radius:12px;background:var(--panel);padding:16px}}.metric strong{{display:block;font-size:30px}}.table{{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:12px}}table{{border-collapse:collapse;width:100%;min-width:650px}}th,td{{padding:12px;text-align:left;border-bottom:1px solid var(--line)}}.pass{{color:var(--success)}}.fail{{color:var(--fail)}}.incomplete{{color:var(--warn)}}.note{{max-width:78ch}}caption{{text-align:left;padding:12px;font-weight:700}}
</style></head><body><main><header><h1>FastKiwi project quality</h1><p>Kiwi Code Audit {esc(__version__)} · Local observations only</p></header>
<section class="summary" aria-label="Project results"><div class="metric">Pass<strong>{summary.get("pass",0)}</strong></div><div class="metric">Fail<strong>{summary.get("fail",0)}</strong></div><div class="metric">Incomplete<strong>{summary.get("incomplete",0)}</strong></div></section>
<div class="table" tabindex="0"><table><caption>Projects</caption><thead><tr><th scope="col">Project</th><th scope="col">Result</th><th scope="col">Files</th><th scope="col">Critical</th><th scope="col">High</th><th scope="col">Medium</th><th scope="col">Low</th><th scope="col">Gate findings</th><th scope="col">Missing engines</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<p class="note">A pass reflects configured local policy, not security certification or release authorization. Required external results must be checked separately.</p></main></body></html>"""


def parse_imports(values: list[str]) -> list[tuple[str,Path]]:
    out = []
    for value in values:
        engine,sep,path = value.partition("=")
        if not sep or engine not in ENGINES or not path:
            raise ValueError("Invalid import")
        out.append((engine,Path(path)))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=__version__)
    sub = parser.add_subparsers(dest="command",required=True)
    for name in ("plan","review","changes","dashboard","release","run-static"):
        p = sub.add_parser(name)
        p.add_argument("root",type=Path)
        p.add_argument("--output",type=Path)
        if name in {"plan","release"}:
            p.add_argument("--profile",choices=["generic",*PROFILES],default="generic")
        if name=="plan":
            p.add_argument("--phase",choices=("quick","standard","release"),default="standard")
        if name in {"review","changes"}:
            p.add_argument("--max-groups",type=int,default=15)
            p.add_argument("--max-locations",type=int,default=3)
        if name=="changes":
            p.add_argument("--paths",type=Path,required=True,help="JSON file of existing changed paths")
        if name=="dashboard":
            p.add_argument("--manifest",type=Path,required=True)
            p.add_argument("--format",choices=["json","html"],default="json")
        if name=="release":
            p.add_argument("--commit",required=True)
            p.add_argument("--checks",type=Path,required=True)
            p.add_argument("--require-check",action="append",default=[])
            p.add_argument("--import-report",action="append",default=[])
            p.add_argument("--policy",type=Path)
        if name=="run-static":
            p.add_argument("--tool-dir",type=Path,required=True)
            p.add_argument("--isolated-runner",action="store_true",help="Acknowledge a trusted, externally isolated credential-free runner")
            p.add_argument("--engine",action="append",choices=["ruff","bandit","gitleaks"])
    args = parser.parse_args(argv)
    try:
        if args.command=="plan":
            plan = plan_project(args.root,args.profile,args.phase)
            result = {"schema_version":"plan-1","tool_version":__version__,"result":"review" if plan["inventory_complete"] else "incomplete","plan":plan}
        elif args.command in {"review","changes"}:
            paths = None
            if args.command=="changes":
                selection = read_json(args.paths,256*1024)
                if not isinstance(selection,dict) or set(selection)!={"version","paths"} or type(selection["version"]) is not int or selection["version"]!=1 or not isinstance(selection["paths"],list):
                    raise ValueError("Invalid change manifest")
                paths = selection["paths"]
            result = review_project(args.root,changed_paths=paths,max_groups=args.max_groups,max_locations=args.max_locations)
        elif args.command=="dashboard":
            result = dashboard(args.root.absolute(),read_json(args.manifest,256*1024))
        elif args.command=="release":
            result = release_gate(args.root,args.profile,args.commit,read_json(args.checks,256*1024),
                                  parse_imports(args.import_report),args.policy,tuple(args.require_check))
        else:
            result = run_static(args.root,args.tool_dir,engines=args.engine,isolated_runner=args.isolated_runner)
    except (OSError,ValueError,TypeError,AttributeError,KeyError,RecursionError,MemoryError):
        result = {"schema_version":"workspace-error-1","tool_version":__version__,"result":"incomplete","error":"Invalid input or unavailable project, report or analyzer."}
    text = dashboard_html(result) if args.command=="dashboard" and args.format=="html" else json.dumps(result,ensure_ascii=True,indent=2)
    try:
        if args.output:
            with args.output.open("x",encoding="utf-8",newline="\n") as f:
                f.write(text+"\n")
        else:
            print(text)
    except (OSError,UnicodeError):
        print("Could not create output; existing files are not overwritten.",file=sys.stderr)
        return 2
    return {"review":0,"pass":0,"fail":1,"incomplete":2}[result["result"]]


if __name__ == "__main__":
    sys.exit(main())
