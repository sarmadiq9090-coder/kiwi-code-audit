"""Audit multiple explicit projects with independent failure containment."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from . import __version__
from .adapters import read_json
from .paths import resolve_project
from .policy import apply_policy, validate_policy, PROJECT_ID
from .scanner import Limits, scan_project

def audit_manifest(root: Path, manifest: dict) -> dict:
    if not isinstance(manifest, dict) or set(manifest) != {"version", "projects"} or type(manifest["version"]) is not int or manifest["version"] != 1:
        raise ValueError("Invalid batch manifest")
    projects = manifest["projects"]
    if not isinstance(projects, list) or not 1 <= len(projects) <= 10:
        raise ValueError("Manifest requires one to ten projects")
    seen = set()
    reports = []
    for row in projects:
        if not isinstance(row, dict) or set(row) - {"name","path","policy","exclude_dirs"} or not {"name","path"} <= set(row):
            raise ValueError("Invalid project fields")
        name = row["name"]
        if not isinstance(name,str) or not PROJECT_ID.fullmatch(name) or name in seen:
            raise ValueError("Invalid or duplicate project name")
        seen.add(name)
        try:
            policies = row.get("policy", {})
            if not isinstance(policies,dict) or ("project_id" in policies and policies["project_id"] != name):
                raise ValueError("Project policy ID mismatch")
            policy = validate_policy({**policies,"project_id":name})
            excluded = row.get("exclude_dirs",[])
            if not isinstance(excluded,list) or len(excluded)>50:
                raise ValueError("Invalid exclusions")
            path = resolve_project(root,row["path"])
            report = apply_policy(scan_project(path,Limits(max_files=1000,max_total_bytes=8*1024*1024,max_entries=10000,max_findings=250),tuple(excluded)),policy)
        except (ValueError, TypeError, OSError, RecursionError, MemoryError):
            report = {"schema_version":"2","tool_version":__version__,"complete":False,"result":"incomplete","error":"Project unavailable or invalid policy."}
        reports.append({"name":name,"report":report})
    states = [row["report"]["result"] for row in reports]
    result = "incomplete" if "incomplete" in states else ("fail" if "fail" in states else "pass")
    return {"schema_version":"batch-1","tool_version":__version__,"result":result,
            "summary":{state:states.count(state) for state in ("pass","fail","incomplete")},
            "projects":reports}

def main(argv=None):
    parser=argparse.ArgumentParser(description="Audit up to ten projects under an approved root.")
    parser.add_argument("root",type=Path)
    parser.add_argument("manifest",type=Path)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args(argv)
    try:
        if args.root.is_symlink():
            raise ValueError("Root link")
        result=audit_manifest(args.root.absolute(),read_json(args.manifest,256*1024))
    except (ValueError, TypeError, OSError, RecursionError, MemoryError):
        result={"schema_version":"batch-1","tool_version":__version__,"result":"incomplete","error":"Invalid manifest or inaccessible workspace."}
    output=json.dumps(result,ensure_ascii=True,indent=2)+"\n"
    try:
        if args.output:
            with args.output.open("x",encoding="utf-8",newline="\n") as file:
                file.write(output)
        else:
            print(output,end="")
    except OSError:
        print("Could not create batch output.",file=sys.stderr)
        return 2
    return {"pass":0,"fail":1,"incomplete":2}[result["result"]]

if __name__ == "__main__":
    sys.exit(main())
