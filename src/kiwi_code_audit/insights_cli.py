"""Command-line interface for advisory insights (never release authorization)."""
from __future__ import annotations
import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from .adapters import read_json
from .evidence import dependencies, quality, cyclonedx, dependency_changes
from .supply_chain import review_advisories, review_licenses
from .executable import exe_preflight
from .antivirus import scan_artifact
from .release_evidence import release_manifest, verify_release
from .scanner_evidence import scanner_vulnerabilities, component_inventory
from .security import artifact_hash, github_alerts, osv_online, virustotal_lookup, virustotal_report, watch_osv
from .rule_pack import review_rule_pack
from .update_history import refresh_osv
from .insights import STRUCTURE_LIMITS, STRUCTURE_EDGE_LIMIT, doctor, envelope, findings_page, impact, relocation_review, structure, verify_candidate, project_health
from .scanner import Limits


def structure_options(command):
    command.add_argument("--max-files", type=int, default=STRUCTURE_LIMITS.max_files)
    command.add_argument("--max-file-kib", type=int, default=STRUCTURE_LIMITS.max_file_bytes // 1024)
    command.add_argument("--max-total-mib", type=int, default=STRUCTURE_LIMITS.max_total_bytes // (1024*1024))
    command.add_argument("--max-entries", type=int, default=STRUCTURE_LIMITS.max_entries)
    command.add_argument("--max-edges", type=int, default=STRUCTURE_EDGE_LIMIT)


def structure_limits(args):
    return Limits(max_files=args.max_files, max_file_bytes=args.max_file_kib*1024,
                  max_total_bytes=args.max_total_mib*1024*1024, max_entries=args.max_entries)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,help="Create a new artifact only")
    parser.add_argument("--format",choices=("json","html"),default="json")
    commands = parser.add_subparsers(dest="command",required=True)
    for name in ("structure","dependencies","sbom"):
        command = commands.add_parser(name)
        command.add_argument("root",type=Path,nargs="?",default=Path("."))
        if name == "structure":
            structure_options(command)
    command = commands.add_parser("advisories")
    command.add_argument("root",type=Path)
    command.add_argument("--osv",type=Path,action="append",required=True)
    command = commands.add_parser("licenses")
    command.add_argument("root",type=Path)
    command.add_argument("--allow",action="append",required=True)
    command = commands.add_parser("osv-online")
    command.add_argument("root",type=Path)
    command.add_argument("--allow-network",action="store_true",help="Authorize transmission of declared package names and versions to OSV")
    command = commands.add_parser("osv-watch")
    command.add_argument("root",type=Path)
    command.add_argument("--previous",type=Path)
    command.add_argument("--allow-network",action="store_true")
    command = commands.add_parser("osv-refresh",help="Append a scheduled OSV watch report to a trusted history directory")
    command.add_argument("root",type=Path)
    command.add_argument("--history-dir",type=Path,required=True)
    command.add_argument("--allow-network",action="store_true")
    command = commands.add_parser("rule-pack")
    command.add_argument("root",type=Path)
    command.add_argument("--pack",type=Path,required=True)
    command.add_argument("--sha256",required=True)
    command = commands.add_parser("artifact-hash")
    command.add_argument("file",type=Path)
    command = commands.add_parser("vt-report")
    command.add_argument("file",type=Path)
    command.add_argument("--sha256",required=True)
    command = commands.add_parser("vt-lookup")
    command.add_argument("--sha256",required=True)
    command.add_argument("--allow-network",action="store_true")
    command.add_argument("--confirm-permitted-use",action="store_true",help="Confirm your VirusTotal API terms permit this use")
    command = commands.add_parser("exe-preflight")
    command.add_argument("file",type=Path)
    reputation = command.add_mutually_exclusive_group()
    reputation.add_argument("--vt-report",type=Path)
    reputation.add_argument("--vt-lookup",action="store_true")
    command.add_argument("--allow-network",action="store_true")
    command.add_argument("--confirm-permitted-use",action="store_true")
    command.add_argument("--max-age-days",type=int,default=30)
    command.add_argument("--clamav-dir",type=Path)
    command.add_argument("--isolated-runner",action="store_true")
    command = commands.add_parser("scan-artifact")
    command.add_argument("file",type=Path)
    command.add_argument("--clamav-dir",type=Path,required=True)
    command.add_argument("--isolated-runner",action="store_true")
    command.add_argument("--timeout",type=int,default=120)
    command = commands.add_parser("release-manifest")
    command.add_argument("root",type=Path)
    command = commands.add_parser("verify-release")
    command.add_argument("root",type=Path)
    command.add_argument("--manifest",type=Path,required=True)
    command.add_argument("--evidence",type=Path,action="append",default=[])
    command.add_argument("--require-reputation",action="store_true")
    command.add_argument("--expected-signer-sha256")
    command = commands.add_parser("dependency-changes")
    command.add_argument("before",type=Path)
    command.add_argument("after",type=Path)
    command = commands.add_parser("project-health")
    command.add_argument("root",type=Path)
    command.add_argument("--profile",default="generic")
    command = commands.add_parser("scanner-report")
    command.add_argument("engine",choices=("grype","trivy"))
    command.add_argument("file",type=Path)
    command = commands.add_parser("sbom-import")
    command.add_argument("file",type=Path)
    command = commands.add_parser("github-alerts")
    command.add_argument("--input",type=Path,action="append",required=True)
    command.add_argument("--ref",required=True)
    command.add_argument("--commit",required=True)
    command = commands.add_parser("impact")
    command.add_argument("root",type=Path)
    command.add_argument("paths",nargs="+")
    structure_options(command)
    command = commands.add_parser("page")
    command.add_argument("root",type=Path,nargs="?",default=Path("."))
    command.add_argument("--offset",type=int,default=0)
    command.add_argument("--limit",type=int,default=25)
    command.add_argument("--max-bytes",type=int,default=16000)
    command.add_argument("--snapshot")
    command.add_argument("--severity",choices=("critical","high","medium","low","info"))
    command = commands.add_parser("quality")
    command.add_argument("--junit",type=Path)
    command.add_argument("--coverage",type=Path)
    command.add_argument("--coverage-format",choices=("cobertura","lcov"),default="cobertura")
    command.add_argument("--minimum",type=float)
    command = commands.add_parser("verify-candidate")
    command.add_argument("before",type=Path)
    command.add_argument("after",type=Path)
    command.add_argument("--project-id",required=True)
    command = commands.add_parser("compare")
    command.add_argument("previous",type=Path)
    command.add_argument("current",type=Path)
    commands.add_parser("doctor")
    args = parser.parse_args(argv)
    bom = None
    try:
        if args.command == "structure":
            result = structure(args.root,structure_limits(args),args.max_edges)
        elif args.command in ("dependencies","sbom"):
            result = dependencies(args.root)
            if args.command == "sbom" and result["complete"]:
                bom = cyclonedx(result)
            else:
                bom = None
        elif args.command == "advisories":
            result = review_advisories(args.root,args.osv)
        elif args.command == "licenses":
            result = review_licenses(args.root,args.allow)
        elif args.command == "osv-online":
            result = osv_online(args.root,args.allow_network)
        elif args.command == "osv-watch":
            result = watch_osv(args.root,args.previous,args.allow_network)
        elif args.command == "osv-refresh":
            result = refresh_osv(args.root,args.history_dir,args.allow_network)
        elif args.command == "rule-pack":
            result = review_rule_pack(args.root,args.pack,args.sha256)
        elif args.command == "artifact-hash":
            result = artifact_hash(args.file)
        elif args.command == "vt-report":
            result = virustotal_report(args.file,args.sha256)
        elif args.command == "vt-lookup":
            result = virustotal_lookup(args.sha256,args.allow_network,args.confirm_permitted_use)
        elif args.command == "exe-preflight":
            result = exe_preflight(args.file,args.vt_report,args.max_age_days,lookup=args.vt_lookup,allow_network=args.allow_network,confirm_permitted_use=args.confirm_permitted_use,clamav_dir=args.clamav_dir,isolated_runner=args.isolated_runner)
        elif args.command == "scan-artifact":
            result = scan_artifact(args.file,args.clamav_dir,isolated_runner=args.isolated_runner,timeout=args.timeout)
        elif args.command == "release-manifest":
            result = release_manifest(args.root)
        elif args.command == "verify-release":
            result = verify_release(args.root,args.manifest,args.evidence,args.require_reputation,args.expected_signer_sha256)
        elif args.command == "dependency-changes":
            result = dependency_changes(args.before,args.after)
        elif args.command == "project-health":
            result = project_health(args.root,args.profile)
        elif args.command == "scanner-report":
            result = scanner_vulnerabilities(args.engine,args.file)
        elif args.command == "sbom-import":
            result = component_inventory(args.file)
        elif args.command == "github-alerts":
            result = github_alerts(args.input,args.ref,args.commit)
        elif args.command == "impact":
            result = impact(args.root,args.paths,structure_limits(args),args.max_edges)
        elif args.command == "page":
            result = findings_page(args.root,args.offset,args.limit,args.max_bytes,args.snapshot,args.severity)
        elif args.command == "quality":
            result = quality(args.junit,args.coverage,args.coverage_format,args.minimum)
        elif args.command == "verify-candidate":
            result = verify_candidate(args.before,args.after,args.project_id)
        elif args.command == "compare":
            result = relocation_review(read_json(args.previous,16*1024*1024),read_json(args.current,16*1024*1024))
        else:
            result = doctor()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,MemoryError):
        result = envelope("error",Counter({"invalid_input":1}))
    try:
        if args.format=="html":
            if bom is not None:
                print("SBOM export requires JSON format.",file=sys.stderr)
                return 2
            from .insights_dashboard import render_insight
            output = render_insight(result)
        else:
            output = json.dumps(bom if bom is not None else result,ensure_ascii=True,separators=(",",":"))+"\n"
        if args.output:
            with args.output.open("x",encoding="utf-8",newline="\n") as stream:
                stream.write(output)
        else:
            sys.stdout.write(output)
    except OSError:
        print("Could not create output; existing files are never overwritten.",file=sys.stderr)
        return 2
    return 2 if not result["complete"] else 1 if result.get("result")=="fail" else 0


if __name__ == "__main__":
    sys.exit(main())
