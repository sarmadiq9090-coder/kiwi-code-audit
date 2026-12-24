"""Command-line interface for advisory insights (never release authorization)."""
from __future__ import annotations
import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from .adapters import read_json
from .evidence import dependencies, quality, cyclonedx
from .supply_chain import review_advisories, review_licenses
from .insights import STRUCTURE_LIMITS, STRUCTURE_EDGE_LIMIT, doctor, envelope, findings_page, impact, relocation_review, structure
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
    parser.add_argument("--output",type=Path,help="Create a new JSON artifact only")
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
        elif args.command == "impact":
            result = impact(args.root,args.paths,structure_limits(args),args.max_edges)
        elif args.command == "page":
            result = findings_page(args.root,args.offset,args.limit,args.max_bytes,args.snapshot,args.severity)
        elif args.command == "quality":
            result = quality(args.junit,args.coverage,args.coverage_format,args.minimum)
        elif args.command == "compare":
            result = relocation_review(read_json(args.previous,16*1024*1024),read_json(args.current,16*1024*1024))
        else:
            result = doctor()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,MemoryError):
        result = envelope("error",Counter({"invalid_input":1}))
    try:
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
