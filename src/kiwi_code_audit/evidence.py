"""Explicit, bounded evidence imports; no execution, raw messages, or network."""
from __future__ import annotations
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from .adapters import _object, _not_constant
from .insights import envelope, project_inventory
from .paths import is_link, read_under, safe_read

PACKAGE = re.compile(r"[A-Za-z0-9@_.+/-]{1,150}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+!-]{0,99}\Z")
PIN = re.compile(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9][A-Za-z0-9_.+!-]{0,99})\Z")
SUPPORTED = {"requirements.txt","package-lock.json","packages.lock.json","Cargo.lock"}
KNOWN_LICENSES = frozenset({"MIT","Apache-2.0","BSD-2-Clause","BSD-3-Clause","ISC","MPL-2.0","GPL-2.0-only","GPL-2.0-or-later","GPL-3.0-only","GPL-3.0-or-later","LGPL-2.1-only","LGPL-2.1-or-later","LGPL-3.0-only","LGPL-3.0-or-later","AGPL-3.0-only","AGPL-3.0-or-later","Unlicense","CC0-1.0","Zlib","0BSD"})
FILE_BYTES = 4 * 1024 * 1024
TOTAL_BYTES = 12 * 1024 * 1024


def _packages(name,data):
    if name == "requirements.txt":
        for line in data.decode("utf-8-sig").splitlines():
            line = line.split("#",1)[0].strip()
            if not line:
                continue
            match = PIN.fullmatch(line)
            if not match:
                raise ValueError("Unsupported requirement")
            yield "pypi",match[1],match[2],None
    elif name == "Cargo.lock":
        try:
            import tomllib
        except ImportError:
            raise ValueError("TOML parser requires Python 3.11+") from None
        doc = tomllib.loads(data.decode("utf-8"))
        for p in doc["package"]:
            yield "cargo",p["name"],p["version"],None
    else:
        doc = json.loads(data,object_pairs_hook=_object,parse_constant=_not_constant)
        if name == "package-lock.json":
            if type(doc["lockfileVersion"]) is not int or doc["lockfileVersion"] not in (2,3) or not isinstance(doc["packages"],dict):
                raise ValueError("Unsupported lockfile format")
            for key,p in doc["packages"].items():
                if not key:
                    continue
                if not key.startswith("node_modules/") or p.get("link"):
                    raise ValueError("Unsupported local workspace")
                name = key.rsplit("node_modules/",1)[-1]
                # Aliased names and ambiguous package locations cannot be treated as exact identities.
                if p.get("name",name)!=name or not re.fullmatch(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+",name):
                    raise ValueError("Unsupported npm package identity")
                license_value = p.get("license")
                yield "npm",name,p["version"],license_value if isinstance(license_value,str) and license_value in KNOWN_LICENSES else None
        else:
            for framework,packages in doc["dependencies"].items():
                for key,p in packages.items():
                    if p.get("type") == "Project":
                        continue
                    yield "nuget",key,p["resolved"],None


def dependencies(root: Path) -> dict:
    root, identity, observed, errors = project_inventory(root)
    manifests = observed["dependency_files"]
    # Absence of a recognized lock is not evidence of zero dependencies.
    if not manifests:
        errors["no_supported_lock_observed"] += 1
    if len(manifests) > 50:
        errors["manifest_limit"] += 1
    result, total, accepted = set(), 0, []
    for relative in manifests[:50]:
        name = Path(relative).name
        if name not in SUPPORTED:
            errors["unsupported_lock_format"] += 1
            continue
        try:
            remaining = TOTAL_BYTES-total
            if remaining <= 0:
                errors["byte_limit"] += 1
                break
            raw = read_under(root,Path(relative),min(remaining,FILE_BYTES),identity)
            total += len(raw)
            staged = set()
            for ecosystem,package,version,license_value in _packages(name,raw):
                if not isinstance(package,str) or not PACKAGE.fullmatch(package) or not isinstance(version,str) or not VERSION.fullmatch(version):
                    raise ValueError("Invalid package identity")
                staged.add((ecosystem,package,version,relative,license_value or ""))
                if len(staged)+len(result) > 5000:
                    raise ValueError("Package limit")
            result.update(staged)
            accepted.append(relative)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,UnicodeError,RecursionError,MemoryError):
            errors["manifest_not_parsed"] += 1
    try:
        info = root.stat()
        if is_link(root) or (info.st_dev,info.st_ino) != identity:
            errors["root_changed"] += 1
    except OSError:
        errors["root_changed"] += 1
    return {**envelope("dependency_inventory",errors),"provenance":"local declarations; not verified installed packages",
            "advisories_checked":False,"licenses_checked":False,"manifest_paths":accepted,
            "packages":[{"ecosystem":e,"name":n,"version":v,"manifest":p,"declared_license":lic or None} for e,n,v,p,lic in sorted(result)]}


def _xml(raw: bytes):
    # Explicit UTF-8 only; reject all document types/entities and non-UTF-8 encodings.
    text = raw.decode("utf-8-sig")
    if "\x00" in text or re.search(r"<!\s*(?:DOCTYPE|ENTITY)",text,re.I):
        raise ValueError("Unsafe XML")
    if re.search(r"<\?xml[^>]*encoding\s*=\s*['\"](?!utf-8['\"])[^'\"]+",text,re.I):
        raise ValueError("Unsupported XML encoding")
    return ET.fromstring(text)


def _integer(value):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9]{1,9}",value):
        raise ValueError("Invalid count")
    return int(value)


def junit(raw: bytes) -> dict:
    root = _xml(raw)
    if root.tag not in {"testsuite","testsuites"}:
        raise ValueError("Invalid JUnit root")
    # Validate nested suite aggregates, direct testcase placement, and all observed cases.
    # Iterative traversal avoids recursion on adversarial nesting.
    pending = [(root,False)]
    counts_by_suite = {}
    while pending:
        suite,done = pending.pop()
        children = [child for child in suite if child.tag in {"testsuite","testsuites"}]
        cases = suite.findall("testcase")
        if not done:
            if children and cases or suite.tag=="testsuites" and cases:
                raise ValueError("Mixed suite/case structure unsupported")
            pending.append((suite,True))
            pending.extend((child,False) for child in children)
            continue
        counts = Counter({"tests":0,"failures":0,"errors":0,"skipped":0})
        for child in children:
            counts.update(counts_by_suite.pop(child))
        for case in cases:
            counts["tests"] += 1
            states = [key for tag,key in (("failure","failures"),("error","errors"),("skipped","skipped")) if case.find(tag) is not None]
            if len(states) > 1:
                raise ValueError("Conflicting testcase states")
            if states:
                counts[states[0]] += 1
        for key,value in counts.items():
            if key in suite.attrib and _integer(suite.attrib[key]) != value:
                raise ValueError("JUnit count mismatch")
        counts_by_suite[suite] = counts
    totals = counts_by_suite[root]
    if sum(1 for _ in root.iter("testcase")) != totals["tests"]:
        raise ValueError("Unexpected testcase placement")
    if not totals["tests"]:
        raise ValueError("No tests observed")
    return dict(totals)


def cobertura(raw: bytes) -> dict:
    root = _xml(raw)
    if root.tag != "coverage":
        raise ValueError("Invalid Cobertura root")
    # Aggregate counts are explicit producer evidence, not recomputed source coverage.
    covered = _integer(root.attrib["lines-covered"])
    valid = _integer(root.attrib["lines-valid"])
    if valid == 0 or covered > valid:
        raise ValueError("Invalid coverage")
    return {"lines_covered":covered,"lines_valid":valid,"line_percent":round(100*covered/valid,4)}


def lcov(raw: bytes) -> dict:
    records, current, record, declared = {}, None, {}, {}
    for line in raw.decode("utf-8").splitlines():
        if line.startswith("SF:"):
            if current is not None or not line[3:] or len(line)>2000:
                raise ValueError("Invalid record")
            current = line[3:]
            records.setdefault(current,{})
            record,declared = {},{}
        elif line.startswith("DA:"):
            if current is None:
                raise ValueError("Missing file record")
            parts = line[3:].split(",")
            if len(parts) not in (2,3):
                raise ValueError("Invalid line coverage")
            number,hits = _integer(parts[0]),_integer(parts[1])
            if not number:
                raise ValueError("Invalid line number")
            if number in record:
                raise ValueError("Duplicate line in record")
            record[number] = hits
            records[current][number] = max(records[current].get(number,0),hits)
        elif line.startswith(("LF:","LH:")):
            if current is None or line[:2] in declared:
                raise ValueError("Invalid record totals")
            declared[line[:2]] = _integer(line[3:])
        elif line == "end_of_record":
            if current is None:
                raise ValueError("Missing file record")
            if declared.get("LF",len(record)) != len(record) or declared.get("LH",sum(h>0 for h in record.values())) != sum(h>0 for h in record.values()):
                raise ValueError("LCOV count mismatch")
            current = None
    if current is not None:
        raise ValueError("Truncated LCOV")
    valid = sum(len(lines) for lines in records.values())
    covered = sum(sum(hits>0 for hits in lines.values()) for lines in records.values())
    if not valid:
        raise ValueError("No lines")
    return {"lines_covered":covered,"lines_valid":valid,"line_percent":round(100*covered/valid,4)}


def quality(junit_path=None, coverage_path=None, coverage_format="cobertura", minimum=None):
    if not junit_path and not coverage_path:
        raise ValueError("Select evidence")
    if minimum is not None and (type(minimum) not in (int,float) or not 0<=minimum<=100 or coverage_path is None):
        raise ValueError("Invalid coverage threshold")
    if coverage_format not in ("cobertura","lcov"):
        raise ValueError("Invalid coverage format")
    errors, tests, coverage = Counter(), None, None
    if junit_path:
        try:
            tests = junit(safe_read(Path(junit_path),FILE_BYTES))
        except (OSError,ValueError,KeyError,ET.ParseError,UnicodeError,RecursionError,MemoryError):
            errors["junit_not_parsed"] += 1
    if coverage_path:
        try:
            coverage = (cobertura if coverage_format=="cobertura" else lcov)(safe_read(Path(coverage_path),FILE_BYTES))
        except (OSError,ValueError,KeyError,ET.ParseError,UnicodeError,RecursionError,MemoryError):
            errors["coverage_not_parsed"] += 1
    failed = bool(tests and (tests["failures"] or tests["errors"])) or bool(coverage and minimum is not None and 100*coverage["lines_covered"] < minimum*coverage["lines_valid"])
    return {**envelope("quality_evidence",errors),"provenance":"explicit producer artifacts; authenticity and commit association unverified",
            "tests":tests,"coverage":coverage,"minimum_line_percent":minimum,
            "result":"incomplete" if errors else "fail" if failed else "review"}


def cyclonedx(inventory_report: dict) -> dict:
    """Declaration-only SBOM; always marked incomplete, even with successful parsing."""
    from . import __version__
    from .policy import digest
    if inventory_report["kind"] != "dependency_inventory" or not inventory_report["complete"]:
        raise ValueError("Incomplete inventory cannot produce an SBOM")
    names = sorted({(p["ecosystem"],p["name"],p["version"]) for p in inventory_report["packages"]})
    components = []
    for ecosystem,name,version in names:
        component = {"type":"library","name":name,"version":version,
                     "bom-ref":"kiwi-"+digest([ecosystem,name,version]),
                     "properties":[{"name":"kiwi:ecosystem","value":ecosystem}]}
        # Ecosystem-qualified identity but no claims about package hashes or installed state.
        components.append(component)
    return {"$schema":"https://cyclonedx.org/schema/bom-1.7.schema.json",
            "bomFormat":"CycloneDX","specVersion":"1.7","version":1,
            "metadata":{"tools":{"components":[{"type":"application","name":"Kiwi Code Audit","version":__version__}]},
                        "properties":[{"name":"kiwi:scope","value":"Local dependency declarations only; installed components, licenses, relationships and integrity unverified."}]},
            "components":components,"compositions":[{"aggregate":"incomplete"}]}
