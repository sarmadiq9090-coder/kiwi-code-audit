"""Advisory-only local dependency review. Never performs network requests."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path
from .adapters import read_json
from .evidence import dependencies, PACKAGE, VERSION
from .insights import envelope

ECOSYSTEMS = {"PyPI":"pypi","npm":"npm","crates.io":"cargo","NuGet":"nuget"}
ADVISORY_ID = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|(?:PYSEC|RUSTSEC|OSV|GO|GSD)-[A-Za-z0-9.-]{1,70})\Z")
SEMVER = re.compile(r"(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z")


def _name(ecosystem, name):
    if not isinstance(name,str) or not PACKAGE.fullmatch(name):
        raise ValueError("Invalid package identity")
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+","-",name).lower()
    if ecosystem == "nuget":
        return name.lower()
    return name


def _semver(value):
    if not isinstance(value,str) or len(value)>100:
        raise ValueError("Invalid SemVer")
    match = SEMVER.fullmatch(value)
    if not match:
        raise ValueError("Invalid SemVer")
    major,minor,patch,pre = match.groups()
    identifiers = []
    for part in pre.split(".") if pre else []:
        if part.isascii() and part.isdigit():
            if len(part)>1 and part.startswith("0"):
                raise ValueError("Invalid numeric identifier")
            identifiers.append((0,int(part)))
        else:
            identifiers.append((1,part))
    # Empty prerelease sorts above any prerelease; build metadata has no precedence.
    return (int(major),int(minor),int(patch),not bool(pre),tuple(identifiers))


def _semver_affected(version, events):
    value = _semver(version)
    if not isinstance(events,list) or not 1<=len(events)<=1000:
        raise ValueError("Invalid events")
    previous = None
    start = None
    matched = False
    for event in events:
        if not isinstance(event,dict) or len(event)!=1:
            raise ValueError("Invalid event")
        kind,bound = next(iter(event.items()))
        if kind not in ("introduced","fixed","last_affected","limit"):
            raise ValueError("Unknown event")
        if kind=="introduced" and bound=="0":
            key = (-1,0,0,False,())
        elif kind=="limit" and bound=="*":
            key = (10**11,0,0,False,())
        else:
            key = _semver(bound)
        if previous is not None and key<=previous:
            raise ValueError("Unordered events")
        previous = key
        if kind=="introduced":
            if start is not None:
                raise ValueError("Overlapping intervals")
            start = key
        else:
            if start is None:
                raise ValueError("Missing introduction")
            matched |= start<=value and (value<=key if kind=="last_affected" else value<key)
            start = None
    return matched or (start is not None and start<=value)


def _evaluate(version, affected):
    versions = affected.get("versions",[])
    ranges = affected.get("ranges",[])
    if not isinstance(versions,list) or len(versions)>10000 or any(not isinstance(v,str) or not VERSION.fullmatch(v) for v in versions):
        raise ValueError("Invalid versions")
    if not isinstance(ranges,list) or len(ranges)>100:
        raise ValueError("Invalid ranges")
    hit = version in versions
    unknown = not versions and not ranges
    for interval in ranges:
        try:
            if interval["type"]!="SEMVER":
                unknown = True
                continue
            hit |= _semver_affected(version,interval["events"])
        except (ValueError,TypeError,KeyError):
            unknown = True
    return hit,unknown


def review_advisories(root: Path, files: list[Path]) -> dict:
    """Match declared versions to explicitly supplied OSV records or record arrays."""
    if not files or len(files)>20:
        raise ValueError("Select one to twenty local OSV JSON artifacts")
    inventory = dependencies(root)
    errors = Counter(inventory["incomplete_reasons"])
    by_package = defaultdict(list)
    for package in inventory["packages"]:
        by_package[(package["ecosystem"],_name(package["ecosystem"],package["name"]))].append(package)
    seen_ids, matches = set(), set()
    records_seen = 0
    match_budget = 250000
    for path in files:
        try:
            data = read_json(Path(path),4*1024*1024)
            records = data if isinstance(data,list) else [data]
            if not records or len(records)>2000 or records_seen+len(records)>4000:
                raise ValueError("Advisory record limit")
            records_seen += len(records)
            for advisory in records:
                try:
                    aid = advisory["id"]
                    if not isinstance(aid,str) or len(aid)>100 or not ADVISORY_ID.fullmatch(aid) or aid in seen_ids:
                        raise ValueError("Bad or duplicate advisory ID")
                    seen_ids.add(aid)
                    if "withdrawn" in advisory:
                        from datetime import datetime
                        value = advisory["withdrawn"]
                        if not isinstance(value,str) or not value.endswith("Z"):
                            raise ValueError("Invalid withdrawal timestamp")
                        datetime.fromisoformat(value[:-1]+"+00:00")
                        continue
                    affected = advisory["affected"]
                    if not isinstance(affected,list) or not affected or len(affected)>1000:
                        raise ValueError("Invalid affected list")
                    for item in affected:
                        package = item["package"]
                        if not isinstance(package,dict):
                            raise ValueError("Invalid package")
                        ecosystem = ECOSYSTEMS.get(package.get("ecosystem"))
                        if ecosystem is None:
                            # Records for other ecosystems cannot be compared.
                            errors["unsupported_advisory_ecosystem"] += 1
                            continue
                        key = ecosystem,_name(ecosystem,package["name"])
                        for declared in by_package.get(key,()):
                            versions = item.get("versions",[])
                            ranges = item.get("ranges",[])
                            if not isinstance(versions,list) or not isinstance(ranges,list) or len(ranges)>100:
                                raise ValueError("Invalid affected data")
                            work = 1+len(versions)+sum(len(r.get("events",[])) if isinstance(r,dict) and isinstance(r.get("events",[]),list) else 1 for r in ranges)
                            if work>match_budget:
                                errors["advisory_work_limit"] += 1
                                break
                            match_budget -= work
                            hit,unknown = _evaluate(declared["version"],item)
                            if unknown:
                                errors["unresolved_version_range"] += 1
                            if hit:
                                match = (aid,ecosystem,declared["name"],declared["version"],declared["manifest"])
                                if len(matches)>=5000 and match not in matches:
                                    errors["advisory_match_limit"] += 1
                                    break
                                matches.add(match)
                except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
                    errors["invalid_advisory_record"] += 1
        except (OSError,ValueError,TypeError,KeyError,UnicodeError,RecursionError,MemoryError):
            errors["advisory_artifact_not_parsed"] += 1
    return {**envelope("local_osv_review",errors),
            "scope":"Explicit local OSV records only; not a complete or authenticated vulnerability database",
            "records_seen":records_seen,"packages_seen":len(inventory["packages"]),
            "matches":[{"advisory_id":a,"ecosystem":e,"name":n,"version":v,"manifest":p}
                       for a,e,n,v,p in sorted(matches)[:5000]],
            "result":"incomplete" if errors else "fail" if matches else "review"}


def review_licenses(root: Path, allowed: list[str]) -> dict:
    """Compare a small catalog of declared npm license IDs to an explicit allowlist."""
    from .evidence import KNOWN_LICENSES
    if not allowed or len(allowed)>len(KNOWN_LICENSES) or len(set(allowed))!=len(allowed) or any(x not in KNOWN_LICENSES for x in allowed):
        raise ValueError("Select distinct supported license IDs")
    inventory = dependencies(root)
    errors = Counter(inventory["incomplete_reasons"])
    packages = []
    claims = defaultdict(set)
    for package in inventory["packages"]:
        claimed = package["declared_license"]
        claims[(package["ecosystem"],_name(package["ecosystem"],package["name"]),package["version"])].add(claimed)
        status = "unknown" if claimed is None else "allowed" if claimed in allowed else "not_allowed"
        if status=="unknown":
            errors["license_unresolved"] += 1
        packages.append({**package,"policy_status":status})
    if any(len(values)>1 for values in claims.values()):
        errors["conflicting_license_declarations"] += 1
    return {**envelope("declared_license_review",errors),
            "scope":"Local npm declarations for a limited ID catalog; no license text or legal compliance verification",
            "allowed_ids":sorted(allowed),"packages":packages,
            "result":"incomplete" if errors else "fail" if any(p["policy_status"]=="not_allowed" for p in packages) else "review"}
