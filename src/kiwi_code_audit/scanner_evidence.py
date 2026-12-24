"""Local Grype/Trivy vulnerability and CycloneDX component evidence.

No execution, raw descriptions, file locations, secret findings or provenance claims.
Package advisory records deliberately do not invent source-code line locations.
"""
from __future__ import annotations
import hashlib
import re
from collections import Counter
from pathlib import Path
from .adapters import read_json, _id
from .insights_common import envelope
from .evidence import PACKAGE, KNOWN_LICENSES

VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9+_.:~!-]{0,149}\Z")
SEVERITY = {"critical":"critical","high":"high","medium":"medium","low":"low","negligible":"info","unknown":"unknown"}
MAX_ITEMS = 5000


def _identity(name,version):
    if not isinstance(name,str) or not PACKAGE.fullmatch(name) or not isinstance(version,str) or not VERSION.fullmatch(version):
        raise ValueError("Invalid package identity")
    return name,version


def _vuln(name,version,advisory,severity,fixes):
    name,version = _identity(name,version)
    if not isinstance(severity,str) or severity.lower() not in SEVERITY:
        raise ValueError("Invalid severity")
    level=SEVERITY[severity.lower()]
    if not isinstance(fixes,list) or len(fixes)>50 or any(not isinstance(v,str) or not VERSION.fullmatch(v) for v in fixes):
        raise ValueError("Invalid fixed version")
    return {"name":name,"version":version,"advisory_id":_id(advisory),"severity":level,"fixed_versions":sorted(set(fixes))}


def scanner_vulnerabilities(engine: str, path: Path) -> dict:
    if engine not in {"grype","trivy"}:
        raise ValueError("Unsupported scanner")
    errors=Counter()
    findings={}
    observed=0
    def add(row):
        nonlocal observed
        observed+=1
        if observed>MAX_ITEMS:
            raise ValueError("Result budget")
        if row["severity"]=="unknown":
            errors["unknown_severity"]+=1
        key=(row["name"],row["version"],row["advisory_id"])
        if key in findings and findings[key]!=row:
            errors["conflicting_duplicate"]+=1
            # Preserve the strongest observed severity, never a weaker duplicate.
            order={"unknown":0,"info":1,"low":2,"medium":3,"high":4,"critical":5}
            old=findings[key]
            if order[old["severity"]]>order[row["severity"]]:
                row=old
        findings[key]=row
    try:
        doc=read_json(Path(path),8*1024*1024)
        if not isinstance(doc,dict):
            raise ValueError("Invalid report")
        if engine=="grype":
            descriptor=doc.get("descriptor")
            if not isinstance(descriptor,dict) or descriptor.get("name")!="grype" or not isinstance(doc.get("source"),dict) or not doc["source"]:
                raise ValueError("Missing scanner identity or scope")
            matches=doc["matches"]
            ignored=doc.get("ignoredMatches",[])
            if not isinstance(matches,list) or not isinstance(ignored,list) or len(matches)+len(ignored)>MAX_ITEMS:
                raise ValueError("Invalid result rows")
            if ignored:
                errors["suppressed_matches_present"]+=len(ignored)
            for match in matches:
                try:
                    artifact=match["artifact"];vuln=match["vulnerability"]
                    add(_vuln(artifact["name"],artifact["version"],vuln["id"],vuln["severity"],vuln.get("fix",{}).get("versions",[])))
                except (TypeError,KeyError,ValueError,AttributeError):
                    errors["invalid_vulnerability"]+=1
        else:
            if type(doc.get("SchemaVersion")) is not int or doc["SchemaVersion"]!=2 or not isinstance(doc.get("ArtifactName"),str) or not doc["ArtifactName"].strip():
                raise ValueError("Unsupported Trivy schema")
            results=doc["Results"]
            if not isinstance(results,list) or not 1<=len(results)<=1000:
                raise ValueError("Empty or oversized result set")
            remaining=MAX_ITEMS
            for result in results:
                if not isinstance(result,dict) or result.get("Class") not in {"os-pkgs","lang-pkgs"}:
                    errors["unsupported_result_class"]+=1;continue
                if any(result.get(key) for key in ("Misconfigurations","Secrets","Licenses","ModifiedFindings")):
                    errors["unreviewed_or_modified_result_class"]+=1
                rows=result.get("Vulnerabilities")
                # Require an explicit array, not an omitted scanner category.
                if not isinstance(rows,list) or len(rows)>remaining:
                    errors["missing_or_oversized_vulnerability_rows"]+=1;continue
                remaining-=len(rows)
                for row in rows:
                    try:
                        fixed=row.get("FixedVersion","")
                        if not isinstance(fixed,str):
                            raise ValueError("Invalid fix")
                        add(_vuln(row["PkgName"],row["InstalledVersion"],row["VulnerabilityID"],row["Severity"],
                                  [v.strip() for v in fixed.split(",") if v.strip()]))
                    except (TypeError,KeyError,ValueError,AttributeError):
                        errors["invalid_vulnerability"]+=1
    except (OSError,ValueError,TypeError,KeyError,AttributeError,MemoryError,RecursionError):
        errors["invalid_scanner_artifact"]+=1
    rows=[findings[k] for k in sorted(findings)]
    risk=any(r["severity"] in {"high","critical"} for r in rows)
    return {**envelope("scanner_vulnerability_review",errors),"engine":engine,"observed_results":observed,
            "findings":rows,"provenance_verified":False,
            "scope":"Explicit local package vulnerability report only; scanner execution and complete coverage not authenticated",
            "result":"fail" if risk else "incomplete" if errors else "review"}


def component_inventory(path: Path) -> dict:
    """Read bounded flat CycloneDX JSON components and dependency edges."""
    errors=Counter()
    components={}
    relationships=set()
    try:
        doc=read_json(Path(path),8*1024*1024)
        if not isinstance(doc,dict) or doc.get("bomFormat")!="CycloneDX" or doc.get("specVersion") not in {"1.4","1.5","1.6","1.7"}:
            raise ValueError("Unsupported CycloneDX version")
        rows=doc.get("components")
        if not isinstance(rows,list) or not 1<=len(rows)<=MAX_ITEMS:
            raise ValueError("Missing component inventory")
        root_ref=None
        metadata=doc.get("metadata",{})
        if not isinstance(metadata,dict):
            raise ValueError("Invalid metadata")
        if "component" in metadata:
            if not isinstance(metadata["component"],dict):
                raise ValueError("Invalid root component")
            root_ref=metadata["component"].get("bom-ref")
            if not isinstance(root_ref,str) or not 1<=len(root_ref)<=1000:
                raise ValueError("Invalid root component reference")
        for row in rows:
            try:
                name,version=_identity(row["name"],row["version"])
                ref=row["bom-ref"]
                if not isinstance(ref,str) or not 1<=len(ref)<=1000 or ref in components or ref==root_ref:
                    raise ValueError("Ambiguous component reference")
                if "components" in row and (not isinstance(row["components"],list) or row["components"]):
                    errors["nested_components_unreviewed"]+=1
                purl=row.get("purl")
                ptype=None
                if isinstance(purl,str) and len(purl)<=2000:
                    # No qualifiers or raw purls are returned.
                    match=re.match(r"^pkg:([a-z][a-z0-9.+-]{0,39})/",purl)
                    ptype=match.group(1) if match else None
                if "purl" in row and ptype is None:
                    errors["invalid_package_url"]+=1
                licenses=[]
                declared=row.get("licenses",[])
                if not isinstance(declared,list):
                    raise ValueError("Invalid licenses")
                for license_row in declared:
                    identity=license_row.get("license",{}).get("id")
                    if isinstance(identity,str) and identity in KNOWN_LICENSES:
                        licenses.append(identity)
                    else:
                        errors["unresolved_license_expression"]+=1
                key=hashlib.sha256(ref.encode("utf-8")).hexdigest()
                components[ref]={"component_id":key,"name":name,"version":version,
                                 "package_type":ptype,"declared_licenses":sorted(set(licenses))}
            except (TypeError,ValueError,KeyError,AttributeError,UnicodeError):
                errors["invalid_component"]+=1
        deps=doc.get("dependencies")
        if not isinstance(deps,list) or len(deps)>MAX_ITEMS:
            errors["dependency_graph_missing"]+=1
        else:
            visited=set()
            edge_work=0
            for row in deps:
                try:
                    ref=row["ref"];targets=row["dependsOn"]
                    if not isinstance(ref,str) or ref in visited or (ref not in components and ref!=root_ref) or not isinstance(targets,list) or len(targets)>MAX_ITEMS:
                        raise ValueError("Invalid dependency row")
                    visited.add(ref)
                    for target in targets:
                        edge_work+=1
                        if target not in components or edge_work>20000:
                            raise ValueError("Unknown or excessive dependency edge")
                        a="root" if ref==root_ref else components[ref]["component_id"]
                        relationships.add((a,components[target]["component_id"]))
                except (TypeError,ValueError,KeyError,AttributeError):
                    errors["invalid_dependency_edge"]+=1
            if set(components)-visited or root_ref is not None and root_ref not in visited:
                errors["dependency_graph_incomplete"]+=1
        compositions=doc.get("compositions",[])
        if not isinstance(compositions,list) or any(not isinstance(x,dict) or x.get("aggregate")!="complete" for x in compositions):
            errors["declared_incomplete_composition"]+=1
    except (OSError,ValueError,TypeError,KeyError,AttributeError,MemoryError,RecursionError):
        errors["invalid_sbom"]+=1
    return {**envelope("component_inventory_review",errors),
            "components":sorted(components.values(),key=lambda x:x["component_id"]),
            "relationships":[{"from":a,"to":b} for a,b in sorted(relationships)],
            "provenance_verified":False,"scope":"Declared flat CycloneDX components and edges; installation and completeness not independently verified",
            "result":"incomplete" if errors else "review"}
