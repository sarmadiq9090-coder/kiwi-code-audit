"""Explicit security evidence, optional hash-only and vulnerability lookups."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import ssl
import time
from collections import Counter
from pathlib import Path
from .adapters import read_json, _object, _not_constant, _id, _line, LEVELS
from .evidence import dependencies
from .package_identity import PACKAGE, VERSION, _name
from .insights_common import envelope
from .paths import normalize_path, safe_read
from .supply_chain import ADVISORY_ID, ECOSYSTEMS

SHA256 = re.compile(r"[0-9a-f]{64}\Z")
SHA1 = re.compile(r"[0-9a-f]{40}\Z")
REF = re.compile(r"refs/(?:heads|tags|pull)/[A-Za-z0-9_./-]{1,180}\Z")
STATS = ("malicious","suspicious","harmless","undetected","timeout","confirmed-timeout","failure","type-unsupported")
MAX_RESPONSE = 2*1024*1024
MAX_OSV_PACKAGES = 1000
OSV_BATCH_SIZE = 50


def _https(host: str, path: str, method: str, body: bytes | None = None, headers=None):
    """Only internally constructed URLs; no redirects, proxies or response text."""
    if host not in {"api.osv.dev","www.virustotal.com"}:
        raise ValueError("Unsupported service")
    conn = http.client.HTTPSConnection(host,443,timeout=12,context=ssl.create_default_context())
    try:
        conn.request(method,path,body=body,headers={"Accept":"application/json",**(headers or {})})
        response = conn.getresponse()
        if response.status != 200:
            return response.status,None
        raw = response.read(MAX_RESPONSE+1)
        if len(raw)>MAX_RESPONSE:
            raise ValueError("Response limit")
        return 200,json.loads(raw,object_pairs_hook=_object,parse_constant=_not_constant)
    finally:
        conn.close()


def _result(kind,errors,**fields):
    return {**envelope(kind,errors),**fields}


def osv_online(root: Path, allow_network: bool = False) -> dict:
    """Send only explicitly authorized declared package names/ecosystems/versions."""
    if allow_network is not True:
        raise ValueError("Explicit network authorization required")
    inventory = dependencies(root)
    errors = Counter(inventory["incomplete_reasons"])
    # Do not send anything when inventory collection was incomplete.
    packages = sorted({(p["ecosystem"],_name(p["ecosystem"],p["name"]),p["version"]) for p in inventory["packages"]})
    reverse = {value:key for key,value in ECOSYSTEMS.items()}
    matches = set()
    queried = 0
    if len(packages)>MAX_OSV_PACKAGES:
        errors["query_limit"] += 1
    if not packages:
        errors["no_packages_observed"] += 1
    if any(e not in reverse for e,_,_ in packages):
        errors["unsupported_online_ecosystem"] += 1
    if not errors:
        for offset in range(0,len(packages),OSV_BATCH_SIZE):
            batch = packages[offset:offset+OSV_BATCH_SIZE]
            queries = [{"package":{"ecosystem":reverse[e],"name":n},"version":v} for e,n,v in batch]
            try:
                status,data = _https("api.osv.dev","/v1/querybatch","POST",json.dumps({"queries":queries},separators=(",",":")).encode(),{"Content-Type":"application/json"})
                if status!=200:
                    errors["service_http_error"] += 1
                    break
                rows = data["results"]
                if not isinstance(rows,list) or len(rows)!=len(batch):
                    raise ValueError("Response alignment mismatch")
                queried += len(batch)
                for (ecosystem,name,version),row in zip(batch,rows):
                    if not isinstance(row,dict) or set(row)-{"vulns","next_page_token"}:
                        raise ValueError("Invalid query response")
                    if "next_page_token" in row:
                        errors["service_pagination_incomplete"] += 1
                    vulns = row.get("vulns",[])
                    if not isinstance(vulns,list) or len(vulns)>1000:
                        raise ValueError("Invalid advisory list")
                    for item in vulns:
                        identity = item["id"]
                        if not isinstance(identity,str) or len(identity)>100 or not ADVISORY_ID.fullmatch(identity):
                            raise ValueError("Invalid advisory identity")
                        if len(matches)>=5000:
                            raise ValueError("Match limit")
                        matches.add((ecosystem,name,version,identity))
            except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,MemoryError,http.client.HTTPException):
                errors["service_response_incomplete"] += 1
                break
    return _result("live_osv_review",errors,service="OSV querybatch",
                   inventory_sha256=hashlib.sha256(json.dumps(packages,ensure_ascii=True,separators=(",",":")).encode()).hexdigest(),
                   checked_epoch=int(time.time()),
                   scope="Declared package queries only; database coverage and service authenticity beyond HTTPS not verified",
                   packages_observed=len(packages),packages_queried=queried,
                   matches=[{"ecosystem":e,"name":n,"version":v,"advisory_id":a} for e,n,v,a in sorted(matches)],
                   result="incomplete" if errors else "fail" if matches else "review")


def _sha256(value):
    if not isinstance(value,str) or not SHA256.fullmatch(value):
        raise ValueError("Expected lowercase SHA-256")
    return value


def artifact_hash(path: Path) -> dict:
    """Hash one explicitly chosen regular file; never execute it."""
    data = safe_read(Path(path),128*1024*1024)
    return _result("artifact_hash",Counter(),sha256=hashlib.sha256(data).hexdigest(),size_bytes=len(data))


def _vt_result(data, sha256, source):
    sha256 = _sha256(sha256)
    errors = Counter()
    stats = None
    timestamp = None
    try:
        item = data["data"]
        if item["type"]!="file" or item["id"]!=sha256:
            raise ValueError("File identity mismatch")
        attrs = item["attributes"]
        if attrs.get("sha256",sha256)!=sha256:
            raise ValueError("File identity mismatch")
        counts = attrs["last_analysis_stats"]
        if not isinstance(counts,dict) or set(counts)-set(STATS) or not {"malicious","suspicious","harmless","undetected"}<=set(counts):
            raise ValueError("Invalid analysis stats")
        if any(type(v) is not int or not 0<=v<=10000 for v in counts.values()):
            raise ValueError("Invalid count")
        stats = {key:counts.get(key,0) for key in STATS}
        timestamp = attrs["last_analysis_date"]
        if type(timestamp) is not int or not 0<timestamp<=4102444800:
            raise ValueError("Invalid analysis timestamp")
        if not sum(stats[k] for k in ("malicious","suspicious","harmless","undetected")):
            errors["no_completed_verdicts"] += 1
    except (ValueError,TypeError,KeyError,AttributeError):
        errors["invalid_virustotal_evidence"] += 1
        stats,timestamp=None,None
    flagged=bool(stats and (stats["malicious"] or stats["suspicious"]))
    return _result("virustotal_hash_review",errors,sha256=sha256,source=source,
                   stats=stats,last_analysis_epoch=timestamp,
                   scope="Historical file reputation only; no file uploaded, current safety not certified",
                   result="incomplete" if errors else "fail" if flagged else "review")


def virustotal_report(path: Path, sha256: str) -> dict:
    sha256 = _sha256(sha256)
    try:
        return _vt_result(read_json(Path(path),4*1024*1024),sha256,"explicit local report; provenance unverified")
    except (OSError,ValueError,TypeError,RecursionError,MemoryError):
        return _vt_result({},sha256,"explicit local report; provenance unverified")


def virustotal_lookup(sha256: str, allow_network: bool = False, confirm_permitted_use: bool = False) -> dict:
    sha256 = _sha256(sha256)
    if allow_network is not True or confirm_permitted_use is not True:
        raise ValueError("Explicit network and licensed-use confirmations required")
    key = os.environ.get("KIWI_VT_API_KEY","")
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,256}",key):
        raise ValueError("Missing or invalid API key")
    errors = Counter()
    try:
        status,data = _https("www.virustotal.com","/api/v3/files/"+sha256,"GET",headers={"x-apikey":key})
        if status==200:
            return _vt_result(data,sha256,"VirusTotal HTTPS hash report")
        errors["hash_not_found" if status==404 else "service_http_error"] += 1
    except (OSError,ValueError,TypeError,RecursionError,MemoryError,http.client.HTTPException):
        errors["service_response_incomplete"] += 1
    return _result("virustotal_hash_review",errors,sha256=sha256,source="VirusTotal HTTPS hash report",
                   stats=None,last_analysis_epoch=None,scope="No file uploaded; unknown reputation is not clean",result="incomplete")


def github_alerts(files: list[Path], expected_ref: str, expected_commit: str) -> dict:
    """Review explicitly exported alert pages, not authenticated analysis coverage."""
    if not files or len(files)>20 or not isinstance(expected_ref,str) or not REF.fullmatch(expected_ref) or ".." in expected_ref or not isinstance(expected_commit,str) or not SHA1.fullmatch(expected_commit):
        raise ValueError("Select bounded files, canonical ref and commit")
    errors = Counter()
    observed = 0
    closed = 0
    alerts = {}
    seen = set()
    for path in files:
        try:
            page = read_json(Path(path),4*1024*1024)
            if not isinstance(page,list) or len(page)>500 or observed+len(page)>5000:
                raise ValueError("Alert page limit")
            observed += len(page)
            for alert in page:
                try:
                    number = alert["number"]
                    if type(number) is not int or not 1<=number<=10**9 or number in seen:
                        raise ValueError("Duplicate or invalid alert number")
                    seen.add(number)
                    state = alert["state"]
                    if state not in {"open","dismissed","fixed","closed","auto_dismissed"}:
                        raise ValueError("Unknown alert state")
                    if state!="open":
                        closed+=1
                        continue
                    instance = alert["most_recent_instance"]
                    if instance["ref"]!=expected_ref or instance["commit_sha"]!=expected_commit or instance["state"]!="open":
                        errors["alert_scope_mismatch"] += 1
                        continue
                    rule = alert["rule"]
                    level = rule.get("security_severity_level")
                    if level is None:
                        level = LEVELS[rule["severity"]]
                    if level not in {"critical","high","medium","low","info"}:
                        raise ValueError("Invalid severity")
                    source = instance["location"]
                    relative = normalize_path(source["path"])
                    if relative!=source["path"]:
                        raise ValueError("Non-canonical alert path")
                    alerts[number] = {"number":number,"rule_id":_id(rule["id"]),"path":relative,"line":_line(source["start_line"]),"severity":level}
                except (ValueError,TypeError,KeyError,AttributeError):
                    errors["invalid_alert"] += 1
        except (OSError,ValueError,TypeError,RecursionError,MemoryError):
            errors["alert_page_incomplete"] += 1
    return _result("github_alert_review",errors,expected_ref=expected_ref,expected_commit=expected_commit,
                   scope="Explicit alert pages only; pagination completeness and actual scan coverage unverified",
                   observed=observed,closed=closed,alerts=[alerts[n] for n in sorted(alerts)],
                   result="incomplete" if errors else "fail" if alerts else "review")


def _watch_rows(report):
    if not isinstance(report,dict) or report.get("kind")!="live_osv_review" or report.get("schema_version")!="1" or report.get("complete") is not True or report.get("incomplete_reasons")!={} or report.get("release_eligible") is not False:
        raise ValueError("Incomplete prior OSV snapshot")
    digest=_sha256(report["inventory_sha256"])
    stamp=report["checked_epoch"]
    seen=report["packages_observed"];queried=report["packages_queried"]
    if type(stamp) is not int or not 0<stamp<=int(time.time())+300 or type(seen) is not int or type(queried) is not int or not 1<=seen==queried<=MAX_OSV_PACKAGES:
        raise ValueError("Invalid prior query coverage")
    rows=report["matches"]
    if not isinstance(rows,list) or len(rows)>5000:
        raise ValueError("Invalid match rows")
    values=set()
    for row in rows:
        if not isinstance(row,dict) or set(row)!={"ecosystem","name","version","advisory_id"}:
            raise ValueError("Invalid match")
        e,n,v,i=(row[k] for k in ("ecosystem","name","version","advisory_id"))
        if e not in ECOSYSTEMS.values() or not isinstance(n,str) or not PACKAGE.fullmatch(n) or not isinstance(v,str) or not VERSION.fullmatch(v) or not isinstance(i,str) or not ADVISORY_ID.fullmatch(i):
            raise ValueError("Invalid match identity")
        match=(e,n,v,i)
        if match in values:
            raise ValueError("Duplicate match")
        values.add(match)
    if len({row[:3] for row in values})>seen or report.get("result")!=("fail" if values else "review"):
        raise ValueError("Prior query coverage or result contradicts rows")
    return digest,stamp,values


def _compare_osv(current: dict, previous: dict | None = None, *, invalid_prior: bool = False) -> dict:
    """Compare complete snapshots without treating absence as a confirmed fix."""
    errors=Counter(current["incomplete_reasons"])
    newly_reported=[]
    no_longer_reported=[]
    baseline="not_supplied"
    if previous is not None or invalid_prior:
        baseline="incomplete"
        try:
            if invalid_prior:
                raise ValueError("Invalid prior snapshot")
            doc=previous
            if isinstance(doc,dict) and doc.get("kind")=="osv_watch":
                if doc.get("schema_version")!="1" or doc.get("complete") is not True or doc.get("incomplete_reasons")!={} or doc.get("release_eligible") is not False:
                    raise ValueError("Prior comparison incomplete")
                doc=doc["current"]
            digest,stamp,old=_watch_rows(doc)
            if current["complete"]:
                new_digest,new_stamp,new=_watch_rows(current)
                if new_digest!=digest:
                    baseline="inventory_changed"
                    errors["inventory_changed"]+=1
                elif new_stamp<stamp:
                    errors["baseline_newer_than_current"]+=1
                elif doc["packages_observed"]!=current["packages_observed"]:
                    errors["invalid_prior_snapshot"]+=1
                else:
                    baseline="comparable"
                    def rows(vals):
                        return [{"ecosystem":e,"name":n,"version":v,"advisory_id":i} for e,n,v,i in sorted(vals)]
                    newly_reported=rows(new-old)
                    no_longer_reported=rows(old-new)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,MemoryError):
            errors["invalid_prior_snapshot"]+=1
    return _result("osv_watch",errors,current=current,baseline_status=baseline,
                   newly_reported=newly_reported,no_longer_reported=no_longer_reported,
                   scope="Explicit live query; same exact declared inventory only; prior local report not authenticated; disappearing advisories do not establish fixes",
                   result="fail" if current["result"]=="fail" else "incomplete" if errors else "review")

def watch_osv(root: Path, previous: Path | None = None, allow_network: bool = False) -> dict:
    """Refresh OSV and compare only complete snapshots of the same inventory."""
    current=osv_online(root,allow_network)
    doc=None
    invalid=False
    if previous is not None:
        try:
            doc=read_json(Path(previous),4*1024*1024)
            invalid=not isinstance(doc,dict)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,MemoryError):
            invalid=True
    return _compare_osv(current,doc,invalid_prior=invalid)
