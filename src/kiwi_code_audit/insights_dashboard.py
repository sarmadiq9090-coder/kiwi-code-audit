"""Offline accessible views of normalized advisory insights. No scripts or network."""
from __future__ import annotations
from html import escape

# All values are escaped. No external URLs, HTML, or raw source excerpts.
CSS = """
:root{color-scheme:light dark;--muted:#607080;--line:#d0d9e1;--pale:#edf3f7}
*{box-sizing:border-box}body{font:16px/1.55 system-ui,sans-serif;margin:0;padding:24px;color:CanvasText;background:Canvas}
main{max-width:1080px;margin:auto}h1{font-size:clamp(1.4rem,4vw,2rem);line-height:1.2;margin:0 0 .4rem}
h2{font-size:1.2rem;margin:1.5rem 0 .5rem}.muted{color:var(--muted)}
.panel{border:1px solid var(--line);border-radius:12px;padding:16px;margin:12px 0}
.status{font-weight:700;text-transform:uppercase}.review{color:#11844f}.fail{color:#ce4339}.incomplete{color:#a66a12}
.tablewrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.95rem}
th,td{text-align:left;vertical-align:top;padding:10px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
th{font-weight:650}code{font-family:ui-monospace,monospace}.notice{border-left:4px solid #607080;padding-left:12px}
@media(prefers-color-scheme:dark){:root{--line:#495566;--muted:#a8b8c4}.review{color:#78dca5}.fail{color:#ff8983}.incomplete{color:#ffc96b}}
@media(max-width:520px){body{padding:12px}.panel{padding:12px}th,td{padding:8px}}
"""

def _value(x):
    if x is None:return "Not observed"
    if type(x) is bool:return "Yes" if x else "No"
    if isinstance(x,(list,tuple)):
        return ", ".join(_value(v) for v in x)
    if isinstance(x,dict):
        return "; ".join(f"{k}: {_value(v)}" for k,v in sorted(x.items()))
    return str(x)

def _table(heading,rows,columns):
    if not rows:return f"<h2>{escape(heading)}</h2><p>No rows reported.</p>"
    head="".join(f'<th scope="col">{escape(label)}</th>' for key,label in columns)
    body="".join("<tr>"+"".join(f"<td>{escape(_value(row.get(key)))}</td>" for key,label in columns)+"</tr>" for row in rows)
    return f'<h2>{escape(heading)}</h2><div class="tablewrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'

def render_insight(report):
    kind=report.get("kind","error")
    label=str(kind).replace("_"," ").title()
    status=report.get("result","incomplete" if not report.get("complete") else "review")
    status=status if status in ("review","fail","incomplete") else "review"
    sections=[]
    reasons=report.get("incomplete_reasons",{})
    if isinstance(reasons,dict) and reasons:
        sections.append(_table("Incomplete evidence",[{"reason":k.replace("_"," "),"count":v} for k,v in sorted(reasons.items())],
                              [("reason","Reason"),("count","Count")]))
    if kind in ("release_manifest","release_verification"):
        keys=[("path","Release file"),("size_bytes","Bytes"),("sha256","SHA-256")]
        if kind=="release_verification":
            keys.append(("checks","Evidence"))
            sections.append(_table("Artifact comparison",[{"name":x,"paths":report.get(x,[])} for x in ("added","missing","changed")],
                                   [("name","Change"),("paths","Files")]))
        sections.append(_table("Artifacts",report.get("artifacts",[]),keys))
    elif kind in ("osv_watch","live_osv_review"):
        base=report.get("current",report)
        keys=[("ecosystem","Ecosystem"),("name","Package"),("version","Version"),("advisory_id","Advisory")]
        sections.append(_table("Observed advisory matches",base.get("matches",[]),keys))
        if kind=="osv_watch":
            sections.append(_table("Newly reported",report.get("newly_reported",[]),keys))
            sections.append(_table("No longer reported (not proof of a fix)",report.get("no_longer_reported",[]),keys))
    elif kind=="project_health_review":
        counts=report.get("findings_by_severity",{})
        sections.append(_table("Findings by severity",[{"level":k,"count":v} for k,v in counts.items()],[("level","Severity"),("count","Count")]))
        sections.append(_table("Recommended review",[{"key":k.replace("_"," "),"value":report.get(k)} for k in ("profile","files_scanned","lines_scanned","declared_dependency_status","declared_package_count","recommended_engines","required_checks")],[("key","Metric"),("value","Observed value")]))
    elif kind=="scanner_vulnerability_review":
        sections.append(_table("Package vulnerabilities",report.get("findings",[]),[("name","Package"),("version","Version"),("advisory_id","Advisory"),("severity","Severity"),("fixed_versions","Reported fixes")]))
    elif kind=="literal_rule_pack_review":
        sections.append(_table("Literal review candidates",report.get("findings",[]),[("id","Rule"),("severity","Severity"),("path","File"),("line","Line")]))
    elif kind=="dependency_change_review":
        sections.append(_table("Dependency changes",report.get("changes",[]),[("ecosystem","Ecosystem"),("name","Package"),("before","Before"),("after","After"),("change","Change")]))
    elif kind=="component_inventory_review":
        sections.append(_table("Components",report.get("components",[]),[("name","Component"),("version","Version"),("package_type","Type"),("declared_licenses","Declared licenses")]))
        sections.append(_table("Dependency relationships",report.get("relationships",[]),[("from","From"),("to","To")]))
    else:
        metrics=[{"key":k.replace("_"," "),"value":v} for k,v in report.items() if k not in {"scope","kind","result","schema_version","release_eligible","incomplete_reasons"} and (v is None or type(v) in (str,int,bool,float))]
        sections.append(_table("Observed summary",metrics,[("key","Metric"),("value","Value")]))
    scope=escape(str(report.get("scope","No scope available.")))
    coverage="Complete for declared scope" if report.get("complete") is True else "Incomplete evidence"
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>{escape(label)} — Kiwi Code Audit</title><style>{CSS}</style></head><body><main>"
            f"<h1>{escape(label)}</h1><p class=\"muted\">Kiwi Code Audit — offline advisory report</p>"
            f"<section class=\"panel\"><div class=\"status {status}\">{escape(status)}</div><p>{escape(coverage)}</p>"
            f"<p>{scope}</p><p class=\"notice\">No release authorization or guarantee of security.</p></section>"
            +"".join(sections)+"</main></body></html>\n")
