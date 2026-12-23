"""Offline, escaped HTML and SARIF output. No remote assets or scripts."""
from __future__ import annotations
import html
import json
from urllib.parse import quote
from . import __version__

def render_html(report: dict) -> str:
    h = lambda value: html.escape(str(value), quote=True)
    result = report["result"]
    stats = report.get("summary", {})
    cards = "".join(f'<div class="metric"><span>{h(key.title())}</span><strong>{h(value)}</strong></div>' for key, value in stats.items())
    rows = []
    for item in report.get("findings", []):
        severity = item["severity"]
        state = "Suppressed" if item.get("suppressed") else "Review"
        rows.append(f'<tr><td><span class="severity {h(severity)}">{h(severity.upper())}</span><br>{h(item["confidence"])}</td><td><strong>{h(item["title"])}</strong><br><small>{h(item["id"])} · {h(item["source"])}</small><p>{h(item["remediation"])}</p></td><td><code>{h(item["path"])}:{h(item["line"])}</code><br><small>{h(state)}</small></td></tr>')
    issues = "".join(f"<li>{h(key)}: {h(value)}</li>" for key, value in report.get("incomplete_reasons", {}).items())
    baseline = report.get("baseline")
    regressions = "" if not baseline else f'<section><h2>Baseline comparison</h2><p>New: {len(baseline["new"])} · Resolved: {len(baseline["resolved"])} · Worsened: {len(baseline["worsened"])} · Improved: {len(baseline["improved"])}</p></section>'
    error = f"<p>{h(report['error'])}</p>" if "error" in report else ""
    scope = report.get("scope", {})
    coverage = f'{scope.get("files_scanned",0)} files · {scope.get("lines_scanned",0)} lines · {len(report.get("external_reports",[]))} imported reports'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Kiwi Code Audit report</title><style>
:root{{color-scheme:light dark;--bg:#f5f7f6;--panel:#fff;--ink:#172522;--muted:#52625b;--line:#dce4df;--accent:#16794a}}
@media(prefers-color-scheme:dark){{:root{{--bg:#101715;--panel:#17221e;--ink:#e7f0eb;--muted:#a5b4ac;--line:#30453b;--accent:#69cf8d}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,sans-serif}}main{{max-width:1080px;margin:auto;padding:32px 20px}}header{{border-bottom:1px solid var(--line);padding-bottom:20px}}.brand{{color:var(--accent);font-weight:700}}h1{{font-size:34px;line-height:1.2;margin:8px 0}}h2{{font-size:20px;margin:0 0 10px}}section{{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin-top:20px;padding:20px}}.status{{display:inline-block;padding:4px 12px;border:1px solid var(--line);border-radius:20px;font-weight:700}}.pass{{color:var(--accent)}}.fail,.critical,.high{{color:#c64343}}.incomplete,.medium{{color:#b57720}}.low,.info{{color:var(--muted)}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(90px,1fr));gap:10px}}.metric{{padding:10px;border:1px solid var(--line);border-radius:8px}}.metric span,small{{color:var(--muted)}}.metric strong{{display:block;font-size:24px}}table{{border-collapse:collapse;width:100%;table-layout:fixed}}th,td{{text-align:left;vertical-align:top;border-bottom:1px solid var(--line);padding:12px 8px;overflow-wrap:anywhere}}th:first-child{{width:18%}}th:last-child{{width:30%}}td p{{margin:4px 0}}code{{font-size:13px}}footer{{margin-top:24px;color:var(--muted)}}@media(max-width:550px){{main{{padding:18px 10px}}section{{padding:12px}}th,td{{padding:8px 4px}}h1{{font-size:26px}}}}
</style></head><body><main><header><div class="brand">FastKiwi DevTools / Kiwi Code Audit {h(__version__)}</div><h1>Code review report</h1><span class="status {h(result)}">{h(result.upper())}</span><p>{h(coverage)}</p></header>
<section><h2>Active findings by severity</h2><div class="metrics">{cards}</div>{error}<ul>{issues}</ul></section>
{regressions}<section><h2>Review candidates</h2><table><thead><tr><th>Severity</th><th>Finding</th><th>Location</th></tr></thead><tbody>{''.join(rows) or '<tr><td colspan="3">No observed findings.</td></tr>'}</tbody></table></section><footer>Limited source observation. Not a security certification. Imported results are not independently authenticated.</footer></main></body></html>"""


def render_sarif(report: dict) -> dict:
    levels = {"critical":"error","high":"error","medium":"warning","low":"note","info":"note"}
    findings = report.get("findings", [])
    rules = {}
    results = []
    for f in findings:
        rid = f["id"]
        rules[rid] = {"id": rid, "shortDescription": {"text": f["title"]},
                      "help": {"text": f["remediation"]}}
        entry = {"ruleId": rid, "level": levels[f["severity"]], "message": {"text": f["title"]},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(f["path"], safe="/")},
                                                        "region": {"startLine": f["line"]}}}],
                 "partialFingerprints": {"kiwiExactLocation/v1": f["fingerprint"]},
                 "properties": {"kiwiConfidence": f["confidence"], "kiwiSeverity": f["severity"], "kiwiSource": f["source"]}}
        if f.get("suppressed"):
            entry["suppressions"] = [{"kind": "external", "status": "accepted"}]
        results.append(entry)
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name":"Kiwi Code Audit","version":__version__,"rules":[rules[k] for k in sorted(rules)]}},
                      "invocations":[{"executionSuccessful": report["complete"]}],
                      "properties":{"kiwiResult":report["result"],"incompleteReasons":report.get("incomplete_reasons", {})},
                      "results":results}]}


def render_text(report: dict) -> str:
    lines = [f"Kiwi Code Audit {__version__}: {report['result'].upper()}"]
    if "error" in report:
        return "\n".join(lines + [report["error"]]) + "\n"
    lines.append(f"Files: {report['scope']['files_scanned']} | Findings: {len(report['findings'])} | Gate findings: {report['gate_findings']}")
    if report.get("baseline"):
        b = report["baseline"]
        lines.append(f"New: {len(b['new'])} | Resolved: {len(b['resolved'])} | Worsened: {len(b['worsened'])}")
    for f in report["findings"]:
        lines.append(f"{f['severity'].upper()} {f['id']} {f['path']}:{f['line']} - {f['title']}" + (" [SUPPRESSED]" if f.get("suppressed") else ""))
        lines.append(f"  {f['remediation']}")
    if not report["complete"]:
        lines.append(f"Incomplete: {report['incomplete_reasons']}")
    return "\n".join(lines) + "\n"

def render_rdjson(report: dict) -> dict:
    """Reviewdog diagnostics; no edits, source snippets or network actions."""
    if report.get("complete") is not True or report.get("scope",{}).get("scan_mode","full")!="full":
        return {"error":"Incomplete or partial audits cannot be exported as RDJSON."}
    severity = {"critical":"ERROR","high":"ERROR","medium":"WARNING","low":"INFO","info":"INFO"}
    return {"source":{"name":"kiwi-code-audit"},"diagnostics":[
        {"message":f["title"] + ". " + f["remediation"],
         "location":{"path":f["path"],"range":{"start":{"line":f["line"],"column":1}}},
         "severity":severity[f["severity"]],"code":{"value":f["id"]}}
        for f in report["findings"] if not f.get("suppressed")]}


def render_gitlab(report: dict) -> list | dict:
    """GitLab Code Quality artifact. Never emit an empty success for incomplete input."""
    if report.get("complete") is not True or report.get("scope",{}).get("scan_mode","full") != "full":
        return {"error":"Incomplete or partial audits cannot be exported as GitLab Code Quality."}
    levels = {"critical":"blocker","high":"critical","medium":"major","low":"minor","info":"info"}
    return [{"description":f["title"],"check_name":f["id"],"fingerprint":f["fingerprint"],
             "severity":levels[f["severity"]],"location":{"path":f["path"],"lines":{"begin":f["line"]}}}
            for f in report["findings"] if not f.get("suppressed")]
