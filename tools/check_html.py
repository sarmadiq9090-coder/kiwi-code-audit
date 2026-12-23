"""CI browser smoke test for offline report layout, escaping and networking."""
from pathlib import Path
import tempfile

from kiwi_code_audit.render import render_html
from kiwi_code_audit.workspace import dashboard_html
from playwright.sync_api import sync_playwright


def main():
    report = {"result": "fail", "summary": {"high": 1}, "findings": [
        {"id": "TEST", "title": "<img src=x onerror=alert(1)>", "source": "builtin",
         "severity": "high", "confidence": "high", "path": "long/" + "a" * 180 + ".py",
         "line": 1, "remediation": "Review example."}]}
    with tempfile.TemporaryDirectory() as temp, sync_playwright() as p:
        path = Path(temp) / "report.html"
        path.write_text(render_html(report), encoding="utf-8")
        dash = Path(temp) / "dashboard.html"
        dash.write_text(dashboard_html({"summary":{"pass":1,"fail":0,"incomplete":0},
            "projects":[{"name":"<img src=x onerror=alert(1)>","result":"pass","files_scanned":1,
                         "summary":{},"gate_findings":0,"missing_engines":[]}]}), encoding="utf-8")
        browser = p.chromium.launch()
        try:
            for width in (360, 768, 1280):
                for scheme in ("light", "dark"):
                    page = browser.new_page(viewport={"width": width, "height": 800}, color_scheme=scheme)
                    external = []
                    page.on("request", lambda r: external.append(r.url) if r.url.startswith(("http://","https://")) else None)
                    page.goto(path.as_uri())
                    assert page.locator("h1").inner_text() == "Code review report"
                    assert page.locator("tbody tr").count() == 1
                    assert page.locator("img,script").count() == 0
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    assert not external, "Unexpected external network request"
                    page.goto(dash.as_uri())
                    assert page.locator("h1").inner_text() == "FastKiwi project quality"
                    assert page.locator("tbody tr").count() == 1
                    assert page.locator("img,script").count() == 0
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    assert not external, "Unexpected dashboard network request"
                    page.close()
        finally:
            browser.close()
    print("Chromium smoke test passed at three widths in both color schemes.")


if __name__ == "__main__":
    main()
