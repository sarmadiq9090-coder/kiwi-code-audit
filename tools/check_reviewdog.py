"""Feed a generated Kiwi report to the real pinned Reviewdog parser."""
import json
import subprocess
import tempfile
from pathlib import Path
from kiwi_code_audit.policy import apply_policy
from kiwi_code_audit.render import render_rdjson
from kiwi_code_audit.scanner import scan_project


def main():
    with tempfile.TemporaryDirectory(prefix="kiwi-rd-fixture-") as tmp:
        root=Path(tmp)
        (root/"example.py").write_text("eval('1')\n",encoding="utf-8")
        report=render_rdjson(apply_policy(scan_project(root),{}))
        assert report["diagnostics"]
        process=subprocess.run(["reviewdog","-f=rdjson","-reporter=local","-filter-mode=nofilter","-fail-level=error"],
                               input=json.dumps(report).encode(),cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
        if process.returncode!=1 or b"example.py" not in process.stdout+process.stderr:
            raise RuntimeError("Reviewdog did not parse and gate the expected diagnostic")
        print("Reviewdog RDJSON import and error gate verified")


if __name__=="__main__":main()
