"""Hosted CI exercises the production runner on generated, trusted fixtures."""
from __future__ import annotations
import shutil
import sys
import tempfile
from pathlib import Path
from kiwi_code_audit.external_runner import run_static


def main():
    engine = sys.argv[1]
    executable = shutil.which(engine)
    if not executable:
        raise RuntimeError("Pinned analyzer not installed")
    with tempfile.TemporaryDirectory(prefix="kiwi-trusted-fixture-") as tmp:
        root = Path(tmp).resolve()
        (root / "example.py").write_text("import os\nimport subprocess\nsubprocess.run('echo demo', shell=True)\n",encoding="utf-8")
        # Invented nonfunctional token matching the public secret pattern.
        fake = "ghp_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2"
        if engine=="gitleaks":
            (root/"sample.txt.py").write_text("token = " + repr(fake) + "\n",encoding="utf-8")
        result = run_static(root,Path(executable).parent.resolve(),engines=[engine],isolated_runner=True)
        if not result["complete"]:
            raise RuntimeError(f"{engine} production runner incomplete: {result['reports'][0].get('runner_error','reported error')}")
        report = result["reports"][0]
        if not report["findings"]:
            raise RuntimeError(f"{engine} failed to find synthetic diagnostic")
        assert all("example.py" == f["path"] or "sample.txt.py" == f["path"] for f in report["findings"])
        assert fake not in str(result)
        assert result["release_eligible"] is False
        print(f"{engine} production static runner passed: {report['unique_results']} normalized findings")


if __name__=="__main__":main()
