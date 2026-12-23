"""Build two offline wheels, then verify reproducibility and archive integrity."""
from __future__ import annotations
import base64
import csv
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def build(dest):
    env = dict(os.environ, SOURCE_DATE_EPOCH="1704067200")
    subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-index", "--no-deps",
                    "--no-build-isolation", "-w", str(dest), str(ROOT)],
                   check=True, env=env, timeout=180)
    wheels = list(dest.glob("*.whl"))
    require(len(wheels) == 1, "Expected exactly one wheel")
    return wheels[0]


def inspect(wheel):
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        require(len(names) == len(set(names)), "Duplicate archive entry")
        for name in names:
            path = PurePosixPath(name)
            require(not path.is_absolute() and ".." not in path.parts and "\\" not in name, "Unsafe archive entry")
        for kind in ("report", "policy", "batch", "checks", "changes", "advisor", "insights"):
            require(f"kiwi_code_audit/schemas/{kind}.schema.json" in names, "Missing packaged schema")
        records = [n for n in names if n.endswith(".dist-info/RECORD")]
        require(len(records) == 1, "Missing or duplicate RECORD")
        record = records[0]
        rows = list(csv.reader(io.StringIO(z.read(record).decode("utf-8"))))
        require(all(len(row) == 3 for row in rows), "Invalid RECORD row")
        require(len(rows) == len(names) and {r[0] for r in rows} == set(names), "RECORD coverage mismatch")
        for name, digest, size in rows:
            if name == record:
                require(digest == size == "", "Invalid RECORD self-entry")
                continue
            data = z.read(name)
            computed = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
            require(computed == digest and str(len(data)) == size, "RECORD digest or size mismatch")


def main():
    with tempfile.TemporaryDirectory(prefix="kiwi-package-") as tmp:
        base = Path(tmp)
        a, b = build(base / "a"), build(base / "b")
        require(a.read_bytes() == b.read_bytes(), "Wheels are not byte-identical")
        inspect(a)
        env = base / "venv"
        subprocess.run([sys.executable, "-m", "venv", str(env)], check=True, timeout=180)
        python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        subprocess.run([str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(a)], check=True, timeout=180)
        subprocess.run([str(python), "-m", "unittest", "discover", "-s", str(ROOT / "tests"), "-q"],
                       cwd=base, check=True, timeout=180)
        print("Reproducible wheel, RECORD, packaged schemas and clean install verified.")
        print("SHA256:", hashlib.sha256(a.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
