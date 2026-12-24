"""Shared review metadata without dependencies on higher-level insights."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from .paths import is_link
from .planner import inventory


def envelope(kind: str, errors: Counter) -> dict:
    return {"schema_version": "1", "kind": kind, "complete": not errors,
            "incomplete_reasons": dict(sorted(errors.items())), "release_eligible": False}


def project_inventory(root: Path, max_entries: int = 10000):
    root = Path(root)
    if is_link(root) or not root.is_dir():
        raise ValueError("Invalid project root")
    root = root.resolve(strict=True)
    info = root.stat()
    observed = inventory(root, max_entries=max_entries)
    return root, (info.st_dev, info.st_ino), observed, Counter(observed["errors"])
