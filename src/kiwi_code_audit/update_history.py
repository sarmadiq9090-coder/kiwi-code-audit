"""One explicitly authorized OSV refresh, with append-only local history.

Designed for an operator's existing scheduler and a trusted history directory,
not a background daemon. No code download or execution.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from pathlib import Path

from .adapters import read_json
from .paths import is_link
from .security import osv_online, _compare_osv, _watch_rows

MAX_ENTRIES = 1000
MAX_PREVIOUS = 30
MAX_HISTORY_BYTES = 8 * 1024 * 1024


def _previous(history: Path, prefix: str) -> dict | None:
    names = []
    pattern = re.compile(re.escape(prefix) + r"[0-9]{20}-[0-9a-f]{32}\.json\Z")
    with os.scandir(history) as entries:
        for index, entry in enumerate(entries):
            if index >= MAX_ENTRIES:
                raise ValueError("History entry limit; archive old reports")
            if pattern.fullmatch(entry.name):
                names.append(entry.name)
    for name in sorted(names, reverse=True)[:MAX_PREVIOUS]:
        document = read_json(history / name, MAX_HISTORY_BYTES)
        if (not isinstance(document, dict) or document.get("kind") != "osv_watch"
            or document.get("schema_version") != "1"
            or document.get("release_eligible") is not False):
            raise ValueError("Invalid history document")
        current = document["current"]
        if (not isinstance(current, dict) or current.get("kind") != "live_osv_review"
            or current.get("schema_version") != "1"
            or current.get("release_eligible") is not False):
            raise ValueError("Invalid history snapshot")
        if current.get("complete") is True:
            _watch_rows(current)
            return current
        if (current.get("complete") is not False
            or current.get("result") != "incomplete"
            or not isinstance(current.get("incomplete_reasons"), dict)
            or not current["incomplete_reasons"]):
            raise ValueError("Invalid incomplete history snapshot")
    if len(names) > MAX_PREVIOUS:
        raise ValueError("No complete recent history; archive or review old reports")
    return None


def refresh_osv(root: Path, history: Path, allow_network: bool = False) -> dict:
    """Preserve every attempt; use the newest valid complete *current* snapshot.

    A changed inventory is incomplete for comparison on that run. Its complete
    current query can seed the next comparison, never imply fixed advisories.
    Corrupt history or concurrent execution fails before querying the service.
    """
    if allow_network is not True:
        raise ValueError("Explicit network authorization required")
    root, history = Path(root), Path(history)
    if is_link(root) or is_link(history) or not root.is_dir() or not history.is_dir():
        raise ValueError("Select existing real project and history directories")
    root, history = root.resolve(strict=True), history.resolve(strict=True)
    if history.is_relative_to(root) or root.is_relative_to(history):
        raise ValueError("History must be a separate trusted directory")
    # Hash the canonical path so projects cannot accidentally share a baseline.
    # This is a local namespace, not a cryptographically authenticated identity.
    project_key = hashlib.sha256(os.fsencode(os.path.normcase(str(root)))).hexdigest()
    prefix = "osv-" + project_key + "-"
    lock = history / (prefix + "refresh.lock")
    # Existing lock means no service request. Stale locks require operator review.
    with lock.open("x", encoding="ascii") as stream:
        stream.write("OSV refresh in progress\n")
    try:
        previous = _previous(history, prefix)
        current = osv_online(root, allow_network=True)
        result = _compare_osv(current, previous)
        raw = (json.dumps(result, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
        if len(raw) > MAX_HISTORY_BYTES:
            raise ValueError("History report limit")
        path = history / (prefix + f"{time.time_ns():020d}-" + uuid.uuid4().hex + ".json")
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        return result
    finally:
        lock.unlink()
