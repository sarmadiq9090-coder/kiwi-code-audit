"""Canonical identity shared by declared inventory and advisory review."""
from __future__ import annotations

import re

PACKAGE = re.compile(r"[A-Za-z0-9@_.+/-]{1,150}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+!-]{0,99}\Z")


def _name(ecosystem, name):
    if not isinstance(name,str) or not PACKAGE.fullmatch(name):
        raise ValueError("Invalid package identity")
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+","-",name).lower()
    if ecosystem in {"nuget","composer"}:
        return name.lower()
    return name


