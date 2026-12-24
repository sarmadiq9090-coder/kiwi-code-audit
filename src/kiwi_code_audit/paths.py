"""Bounded reads and safe identifiers. Paths from reports are data only."""
from __future__ import annotations
import os
import re
import stat
import unicodedata
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

SAFE_ID = re.compile(r"^[A-Za-z0-9_.:/-]{1,120}$")


def hazardous_text(value: str) -> bool:
    return any(unicodedata.category(ch) in {"Cc", "Cf", "Cs"} for ch in value)


def normalize_path(value: str, root: Path | None = None, uri: bool = False) -> str:
    if not isinstance(value, str) or not value or len(value) > 1000 or hazardous_text(value):
        raise ValueError("Unsupported source path")
    if uri:
        # Accept relative URI paths and local file URIs as identifiers only.
        # Never dereference a URI, remote authority or query/fragment.
        if "?" in value or "#" in value:
            raise ValueError("Unsupported source URI")
        parsed = urlsplit(value)
        if parsed.scheme:
            if parsed.scheme.lower() != "file" or parsed.netloc or not parsed.path.startswith("/"):
                raise ValueError("Unsupported source URI")
            if not value.lower().startswith("file:///") or parsed.path.startswith("//"):
                raise ValueError("Unsupported source URI")
            value = parsed.path
            if os.name == "nt" and re.match(r"^/[A-Za-z]:/", value):
                value = value[1:]
        elif parsed.netloc:
            raise ValueError("Unsupported source URI")
        if re.search(r"%(?![0-9A-Fa-f]{2})", value):
            raise ValueError("Invalid URI escaping")
        value = unquote(value, errors="strict")
    if "%" in value or hazardous_text(value):
        raise ValueError("Unsupported source path")
    value = value.replace("\\", "/")
    if value.startswith("//"):
        raise ValueError("Network path is outside source scope")
    if value.startswith("/") or re.match(r"^[A-Za-z]:/", value):
        if root is None:
            raise ValueError("Absolute path is outside source scope")
        # Platform-native absolute paths only, lexical containment, no file access.
        candidate = Path(value)
        if not candidate.is_absolute() or ".." in candidate.parts:
            raise ValueError("Absolute path is outside source scope")
        try:
            value = candidate.relative_to(root).as_posix()
        except ValueError:
            raise ValueError("Absolute path is outside source scope") from None
    p = PurePosixPath(value)
    if p.is_absolute() or ".." in p.parts or not p.parts or ":" in value or len(p.as_posix()) > 500:
        raise ValueError("Unsupported source path")
    return p.as_posix()


def is_link(path: Path) -> bool:
    # Windows directory junctions are reparse points, not always is_symlink().
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


class ReadLimitExceeded(ValueError):
    """A regular source is larger than the caller's bounded read budget."""


def read_fd(fd: int, before: os.stat_result, limit: int) -> bytes:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino):
        raise ValueError("File changed during open")
    if info.st_size > limit:
        raise ReadLimitExceeded("File exceeds byte limit")
    with os.fdopen(fd, "rb", closefd=False) as stream:
        data = stream.read(limit + 1)
    after = os.fstat(fd)
    if (info.st_size, info.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ValueError("File changed during read")
    if len(data) > limit:
        raise ReadLimitExceeded("File exceeds byte limit")
    return data


def safe_read(path: Path, limit: int) -> bytes:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or is_link(path):
        raise ValueError("Not a regular file")
    if before.st_size > limit:
        raise ReadLimitExceeded("File exceeds byte limit")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        return read_fd(fd, before, limit)
    finally:
        os.close(fd)


def read_under(root: Path, relative: Path, limit: int, root_identity: tuple[int, int]) -> bytes:
    if relative.is_absolute() or ".." in relative.parts or not relative.parts:
        raise ValueError("Invalid relative path")
    # On POSIX each component is opened relative to an anchored directory handle.
    if os.name == "posix" and hasattr(os, "O_NOFOLLOW") and os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        cur = os.open(root, flags)
        try:
            info = os.fstat(cur)
            if (info.st_dev, info.st_ino) != root_identity:
                raise ValueError("Root changed")
            for part in relative.parts[:-1]:
                new = os.open(part, flags, dir_fd=cur)
                os.close(cur)
                cur = new
            leaf = relative.name
            before = os.stat(leaf, dir_fd=cur, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("Not a regular file")
            if before.st_size > limit:
                raise ReadLimitExceeded("File exceeds byte limit")
            fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=cur)
            try:
                return read_fd(fd, before, limit)
            finally:
                os.close(fd)
        finally:
            os.close(cur)
    # Portable fallback checks every component and containment. Not a race-proof sandbox.
    info = root.stat()
    if (info.st_dev, info.st_ino) != root_identity or is_link(root):
        raise ValueError("Root changed")
    current = root
    for part in relative.parts:
        current = current / part
        if is_link(current):
            raise ValueError("Symlink or reparse point")
    if not current.resolve(strict=True).is_relative_to(root):
        raise ValueError("Path outside source scope")
    return safe_read(current, limit)


def resolve_project(root: Path, name: str) -> Path:
    if not isinstance(name, str) or not name or len(name) > 300 or "\\" in name or ":" in name or hazardous_text(name):
        raise ValueError("Use a relative project directory")
    relative = Path(name)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("Use a relative project directory")
    if not root.is_absolute() or not root.is_dir() or is_link(root):
        raise ValueError("Root must be a real absolute directory")
    root = root.resolve(strict=True)
    path = root
    for part in relative.parts:
        path = path / part
        if is_link(path):
            raise ValueError("Links are not permitted in project paths")
    path = path.resolve(strict=True)
    if not path.is_relative_to(root) or not path.is_dir():
        raise ValueError("Project is not inside the approved root")
    return path
