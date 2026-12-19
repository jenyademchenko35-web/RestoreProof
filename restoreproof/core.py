"""Read-only verification of quiescent, trusted-source snapshot directories."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import sqlite3
import stat
import tempfile
import zlib
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

CHUNK = 1024 * 1024
MAX_MANIFEST = 32 * CHUNK
DEFAULT_GZIP_LIMIT = 1024 * CHUNK
SCHEMA = "restoreproof/v1"
CHECKS = {"hash", "gzip", "sqlite"}


class CheckError(Exception):
    """Invalid manifest, unsafe snapshot or failed integrity check."""


def supported() -> None:
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
            and os.open in os.supports_dir_fd and os.listdir in os.supports_fd
            and os.stat in os.supports_dir_fd and os.stat in os.supports_follow_symlinks):
        raise CheckError("this platform lacks required descriptor-based filesystem support")


def validate_path(path: Any) -> str:
    if (not isinstance(path, str) or not path or "\\" in path
            or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in path)
            or any(p in {"", ".", ".."} for p in path.split("/"))):
        raise CheckError("invalid relative path")
    return path


def identity(st: os.stat_result) -> tuple[int, ...]:
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def dir_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def root_fd(root: str | Path) -> Iterator[int]:
    supported()
    fd = os.open(root, dir_flags())
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def open_relative(root: int, relative: str) -> Iterator[Any]:
    parts = validate_path(relative).split("/")
    directory = os.dup(root)
    fd = None
    try:
        for part in parts[:-1]:
            child = os.open(part, dir_flags(), dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise CheckError("not a regular file")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            yield stream
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory)


def inventory(root: int) -> dict[str, tuple[int, ...]]:
    """Collect exact regular-file inventory; refuse symlinks and special files."""
    result = {}

    def walk(directory: int, prefix: str, depth: int) -> None:
        if depth > 128:
            raise CheckError("directory nesting exceeds 128")
        for name in sorted(os.listdir(directory)):
            relative = validate_path(prefix + name)
            st = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                child = os.open(name, dir_flags(), dir_fd=directory)
                try:
                    if identity(os.fstat(child)) != identity(st):
                        raise CheckError(f"directory changed: {relative}")
                    walk(child, relative + "/", depth + 1)
                finally:
                    os.close(child)
            elif stat.S_ISREG(st.st_mode):
                result[relative] = identity(st)
            else:
                raise CheckError(f"symlink or special file: {relative}")

    walk(root, "", 0)
    return result


def sqlite_check(path: Path) -> None:
    with path.open("rb") as stream:
        if stream.read(16) != b"SQLite format 3\x00":
            raise CheckError("missing SQLite header")
    connection = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        rows = connection.execute("PRAGMA integrity_check").fetchall()
        if rows != [("ok",)]:
            raise CheckError("SQLite integrity_check failed")
    finally:
        connection.close()


def gzip_check(stream: Any, limit: int) -> None:
    stream.seek(0)
    if stream.read(2) != b"\x1f\x8b":
        raise CheckError("missing gzip header")
    stream.seek(0)
    total = 0
    with gzip.GzipFile(fileobj=stream, mode="rb") as source:
        while True:
            block = source.read(min(CHUNK, limit - total + 1))
            if not block:
                break
            total += len(block)
            if total > limit:
                raise CheckError("gzip expanded-byte limit exceeded")


def record(root: int, relative: str, check: str,
           expected_identity: tuple[int, ...], gzip_limit: int,
           expected: dict[str, Any] | None = None) -> dict[str, Any]:
    with open_relative(root, relative) as stream:
        if identity(os.fstat(stream.fileno())) != expected_identity:
            raise CheckError("file changed before inspection")
        digest, size = hashlib.sha256(), 0
        # A checked SQLite file is copied into a private temporary directory.
        # The input database is not opened by SQLite or modified.
        with tempfile.TemporaryDirectory(prefix="restoreproof-") if check == "sqlite" else _no_temp() as temp:
            if check == "sqlite":
                temp_path = Path(temp) / "snapshot.sqlite"
                target = temp_path.open("xb")
            else:
                target = None
            try:
                for block in iter(lambda: stream.read(CHUNK), b""):
                    size += len(block)
                    digest.update(block)
                    if target is not None:
                        target.write(block)
            finally:
                if target is not None:
                    target.close()
            if expected is not None:
                if size != expected["size"]:
                    raise CheckError("size mismatch")
                if digest.hexdigest() != expected["sha256"]:
                    raise CheckError("SHA-256 mismatch")
            if check == "sqlite":
                sqlite_check(temp_path)
            elif check == "gzip":
                gzip_check(stream, gzip_limit)
        if identity(os.fstat(stream.fileno())) != expected_identity or size != expected_identity[3]:
            raise CheckError("file changed during inspection")
    return {"path": relative, "size": size, "sha256": digest.hexdigest(), "check": check}


@contextmanager
def _no_temp() -> Iterator[None]:
    yield None


def reject_sidecars(paths: set[str], sqlite_paths: set[str]) -> None:
    for path in sqlite_paths:
        for suffix in ("-wal", "-shm", "-journal"):
            if path + suffix in paths:
                raise CheckError(f"SQLite sidecar present: {path + suffix}")


def create_manifest(root: str | Path, *, sqlite_paths: list[str] | None = None,
                    gzip_paths: list[str] | None = None,
                    gzip_limit: int = DEFAULT_GZIP_LIMIT) -> dict[str, Any]:
    if type(gzip_limit) is not int or gzip_limit < 1:
        raise CheckError("gzip limit must be a positive integer")
    sqlite_paths = [validate_path(p) for p in sqlite_paths or []]
    gzip_paths = [validate_path(p) for p in gzip_paths or []]
    selected = sqlite_paths + gzip_paths
    if len(set(selected)) != len(selected):
        raise CheckError("duplicate or conflicting validator selection")
    checks = {p: "sqlite" for p in sqlite_paths} | {p: "gzip" for p in gzip_paths}
    with root_fd(root) as fd:
        before = inventory(fd)
        if not before:
            raise CheckError("snapshot contains no regular files")
        if not set(checks) <= set(before):
            raise CheckError("selected validator path is missing")
        reject_sidecars(set(before), set(sqlite_paths))
        rows = [record(fd, p, checks.get(p, "hash"), before[p], gzip_limit) for p in sorted(before)]
        if inventory(fd) != before:
            raise CheckError("snapshot inventory changed during inspection")
    return parse_manifest(json.dumps({"schema": SCHEMA, "files": rows}).encode("utf-8"))


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise CheckError("duplicate JSON object key")
        result[key] = value
    return result


def parse_manifest(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_MANIFEST:
        raise CheckError("manifest exceeds size limit")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CheckError("invalid manifest JSON") from exc
    if (not isinstance(obj, dict) or set(obj) != {"schema", "files"} or obj["schema"] != SCHEMA
            or not isinstance(obj["files"], list) or not obj["files"]):
        raise CheckError("invalid manifest schema or empty file list")
    seen = set()
    for row in obj["files"]:
        if not isinstance(row, dict) or set(row) != {"path", "size", "sha256", "check"}:
            raise CheckError("invalid file record")
        path = validate_path(row["path"])
        if path in seen:
            raise CheckError("duplicate file path")
        seen.add(path)
        if type(row["size"]) is not int or row["size"] < 0:
            raise CheckError("invalid file size")
        if not isinstance(row["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
            raise CheckError("invalid SHA-256")
        if not isinstance(row["check"], str) or row["check"] not in CHECKS:
            raise CheckError("unknown check type")
    return obj


def read_manifest(path: str | Path) -> dict[str, Any]:
    supported()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise CheckError("manifest must be a regular file")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            return parse_manifest(stream.read(MAX_MANIFEST + 1))
    finally:
        if fd is not None:
            os.close(fd)


def verify_manifest(root: str | Path, manifest: dict[str, Any], *,
                    gzip_limit: int = DEFAULT_GZIP_LIMIT) -> dict[str, Any]:
    # Validate direct library callers as strictly as the command line.
    if type(gzip_limit) is not int or gzip_limit < 1:
        raise CheckError("gzip limit must be a positive integer")
    manifest = parse_manifest(json.dumps(manifest).encode("utf-8"))
    rows = {r["path"]: r for r in manifest["files"]}
    errors = []
    checked = 0
    with root_fd(root) as fd:
        before = inventory(fd)
        for missing in sorted(set(rows) - set(before)):
            errors.append({"path": missing, "error": "missing file"})
        for extra in sorted(set(before) - set(rows)):
            errors.append({"path": extra, "error": "unexpected file"})
        reject_sidecars(set(before), {p for p, r in rows.items() if r["check"] == "sqlite"})
        for path in sorted(set(rows) & set(before)):
            expected = rows[path]
            try:
                record(fd, path, expected["check"], before[path], gzip_limit, expected=expected)
                checked += 1
            except (CheckError, OSError, EOFError, sqlite3.Error, zlib.error) as exc:
                errors.append({"path": path, "error": str(exc)})
        if inventory(fd) != before:
            errors.append({"path": ".", "error": "snapshot inventory changed during inspection"})
    return {"verified": not errors, "expected": len(rows), "checked": checked, "errors": errors}
