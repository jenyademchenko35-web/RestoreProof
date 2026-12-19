from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from restoreproof import core


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "snapshot"
        self.root.mkdir()
        (self.root / "hello.txt").write_bytes(b"hello")
        (self.root / "nested").mkdir()
        (self.root / "nested" / "empty").write_bytes(b"")

    def make_sqlite(self):
        path = self.root / "sample.sqlite"
        with sqlite3.connect(path) as con:
            con.execute("CREATE TABLE example (name TEXT)")
            con.execute("INSERT INTO example VALUES ('synthetic')")
        con.close()
        return path

    def make_gzip(self):
        path = self.root / "sample.gz"
        path.write_bytes(gzip.compress(b"synthetic data", mtime=0))
        return path

    def manifest(self, **kw):
        return core.create_manifest(self.root, **kw)

    def verify(self, manifest, **kw):
        return core.verify_manifest(self.root, manifest, **kw)

    def test_roundtrip(self):
        m = self.manifest()
        self.assertEqual(self.verify(m), {"verified": True, "expected": 2, "checked": 2, "errors": []})

    def test_deterministic(self):
        self.assertEqual(self.manifest(), self.manifest())

    def test_empty_file_digest(self):
        self.assertEqual(self.manifest()["files"][1]["sha256"], hashlib.sha256(b"").hexdigest())

    def test_unicode_and_spaces(self):
        (self.root / "данные test.txt").write_bytes(b"test")
        self.assertTrue(self.verify(self.manifest())["verified"])

    def test_same_size_corruption(self):
        m = self.manifest()
        (self.root / "hello.txt").write_bytes(b"HELLO")
        self.assertEqual(self.verify(m)["errors"][0]["error"], "SHA-256 mismatch")

    def test_size_corruption(self):
        m = self.manifest()
        (self.root / "hello.txt").write_bytes(b"longer")
        self.assertEqual(self.verify(m)["errors"][0]["error"], "size mismatch")

    def test_missing_and_extra(self):
        m = self.manifest()
        (self.root / "hello.txt").unlink()
        (self.root / "other").write_bytes(b"unexpected")
        self.assertEqual({e["error"] for e in self.verify(m)["errors"]}, {"missing file", "unexpected file"})

    def test_symlink_file(self):
        (self.root / "link").symlink_to(self.root / "hello.txt")
        with self.assertRaises(core.CheckError):
            self.manifest()

    def test_symlink_dir(self):
        (self.root / "link").symlink_to(self.root / "nested", target_is_directory=True)
        with self.assertRaises(core.CheckError):
            self.manifest()

    def test_root_symlink(self):
        link = self.root.parent / "link"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            core.create_manifest(link)

    def test_fifo(self):
        os.mkfifo(self.root / "fifo")
        with self.assertRaises(core.CheckError):
            self.manifest()

    def test_symlink_after_manifest(self):
        m = self.manifest()
        (self.root / "hello.txt").unlink()
        (self.root / "hello.txt").symlink_to("/etc/passwd")
        with self.assertRaises(core.CheckError):
            self.verify(m)

    def test_invalid_relative_paths(self):
        for path in ("", "/etc/passwd", "../hello", "nested/../hello", "./hello", "nested//file",
                     "nested/", "a\\b", "a\x00b", "a\nb", "\ud800"):
            with self.subTest(path=repr(path)):
                with self.assertRaises(core.CheckError):
                    core.validate_path(path)

    def test_duplicate_path(self):
        m = self.manifest()
        m["files"].append(m["files"][0])
        with self.assertRaises(core.CheckError):
            self.verify(m)

    def test_duplicate_json_key(self):
        with self.assertRaises(core.CheckError):
            core.parse_manifest(b'{"schema":"restoreproof/v1","schema":"other","files":[]}')

    def test_invalid_size(self):
        for value in (True, -1, 1.0, "5"):
            m = self.manifest()
            m["files"][0]["size"] = value
            with self.subTest(size=value), self.assertRaises(core.CheckError):
                self.verify(m)

    def test_bad_hash(self):
        m = self.manifest()
        m["files"][0]["sha256"] = "not a hash"
        with self.assertRaises(core.CheckError):
            self.verify(m)

    def test_bad_check(self):
        m = self.manifest()
        m["files"][0]["check"] = []
        with self.assertRaises(core.CheckError):
            self.verify(m)

    def test_unknown_schema(self):
        m = self.manifest()
        m["schema"] = "restoreproof/v2"
        with self.assertRaises(core.CheckError):
            self.verify(m)

    def test_gzip_and_sqlite(self):
        self.make_gzip()
        self.make_sqlite()
        m = self.manifest(gzip_paths=["sample.gz"], sqlite_paths=["sample.sqlite"])
        before = {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()}
        self.assertTrue(self.verify(m)["verified"])
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()})

    def test_gzip_crc_corruption_even_with_matching_hash(self):
        p = self.make_gzip()
        data = bytearray(p.read_bytes())
        data[-8] ^= 1
        p.write_bytes(data)
        m = self.manifest()
        next(r for r in m["files"] if r["path"] == p.name)["check"] = "gzip"
        self.assertFalse(self.verify(m)["verified"])

    def test_gzip_truncated(self):
        p = self.make_gzip()
        p.write_bytes(p.read_bytes()[:-3])
        with self.assertRaises(EOFError):
            self.manifest(gzip_paths=[p.name])

    def test_gzip_empty_input(self):
        p = self.make_gzip()
        p.write_bytes(b"")
        with self.assertRaises(core.CheckError):
            self.manifest(gzip_paths=[p.name])

    def test_gzip_limit(self):
        self.make_gzip()
        m = self.manifest(gzip_paths=["sample.gz"])
        self.assertFalse(self.verify(m, gzip_limit=3)["verified"])
        with self.assertRaises(core.CheckError):
            self.manifest(gzip_paths=["sample.gz"], gzip_limit=3)

    def test_bad_sqlite_with_matching_hash(self):
        p = self.make_sqlite()
        p.write_bytes(b"SQLite format 3\x00" + b"\x00" * 100)
        m = self.manifest()
        next(r for r in m["files"] if r["path"] == p.name)["check"] = "sqlite"
        self.assertFalse(self.verify(m)["verified"])

    def test_sqlite_non_database(self):
        with self.assertRaises(core.CheckError):
            self.manifest(sqlite_paths=["hello.txt"])

    def test_sqlite_sidecar(self):
        p = self.make_sqlite()
        m = self.manifest(sqlite_paths=[p.name])
        (self.root / (p.name + "-wal")).write_bytes(b"wal")
        with self.assertRaises(core.CheckError):
            self.verify(m)
        with self.assertRaises(core.CheckError):
            self.manifest(sqlite_paths=[p.name])

    def test_validator_missing(self):
        with self.assertRaises(core.CheckError):
            self.manifest(gzip_paths=["absent.gz"])

    def test_validator_conflict(self):
        with self.assertRaises(core.CheckError):
            self.manifest(gzip_paths=["hello.txt"], sqlite_paths=["hello.txt"])

    def test_detect_file_replaced_after_inventory(self):
        original = core.record

        def replace_then_record(fd, relative, *args, **kwargs):
            if relative == "hello.txt":
                p = self.root / relative
                p.unlink()
                p.write_bytes(b"hello")
            return original(fd, relative, *args, **kwargs)

        with patch.object(core, "record", side_effect=replace_then_record):
            with self.assertRaises(core.CheckError):
                self.manifest()

    def test_detect_addition_during_inventory(self):
        original = core.record

        def add_then_record(fd, relative, *args, **kwargs):
            output = original(fd, relative, *args, **kwargs)
            if relative == "hello.txt":
                (self.root / "late").write_bytes(b"late")
            return output

        with patch.object(core, "record", side_effect=add_then_record):
            with self.assertRaises(core.CheckError):
                self.manifest()

    def test_empty_snapshot(self):
        (self.root / "hello.txt").unlink()
        (self.root / "nested" / "empty").unlink()
        with self.assertRaises(core.CheckError):
            self.manifest()

    def test_cli(self):
        cmd = [sys.executable, "-m", "restoreproof"]
        create = subprocess.run(cmd + ["create", str(self.root)], capture_output=True)
        self.assertEqual(create.returncode, 0, create.stderr)
        path = self.root.parent / "manifest.json"
        path.write_bytes(create.stdout)
        self.assertEqual(json.loads(create.stdout)["schema"], core.SCHEMA)
        verify = subprocess.run(cmd + ["verify", str(self.root), str(path)], capture_output=True)
        self.assertEqual(verify.returncode, 0, verify.stderr)
        (self.root / "hello.txt").write_bytes(b"fake!")
        fail = subprocess.run(cmd + ["verify", str(self.root), str(path)], capture_output=True)
        self.assertEqual(fail.returncode, 1, fail.stderr)
        self.assertFalse(json.loads(fail.stdout)["verified"])
        path.write_text("{}")
        invalid = subprocess.run(cmd + ["verify", str(self.root), str(path)], capture_output=True)
        self.assertEqual(invalid.returncode, 2)
        self.assertEqual(invalid.stdout, b"")

    def test_manifest_symlink(self):
        path = self.root.parent / "manifest"
        path.write_text(json.dumps(self.manifest()))
        link = self.root.parent / "link"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            core.read_manifest(link)


if __name__ == "__main__":
    unittest.main()
