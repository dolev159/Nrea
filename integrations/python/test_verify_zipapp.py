import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipapp
import zipfile

import verify_zipapp as gate


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ZipappTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.archive = self.root / "private.pyz"
        self.inventory = self.root / "private.json"
        self.files = {"__main__.py": b"raise RuntimeError('do not run')", "pkg/private.py": b"VALUE = 42\n"}
        self.expected = {name: digest(data) for name, data in self.files.items()}
        self.inventory.write_text(json.dumps(self.expected))
        self.build()

    def build(self, extra=(), method=zipfile.ZIP_STORED):
        with warnings.catch_warnings(), zipfile.ZipFile(self.archive, "w", compression=method) as archive:
            warnings.simplefilter("ignore", UserWarning)
            for name, data in [*self.files.items(), *extra]:
                archive.writestr(name, data)

    def check(self, error=None, pin=None):
        report = gate.verify_zipapp(self.archive, self.inventory, pin)
        self.assertEqual(report.get("error"), error)
        self.assertIs(report["ok"], error is None)
        self.assertEqual(report["files_verified"], 0 if error else len(self.expected))
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("RuntimeError", json.dumps(report))
        return report

    def test_cpython_directory_and_shebang(self):
        source = self.root / "source"
        (source / "pkg").mkdir(parents=True)
        for name, data in self.files.items():
            (source / name).write_bytes(data)
        for compressed in (True, False):
            for interpreter in (None, "/usr/bin/env python3"):
                zipapp.create_archive(source, self.archive, interpreter=interpreter, compressed=compressed)
                self.assertIsNone(self.check()["pin_matched"])
                self.assertTrue(self.check(pin=digest(self.archive.read_bytes()))["pin_matched"])
        zipapp.create_archive(source, self.archive, interpreter="/other")
        self.check("invalid_directory")

    def test_pin_and_inventory_are_independent(self):
        self.files["__main__.py"] = b"pass"
        self.build()
        self.assertTrue(self.check("digest_mismatch", digest(self.archive.read_bytes()))["pin_matched"])
        self.archive.write_bytes(b"not a zip")
        self.assertFalse(self.check("pin_mismatch", "0" * 64)["pin_matched"])
        self.check("invalid_pin", "UPPER")
        self.check("invalid_archive")

    def test_exact_inventory(self):
        for name in [".env", "../secret", "pkg//private.py", "pkg/PRIVATE.py", "__main__.pyc"]:
            self.build([(name, b"extra")])
            self.check("unexpected_file")
        self.build([("unlisted/", b"")])
        self.check("unexpected_directory")
        self.build([("pkg/", b"hidden")])
        self.check("unexpected_directory")
        self.build([("__main__.py", b"pass")])
        self.check("ambiguous_member")
        del self.files["pkg/private.py"]
        self.build()
        self.check("missing_file")

    def test_strict_json_and_entry_point(self):
        for data in (b"\xff", b"[]", b"{}", b"null", b'{"a": false}', b"[" * 2000,
                     b'{"__main__.py":"' + b"0" * 64 + b'",' + self.inventory.read_bytes()[1:]):
            self.inventory.write_bytes(data)
            self.check("invalid_inventory")
        self.inventory.write_text(json.dumps({"pkg/private.py": "0" * 64}))
        self.check("missing_entry_point")

    def test_policy_names_and_digests(self):
        for name in ("../x", "pkg//b", "pkg", "PKG/b", "pkg/Private.py", "/a", "a\\b", "a:b", "a.", "a/" * 33 + "b"):
            self.inventory.write_text(json.dumps({**self.expected, name: "0" * 64}))
            self.check("invalid_inventory")
        for wrong in ("", "A" * 64, 1, [1], None):
            self.inventory.write_text(json.dumps({**self.expected, "x": wrong}))
            self.check("invalid_inventory")

    def test_budgets(self):
        self.build([("pkg/", b"")])
        for setting, limit, reason in [("MAX_ARCHIVE", 1, "archive_limit"), ("MAX_FILES", 1, "invalid_inventory"),
                                       ("MAX_FILES", 2, "directory_limit"), ("MAX_DIRECTORY", 1, "directory_limit"),
                                       ("MAX_MEMBER", 1, "expanded_limit"), ("MAX_EXPANDED", 32, "expanded_limit")]:
            with self.subTest(setting=setting), patch.object(gate.bounds, setting, limit):
                self.check(reason)
        with patch.object(gate, "MAX_INVENTORY", 1):
            self.check("archive_limit")

    def test_member_types(self):
        self.build(method=zipfile.ZIP_BZIP2)
        self.check("unsupported_member")
        member = zipfile.ZipInfo("pkg/private.py")
        member.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.build([(member, self.files.pop(member.filename))])
        self.check("not_regular_member")

    def test_linked_inputs(self):
        link = self.root / "link"
        for path in [self.archive, self.inventory]:
            try:
                link.symlink_to(path)
            except OSError:
                self.skipTest("symlink creation unavailable")
            args = (link, self.inventory) if path == self.archive else (self.archive, link)
            self.assertEqual(gate.verify_zipapp(*args)["error"], "linked_input")
            link.unlink()

    def test_corruption_and_header_mismatch(self):
        raw = self.archive.read_bytes()
        self.archive.write_bytes(raw.replace(b"private.py", b"changed.py", 1))
        self.check("header_mismatch")
        self.archive.write_bytes(raw.replace(b"VALUE", b"OTHER"))
        self.check("invalid_payload")
        self.archive.write_bytes(raw + b"tail")
        self.check("unsupported_directory")
        self.build(method=zipfile.ZIP_DEFLATED)
        raw = bytearray(self.archive.read_bytes())
        with zipfile.ZipFile(self.archive) as archive:
            item = archive.getinfo("__main__.py")
        raw[30 + len(item.filename) + item.compress_size - 1] = 255
        self.archive.write_bytes(raw)
        self.assertIn(gate.verify_zipapp(self.archive, self.inventory)["error"], ("invalid_archive", "invalid_deflate"))

    def test_cli_exits(self):
        for args, status in [([], 0), (["--sha256", "0" * 64], 1), (["--sha256", "bad"], 2),
                             (["--inventory", self.root / "missing"], 2)]:
            proc = subprocess.run([sys.executable, gate.__file__, self.archive, "--inventory", self.inventory, *args],
                                  capture_output=True, timeout=10)
            self.assertEqual(proc.returncode, status)
            self.assertIs(json.loads(proc.stdout)["ok"], status == 0)
            self.assertNotIn(b"private", proc.stdout)
            self.assertFalse(proc.stderr)


if __name__ == "__main__":
    unittest.main()
