import base64
import csv
import hashlib
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

import verify_wheel as verifier


INFO = "demo-1.dist-info/"
RECORD = INFO + "RECORD"


def row(name, data):
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return [name, "sha256=" + digest, str(len(data))]


class WheelTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name).resolve() / "fixture.whl"
        self.source = "pkg/café,private.py"
        self.members = {
            self.source: b"raise RuntimeError('must not run')",
            "pkg/test.pyc": b"\x00\xff",
            INFO + "WHEEL": b"Wheel-Version: 1.0\n",
            INFO + "METADATA": b"Name: demo\nVersion: 1\n",
        }
        self.rows = [row(name, data) for name, data in self.members.items()] + [[RECORD, "", ""]]

    def write(self, extra=None, raw=None, method=zipfile.ZIP_DEFLATED):
        text = io.StringIO(newline="")
        csv.writer(text).writerows(self.rows)
        replace = None
        if isinstance(extra, str) and "\\" in extra:
            # zipfile.writestr normalizes backslashes on Windows; patch the raw
            # archive name so the verifier sees the same bytes on every host.
            replace = (extra.replace("\\", "/").encode(), extra.encode())
            extra = replace[0].decode()
        with zipfile.ZipFile(self.path, "w", compression=method) as archive:
            for name, data in self.members.items():
                archive.writestr(name, data)
            archive.writestr(RECORD, text.getvalue() if raw is None else raw)
            if extra is not None:
                archive.writestr(extra, b"x")
        if replace is not None:
            data = self.path.read_bytes()
            self.path.write_bytes(data.replace(*replace))

    def rejected(self, reason):
        result = verifier.verify_wheel(self.path)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], reason)
        self.assertEqual(result["files_verified"], 0)
        self.assertNotIn("private", json.dumps(result))

    def test_valid_csv_and_pin(self):
        for method in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED):
            self.write(method=method)
            pin = hashlib.sha256(self.path.read_bytes()).hexdigest()
            result = verifier.verify_wheel(self.path, pin)
            self.assertTrue(result["ok"] and result["pin_matched"])
            self.assertEqual(result["files_verified"], 4)
            self.assertEqual(result["python_sources"], 1)
            self.assertEqual(result["bytecode_files"], 1)
            self.assertNotIn("private", json.dumps(result))

    def test_modified_payload_then_rewritten_inventory(self):
        self.write()
        pin = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.members[self.source] = b"x" * len(self.members[self.source])
        self.write()
        self.rejected("digest_mismatch")
        self.rows[0] = row(self.source, self.members[self.source])
        self.write()
        result = verifier.verify_wheel(self.path)
        self.assertTrue(result["ok"])
        self.assertIsNone(result["pin_matched"])
        self.assertEqual(verifier.verify_wheel(self.path, pin)["error"], "pin_mismatch")

    def test_inventory_must_be_exact(self):
        self.write(extra="unlisted.py")
        self.rejected("incomplete_record")
        self.rows.append(self.rows[0])
        self.write()
        self.rejected("unexpected_record")
        self.rows.pop()
        self.members.pop(self.source)
        self.write()
        self.rejected("unexpected_record")

    def test_record_format(self):
        for raw, reason in [(b"\xff", "invalid_archive"), (b"only,two", "record_columns"),
                            (b'"unterminated', "invalid_archive"), (b"", "incomplete_record")]:
            self.write(raw=raw)
            self.rejected(reason)
        self.rows[-1][-1] = "0"
        self.write()
        self.rejected("record_self_entry")

    def test_digest_and_size_syntax(self):
        for field, value, reason in [(1, "", "unsupported_digest"), (1, "md5=abc", "unsupported_digest"),
                                     (1, self.rows[0][1] + "=", "unsupported_digest"), (2, "0", "size_mismatch")]:
            self.rows[0] = row(self.source, self.members[self.source])
            self.rows[0][field] = value
            self.write()
            self.rejected(reason)

    def test_duplicate_and_ambiguous_paths(self):
        for name in [self.source, self.source.upper(), "pkg/cafe\u0301,private.py"]:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                self.write(extra=name)
            self.rejected("duplicate_path")
        for name in ["../file", "pkg//file", "/file", "dir\\file", "file.", "file:alt", "./file"]:
            self.write(extra=name)
            self.rejected("invalid_path")

    def test_non_regular_member_and_metadata(self):
        link = zipfile.ZipInfo("link")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.write(extra=link)
        self.rejected("not_regular_member")
        self.write(extra="another.dist-info/WHEEL")
        self.rejected("metadata_directory")
        self.members.pop(INFO + "METADATA")
        self.write()
        self.rejected("missing_metadata")

    def test_limits_apply_before_scoring(self):
        self.write()
        for limit, reason in [("MAX_ARCHIVE", "archive_limit"), ("MAX_DIRECTORY", "directory_limit"),
                              ("MAX_RECORD", "record_limit"), ("MAX_MEMBER", "expanded_limit"),
                              ("MAX_EXPANDED", "expanded_limit"), ("MAX_FILES", "directory_limit")]:
            with self.subTest(limit=limit), patch.object(verifier, limit, 1):
                self.rejected(reason)

    def test_corrupt_and_truncated_archives(self):
        self.write(method=zipfile.ZIP_STORED)
        raw = self.path.read_bytes()
        for invalid in [b"", raw[:-1], raw.replace(b"RuntimeError", b"ChangedError")]:
            self.path.write_bytes(invalid)
            self.rejected("invalid_archive" if invalid != raw[:-1] else "unsupported_directory")

    def test_linked_input_and_ancestor(self):
        self.write()
        link = self.path.with_name("link")
        try:
            link.symlink_to(self.path)
        except OSError:
            self.skipTest("symlink creation unavailable")
        self.assertEqual(verifier.verify_wheel(link)["error"], "linked_input")
        link.unlink()
        link.symlink_to(self.path.parent, target_is_directory=True)
        self.assertEqual(verifier.verify_wheel(link / self.path.name)["error"], "linked_input")

    def test_reject_unsupported_directory_and_member(self):
        self.write()
        with zipfile.ZipFile(self.path, "a") as archive:
            archive.comment = b"archive comment"
        self.rejected("unsupported_directory")
        self.write(method=zipfile.ZIP_BZIP2)
        self.rejected("unsupported_member")

    def test_cli_exits_and_redaction(self):
        self.write()
        for args, code in [([], 0), (["--sha256", "0" * 64], 1), (["--sha256", "bad"], 2)]:
            proc = subprocess.run([sys.executable, verifier.__file__, self.path, *args],
                                  capture_output=True, timeout=10)
            self.assertEqual(proc.returncode, code)
            self.assertIs(json.loads(proc.stdout)["ok"], code == 0)
            self.assertNotIn(b"private", proc.stdout)
            self.assertNotIn(b"fixture.whl", proc.stdout)
            self.assertFalse(proc.stderr)


if __name__ == "__main__":
    unittest.main()
