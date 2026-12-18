"""Standalone filesystem regressions; no Rust build or signing key needed."""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import verify_manifest as verifier


class InputIdentity(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "input"
        self.other = self.path.with_name("replacement")
        self.path.write_bytes(b"a" * 64)
        self.other.write_bytes(b"b" * 64)

    def replace_after_inspection(self):
        inspect = os.lstat

        def replace(path):
            result = inspect(path)
            self.other.replace(self.path)
            return result

        return mock.patch.object(verifier.os, "lstat", side_effect=replace)

    def test_public_key_cannot_change_between_inspection_and_open(self):
        with self.replace_after_inspection(), self.assertRaisesRegex(OSError, "changed"):
            verifier.load_public_key_hex(str(self.path))

    def test_manifest_cannot_change_between_inspection_and_open(self):
        with self.replace_after_inspection(), self.assertRaisesRegex(OSError, "changed"):
            verifier._read_regular_bounded(self.path, 64, "manifest")

    def test_payload_cannot_change_between_inspection_and_open(self):
        with self.replace_after_inspection(), self.assertRaisesRegex(OSError, "changed"):
            verifier._hash_file(self.path, 64)

    @unittest.skipUnless(os.name == "posix", "requires replacing an open file")
    def test_change_during_hash_is_rejected(self):
        digest = mock.Mock()
        digest.update.side_effect = lambda chunk: self.other.replace(self.path)
        with mock.patch.object(verifier.hashlib, "sha256", return_value=digest):
            with self.assertRaisesRegex(OSError, "changed"):
                verifier._hash_file(self.path, 64)
        digest.update.assert_called_once()

    def test_unreadable_extra_file_cannot_pass_an_empty_manifest(self):
        root = self.path.parent
        (root / verifier.MANIFEST_FILE).write_bytes(verifier.canonical_manifest_bytes([]))
        with mock.patch.object(verifier, "_hash_file", side_effect=OSError("file changed")):
            result = verifier.verify_artifact(root)
        self.assertTrue(result["manifest_ok"])
        self.assertFalse(result["ok"])
        self.assertIn("file changed", result["issues"][0]["detail"])

    def test_stable_files_and_limits(self):
        data = self.path.read_bytes()
        self.assertEqual(verifier._read_regular_bounded(self.path, 64, "signature"), data)
        self.assertEqual(verifier._hash_file(self.path, 64), (64, hashlib.sha256(data).hexdigest()))
        with self.assertRaisesRegex(OSError, "size limit"):
            verifier._read_regular_bounded(self.path, 63, "signature")
        with self.assertRaises(OverflowError):
            verifier._hash_file(self.path, 63)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX FIFOs")
    def test_fifo_replacement_uses_nonblocking_open(self):
        self.other.unlink()
        os.mkfifo(self.other)
        real_open = os.open

        def safe_open(path, flags):
            self.assertTrue(flags & os.O_NONBLOCK)
            return real_open(path, flags)

        with self.replace_after_inspection(), mock.patch.object(os, "open", side_effect=safe_open):
            with self.assertRaises(OSError):
                verifier._hash_file(self.path, 64)


if __name__ == "__main__":
    unittest.main()
