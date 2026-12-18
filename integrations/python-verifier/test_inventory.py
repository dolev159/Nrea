"""Standalone tests for complete and bounded artifact enumeration."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import verify_manifest as verifier


class Inventory(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        (self.root / verifier.MANIFEST_FILE).write_bytes(verifier.canonical_manifest_bytes([]))

    def assert_incomplete(self, path):
        report = verifier.verify_artifact(self.root)
        self.assertTrue(report["manifest_ok"])
        self.assertFalse(report["ok"])
        self.assertEqual(report["issues"][0]["kind"], "verification_incomplete")
        self.assertEqual(report["issues"][0]["path"], path)
        self.assertNotIn("private diagnostic", str(report))

    def test_unreadable_directory(self):
        directory = self.root / "nested"
        directory.mkdir()
        (directory / "extra.bin").touch()
        scan = os.scandir

        def selective_scan(path):
            if path == directory:
                raise PermissionError("private diagnostic")
            return scan(path)

        with mock.patch.object(os, "scandir", side_effect=selective_scan):
            self.assert_incomplete("nested")

    def test_entry_inspection_error(self):
        entry = mock.Mock(name="unreadable")
        entry.name = "extra.bin"
        entry.is_symlink.side_effect = OSError("private diagnostic")
        with mock.patch.object(os, "scandir") as scan:
            scan.return_value.__enter__.return_value = iter([entry])
            scan.return_value.__iter__.return_value = iter([entry])
            self.assert_incomplete("extra.bin")

    def test_directory_budget_counts_excluded_metadata_across_levels(self):
        directory = self.root / "nested"
        directory.mkdir()
        (self.root / "nrea-ignored").touch()
        with mock.patch.object(verifier, "MAX_WALK_ENTRIES", 3, create=True):
            self.assertTrue(verifier.verify_artifact(self.root)["ok"])
            (directory / "empty").mkdir()
            self.assert_incomplete("nested")

    def test_budget_stops_iteration_before_sorting(self):
        def entries():
            for name in ("nrea-first", "nrea-second"):
                entry = mock.Mock()
                entry.name = name
                yield entry
            self.fail("consumed beyond first over-budget entry")

        with mock.patch.object(verifier, "MAX_WALK_ENTRIES", 1, create=True), mock.patch.object(os, "scandir") as scan:
            scan.return_value.__enter__.return_value = entries()
            scan.return_value.__iter__.return_value = entries()
            self.assert_incomplete(".")
            scan.return_value.__exit__.assert_called_once()

    @unittest.skipUnless(os.name == "posix", "requires a byte-oriented filesystem")
    def test_non_utf8_filename_is_not_a_traceback(self):
        try:
            with open(os.fsencode(self.root) + b"/bad-\xff", "wb"):
                pass
        except OSError as exc:
            self.skipTest(f"filesystem rejected byte name: {exc.errno}")
        self.assert_incomplete(".")

    def test_out_of_tree_resolution_is_not_silently_ignored(self):
        extra = self.root / "extra"
        extra.touch()
        resolve = os.path.realpath

        def redirect(path):
            return str(self.root.parent / "outside") if Path(path) == extra else resolve(path)

        with mock.patch.object(os.path, "realpath", side_effect=redirect):
            self.assert_incomplete("extra")

    def test_skipped_git_directory_stays_excluded(self):
        directory = self.root / ".git"
        directory.mkdir()
        (directory / "config").touch()
        self.assertTrue(verifier.verify_artifact(self.root)["ok"])


if __name__ == "__main__":
    unittest.main()
