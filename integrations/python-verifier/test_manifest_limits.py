"""Standalone manifest parser and reporting controls."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import verify_manifest as verifier


class ManifestLimits(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.manifest = self.root / verifier.MANIFEST_FILE
        self.record = {"path": "app", "size": 0, "sha256": "a" * 64}
        self.data = json.loads(verifier.canonical_manifest_bytes([self.record]))

    def reject(self):
        self.manifest.write_text(json.dumps(self.data), encoding="ascii")
        result = verifier.verify_artifact(self.root)
        self.assertFalse(result["manifest_ok"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["issues"][0]["kind"], "manifest_invalid")
        return result["issues"]

    def test_over_limit_array_rejected_before_record_validation(self):
        self.data["files"].append(dict(self.record, path="other"))
        with mock.patch.object(verifier, "MAX_FILES", 1), mock.patch.object(verifier, "is_safe_manifest_path") as check:
            issues = self.reject()
        check.assert_not_called()
        self.assertIn("limit", issues[0]["detail"])

    def test_limit_is_inclusive(self):
        with mock.patch.object(verifier, "MAX_FILES", 1):
            self.assertEqual(verifier._parse_manifest(json.dumps(self.data).encode(), []), [self.record])

    def test_issue_limit_includes_header_errors(self):
        self.data.update(schema_version="unknown", files=[None] * 9)
        with mock.patch.object(verifier, "MAX_ISSUES", 3):
            self.assertEqual(len(self.reject()), 3)

    def test_unpaired_surrogate_is_not_a_sort_error(self):
        self.data["files"][0]["path"] = "bad-\ud800"
        self.reject()

    def test_unsupported_header_values_not_copied_to_issues(self):
        self.data.update(schema_version={"private marker": []}, algorithm="private marker")
        self.assertNotIn("private marker", str(self.reject()))

    def test_duplicate_key_name_not_copied_to_issues(self):
        self.manifest.write_bytes(b'{"private marker": 1, "private marker": 2}')
        result = verifier.verify_artifact(self.root)
        self.assertFalse(result["ok"])
        self.assertIn("duplicate", result["issues"][0]["detail"])
        self.assertNotIn("private marker", str(result))

    def test_trailing_line_break_is_not_a_digest(self):
        self.data["files"][0]["sha256"] += "\n"
        self.reject()


if __name__ == "__main__":
    unittest.main()
