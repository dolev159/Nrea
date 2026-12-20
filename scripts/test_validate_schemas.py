#!/usr/bin/env python3
"""Regression tests for scripts/validate-schemas.py dedicated schema coverage."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts" / "validate-schemas.py"
EXAMPLES = ROOT / "schemas" / "examples"


class ValidateSchemasTests(unittest.TestCase):
    def run_validator(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(VALIDATOR), *args],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_default_run_covers_dedicated_examples(self) -> None:
        result = self.run_validator()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("schema validation:", result.stdout)
        self.assertIn("failed=0", result.stdout)
        checked = int(result.stdout.strip().split("checked=")[1].split()[0])
        example_count = len(list((EXAMPLES / "valid").glob("*.json"))) + len(
            list((EXAMPLES / "invalid").glob("*.json"))
        )
        self.assertGreaterEqual(checked, example_count)

    def test_valid_scan_example_passes(self) -> None:
        result = self.run_validator(str(EXAMPLES / "valid" / "scan.json"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("checked=1 failed=0", result.stdout)

    def test_invalid_scan_report_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scan-broken.json"
            path.write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
            result = self.run_validator(str(path))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FAIL", result.stdout)

    def test_verify_and_doctor_names_are_recognized(self) -> None:
        verify = EXAMPLES / "valid" / "verify.json"
        doctor = EXAMPLES / "valid" / "doctor.json"
        with tempfile.TemporaryDirectory() as tmp:
            verify_copy = Path(tmp) / "verify.json"
            doctor_copy = Path(tmp) / "doctor.json"
            verify_copy.write_text(verify.read_text(encoding="utf-8"), encoding="utf-8")
            doctor_copy.write_text(doctor.read_text(encoding="utf-8"), encoding="utf-8")
            result = self.run_validator(str(verify_copy), str(doctor_copy))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("checked=2 failed=0", result.stdout)


if __name__ == "__main__":
    unittest.main()
