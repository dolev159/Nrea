#!/usr/bin/env python3
"""Prepare-only checks for the LLM reconstruction harness. No model calls."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "run-ai-reconstruction.py"
NREA = ROOT / "target" / "release" / "nrea"
if not NREA.exists():
    NREA = ROOT / "target" / "debug" / "nrea"


@unittest.skipUnless(NREA.exists(), "nrea binary is required")
class ReconstructionPrepare(unittest.TestCase):
    def test_prepare_strips_secret_only_after_vm(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp) / "work"
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--prepare", "--nrea", str(NREA), "--work", str(work)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            doc = json.loads((work / "prepare.json").read_text(encoding="utf-8"))
            self.assertTrue(doc["variants"]["baseline"]["secret_plaintext_present"])
            self.assertTrue(doc["variants"]["standard-hardened"]["secret_plaintext_present"])
            self.assertFalse(doc["variants"]["vm-virtualized"]["secret_plaintext_present"])
            self.assertTrue((work / "vm-virtualized" / "license.nreavm").is_file())
            self.assertFalse((work / "vm-virtualized" / "license.nrea").exists())


if __name__ == "__main__":
    unittest.main()
