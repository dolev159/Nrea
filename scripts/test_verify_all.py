"""Exercise the Bash verifier's tool discovery without running nested test suites."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().with_name("verify-all.sh")
BASH = shutil.which("bash")


@unittest.skipUnless(BASH and os.name == "posix", "requires a POSIX Bash host")
class VerifyAllTests(unittest.TestCase):
    def run_verifier(self, tools, *args):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            for utility in ("dirname", "mktemp", "rm", "cat", "sed", "wc", "tr", "tail"):
                (directory / utility).symlink_to(shutil.which(utility))
            for tool, status in tools.items():
                stub = directory / tool
                stub.write_text(f"#!/bin/sh\nexit {status}\n", encoding="utf-8")
                stub.chmod(0o755)
            return subprocess.run(
                [BASH, str(SCRIPT), *args], cwd=temp, text=True,
                env={"PATH": temp, "TMPDIR": temp}, capture_output=True, timeout=30,
            )

    def assert_failed(self, result, reason):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"FAIL: {reason}", result.stdout)
        self.assertIn("VERIFY-ALL: FAIL", result.stdout)
        self.assertNotIn("VERIFY-ALL: PASS", result.stdout)

    def test_missing_cargo_fails_each_rust_gate(self):
        result = self.run_verifier({"python3": 0})
        self.assert_failed(result, "cargo not found on PATH")
        self.assertEqual(result.stdout.count("FAIL: cargo not found on PATH"), 4)
        self.assertIn("$ python3 tools/secret_scan.py --worktree", result.stdout)

    def test_skip_build_does_not_waive_other_rust_gates(self):
        result = self.run_verifier({"python3": 0}, "--skip-build")
        self.assert_failed(result, "cargo not found on PATH")
        self.assertEqual(result.stdout.count("FAIL: cargo not found on PATH"), 3)
        self.assertIn("SKIP: skipped by --skip-build", result.stdout)

    def test_missing_python_fails_hygiene_and_mandatory_tests(self):
        result = self.run_verifier({"cargo": 0})
        self.assert_failed(result, "python not found on PATH")
        for step in ("secret scan", "schema validation", "docs link check", "release verifier"):
            self.assertRegex(result.stdout, rf"{step}[^\n]*\n    FAIL: python not found")
        self.assertRegex(result.stdout, r"test_offline_eval.py\n    SKIP: python not found")

    def test_explicit_e2e_requires_powershell(self):
        result = self.run_verifier({"cargo": 0, "python3": 0}, "--run-e2e")
        self.assert_failed(result, "pwsh not found on PATH")
        self.assertEqual(result.stdout.count("FAIL: pwsh not found on PATH"), 1)

    def test_optional_tools_and_explicit_build_skip(self):
        result = self.run_verifier({"cargo": 0, "python": 0}, "--skip-build")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("SKIP: skipped by --skip-build", result.stdout)
        self.assertIn("SKIP: node not found", result.stdout)
        self.assertIn("VERIFY-ALL: PASS", result.stdout)


if __name__ == "__main__":
    unittest.main()
