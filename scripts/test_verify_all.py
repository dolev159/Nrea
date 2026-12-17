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

    def test_optional_tools_and_explicit_build_skip(self):
        result = self.run_verifier({"cargo": 0, "python": 0}, "--skip-build")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("SKIP: skipped by --skip-build", result.stdout)
        self.assertIn("SKIP: node not found", result.stdout)
        self.assertIn("VERIFY-ALL: PASS", result.stdout)


if __name__ == "__main__":
    unittest.main()
