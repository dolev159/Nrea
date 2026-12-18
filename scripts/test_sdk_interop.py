"""Check SDK harness selection without invoking compilers or nested test suites."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


BASH = shutil.which("bash")
SCRIPT = Path(__file__).resolve().with_name("sdk-interop.sh")


@unittest.skipUnless(BASH and os.name == "posix", "requires a POSIX Bash host")
class SdkInteropTests(unittest.TestCase):
    def invoke(self, *args, missing=(), failure=""):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            for name in ("dirname", "mktemp", "rm"):
                (directory / name).symlink_to(shutil.which(name))
            for name in ("node", "python3", "java", "javac", "nrea"):
                if name in missing:
                    continue
                stub = directory / name
                stub.write_text(
                    '#!/bin/sh\n'
                    'printf "%s %s %s\\n" "${NREA_TEST_JAVA:-unset}" "${0##*/}" "$*"\n'
                    'if [ "$1" = "$FAIL_ON" ]; then exit 7; fi\n',
                    encoding="utf-8",
                )
                stub.chmod(0o755)
            return subprocess.run(
                [BASH, str(SCRIPT), *args], cwd=work, text=True, timeout=15,
                env={"PATH": work, "TMPDIR": work, "FAIL_ON": failure,
                     "NREA_TEST_JAVA": "1", "NREA_BIN": str(directory / "nrea")},
                capture_output=True,
            )

    def test_portable_without_cli_or_java(self):
        result = self.invoke("--portable", missing=("nrea", "java", "javac"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 python3 scripts/test_sdk_counts.py", result.stdout)
        self.assertIn("python3 scripts/test_archive_contract.py", result.stdout)
        self.assertNotIn("node --test", result.stdout)

    def test_default_still_runs_full_matrix(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 python3 scripts/test_sdk_counts.py", result.stdout)
        self.assertIn("node --test", result.stdout)
        self.assertIn("python3 -m unittest", result.stdout)
        self.assertIn("NreaVerifierSelfTest", result.stdout)

    def test_portable_propagates_failures(self):
        for command in ("scripts/test_sdk_counts.py", "scripts/test_archive_contract.py"):
            with self.subTest(command=command):
                result = self.invoke("--portable", failure=command)
                self.assertEqual(result.returncode, 7, result.stderr)

    def test_tool_diagnostics(self):
        for tool in ("node", "python3", "javac", "java", "nrea"):
            with self.subTest(tool=tool):
                result = self.invoke(missing=(tool,))
                self.assertEqual(result.returncode, 2)
                self.assertIn(tool, result.stderr)
                self.assertNotIn("scripts/test_sdk_counts.py", result.stdout)

    def test_missing_crypto(self):
        result = self.invoke("--portable", failure="-c")
        self.assertEqual(result.returncode, 2)
        self.assertIn("requirements.txt", result.stderr)

    def test_help_and_invalid_flags_need_no_toolchain(self):
        for args, expected in [(["--help"], 0), (["--unknown"], 2), (["--portable", "extra"], 2)]:
            with self.subTest(args=args):
                result = self.invoke(*args, missing=("nrea", "python3", "node"))
                self.assertEqual(result.returncode, expected)
                self.assertIn("Usage:", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
