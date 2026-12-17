"""Exercise argument diagnostics without a built CLI, signer or network access."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[1]
NODE = ['node', ROOT / 'integrations/javascript/verify-manifest.mjs']
PYTHON = [sys.executable, ROOT / 'integrations/python-verifier/verify_manifest.py']


class VerifierOptions(unittest.TestCase):
    def test_missing_values_are_usage_errors(self):
        for command, flags in (
            (NODE, ['--public-key']),
            (PYTHON, ['--public-key', '--public-key-hex', '--manifest', '--signature']),
        ):
            for flag in flags:
                for tail in ([], [''], ['   '], ['--require-signature'], ['--json'], ['-h']):
                    with self.subTest(program=command[0], flag=flag, tail=tail):
                        result = subprocess.run(
                            [*command, 'artifact', flag, *tail], capture_output=True, timeout=10,
                        )
                        self.assertEqual(result.returncode, 2)
                        self.assertEqual(result.stdout, b'')
                        self.assertIn(f'missing value for {flag}', result.stderr.decode())
                        self.assertIn(b'Usage:', result.stderr)

    def test_explicit_relative_key_path_keeps_json_mode(self):
        with TemporaryDirectory() as work:
            root = Path(work) / 'artifact'
            root.mkdir()
            (Path(work) / '-public key.txt').write_text('ab' * 32, encoding='ascii')
            for command in (NODE, PYTHON):
                with self.subTest(program=command[0]):
                    result = subprocess.run(
                        [*command, root, '--public-key', './-public key.txt', '--require-signature', '--json'],
                        cwd=work, capture_output=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stderr, b'')
                    issues = json.loads(result.stdout)['issues']
                    self.assertEqual({issue['kind'] for issue in issues}, {'manifest_invalid', 'unsigned'})


if __name__ == '__main__':
    unittest.main()
