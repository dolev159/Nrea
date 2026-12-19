"""Desktop wheel approval flags must not silently replace earlier values."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class WheelApprovals(unittest.TestCase):
    def test_duplicate_approvals_and_outputs_fail_in_isolated_mode(self):
        cases = (
            ('intel_build_input', ['source'], ['--out-dir']),
            ('check_intel_pins', ['candidate'], ['--approved-sha256', '--out']),
            ('review_intel_payload', ['wheel'], ['--expected-sha256']),
            ('intel_wheel_lock', ['wheel'], ['--approved-sha256', '--out']),
            ('intel_review', ['first', 'second'], ['--lock', '--commit', '--request']),
            ('intel_review', ['first', 'second'], ['--lock', '--commit', '--signature', '--reviewer-key']),
            ('stage_intel_wheels', ['first', 'second'],
             ['--approved-wheel-sha256', '--lock', '--approved-lock-sha256', '--out']),
            ('stage_windows_wheels', ['source'], ['--out']),
        )
        scripts = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as work:
            for name, paths, flags in cases:
                command = [sys.executable, '-I', '-B', scripts / (name + '.py'), *paths]
                for flag in flags:
                    command.extend([flag, 'private-original'])
                for flag in flags:
                    for value in ('private-original', 'private-replacement'):
                        with self.subTest(name=name, flag=flag, value=value):
                            result = subprocess.run([*command, f'{flag}={value}'], cwd=work,
                                                    capture_output=True, text=True, timeout=15)
                            self.assertEqual(result.returncode, 2)
                            self.assertIn(f'supply {flag} only once', result.stderr)
                            self.assertNotIn('private-', result.stderr)
                            self.assertEqual(result.stdout, '')
            self.assertEqual(list(Path(work).iterdir()), [])


if __name__ == '__main__':
    unittest.main()
