"""Check local harness registration and the inactive hosted proposal."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SUITE = 'scripts/test_release_provenance.py'


class ProvenanceGate(unittest.TestCase):
    def test_powershell_requires_suite(self):
        script = (ROOT / 'scripts/verify-all.ps1').read_text(encoding='utf-8')
        rows = [line for line in script.splitlines() if SUITE in line]
        self.assertEqual(len(rows), 1)
        self.assertIn(f"Script = '{SUITE}'", rows[0])
        self.assertIn(f"Args = @('{SUITE}')", rows[0])
        self.assertIn('Optional = $false', rows[0])

    def test_proposed_step_in_signed_environment(self):
        patch = ROOT / 'docs/proposals/provenance-tests.patch'
        additions = [line for line in patch.read_text().splitlines() if line.startswith('+ ')]
        self.assertEqual(additions, [f'+          python {SUITE}'])
        subprocess.run(['git', 'apply', '--check', str(patch)], cwd=ROOT, check=True, timeout=15)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'requires Bash on POSIX')
    def test_bash_propagates_provenance_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for tool in ('dirname', 'mktemp', 'rm', 'cat', 'sed', 'wc', 'tr', 'tail'):
                (root / tool).symlink_to(shutil.which(tool))
            for tool in ('cargo', 'python3'):
                stub = root / tool
                stub.write_text(f'#!/bin/sh\nif [ "$1" = "{SUITE}" ]; then exit 7; fi\nexit 0\n')
                stub.chmod(0o700)
            def run():
                return subprocess.run([shutil.which('bash'), ROOT / 'scripts/verify-all.sh'],
                                      cwd=root, env={'PATH': temp, 'TMPDIR': temp}, text=True,
                                      capture_output=True, timeout=30)

            result = run()
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn(f'$ python3 {SUITE}', result.stdout)
            self.assertIn('VERIFY-ALL: FAIL', result.stdout)
            self.assertNotIn('VERIFY-ALL: PASS', result.stdout)
            (root / 'python3').write_text('#!/bin/sh\nexit 0\n')
            control = run()
            self.assertEqual(control.returncode, 0, control.stdout)
            self.assertIn('VERIFY-ALL: PASS', control.stdout)


if __name__ == '__main__':
    unittest.main()
