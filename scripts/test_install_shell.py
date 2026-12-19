"""Offline POSIX installer tests using disposable shell programs."""
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().with_name('install.sh')


@unittest.skipUnless(platform.system() in ('Linux', 'Darwin') and platform.machine() in ('x86_64', 'amd64', 'aarch64', 'arm64'),
                     'installer supports Linux and macOS x86_64 or aarch64')
class ShellInstall(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = self.root / 'local build'
        self.folder = self.root / 'private bin'
        self.folder.mkdir()
        self.target = self.folder / 'nrea'
        self.target.write_bytes(b'previous')
        self.marker = self.root / 'ran'

    def install(self, body, *, valid=True):
        self.source.write_text('#!/bin/sh\nset -eu\ntouch "$MARKER"\n' + body + '\n')
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest() if valid else '0' * 64
        if valid is not None:
            self.source.with_name(self.source.name + '.sha256').write_text(digest + '  nrea\n')
        result = subprocess.run(['sh', SCRIPT, '--local-binary', self.source, '--install-dir', self.folder],
                                env=dict(os.environ, MARKER=str(self.marker), TMPDIR=str(self.root)),
                                timeout=15, capture_output=True, text=True)
        self.assertEqual(list(self.folder.iterdir()), [self.target])
        return result

    def test_failed_version_preserves_previous_install(self):
        result = self.install('exit 7')
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.marker.exists())
        self.assertEqual(self.target.read_bytes(), b'previous')
        self.assertNotIn('Installed:', result.stdout)

    def test_changed_candidate_is_not_activated(self):
        result = self.install('printf "changed" >> "$0"')
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.marker.exists())
        self.assertEqual(self.target.read_bytes(), b'previous')

    def test_non_file_targets_are_not_install_locations(self):
        self.target.unlink()
        self.target.mkdir()
        self.assertNotEqual(self.install('exit 0').returncode, 0)
        self.assertEqual(list(self.target.iterdir()), [])
        self.target.rmdir()
        self.target.symlink_to(self.source)
        self.assertNotEqual(self.install('exit 0').returncode, 0)
        self.assertTrue(self.target.is_symlink())
        self.assertFalse(self.marker.exists())

    def test_checksum_mismatch_does_not_execute_or_replace(self):
        self.assertNotEqual(self.install('exit 0', valid=False).returncode, 0)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.target.read_bytes(), b'previous')

    def test_local_without_checksum_still_checks_copy_and_warns(self):
        failure = self.install('printf "changed" >> "$0"', valid=None)
        self.assertNotEqual(failure.returncode, 0)
        self.assertEqual(self.target.read_bytes(), b'previous')
        result = self.install('echo nrea', valid=None)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('without checksum verification', result.stderr)
        self.assertEqual(self.target.read_bytes(), self.source.read_bytes())

    def test_success_checks_staged_bytes_before_rename(self):
        result = self.install('test "$1" = --version\ntest "$(cat "$(dirname "$0")/nrea")" = previous\necho nrea')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.target.read_bytes(), self.source.read_bytes())
        self.assertTrue(os.access(self.target, os.X_OK))
        self.assertIn('Installed:', result.stdout)


if __name__ == '__main__':
    unittest.main()
