"""Check shell installer input policy without downloading or running a release."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().with_name('install.sh')


@unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
class InstallArguments(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.marker = self.root / 'started'
        for tool in ('uname', 'curl', 'wget'):
            stub = self.root / tool
            stub.write_text('#!/bin/sh\ntouch "$MARKER"\nexit 1\n')
            stub.chmod(0o700)
        self.destination = self.root / 'bin'
        self.environment = dict(os.environ, MARKER=str(self.marker), NREA_INSTALL_DIR=str(self.destination),
                                TMPDIR=str(self.root), PATH=str(self.root) + os.pathsep + os.environ['PATH'])

    def invoke(self, *args):
        return subprocess.run(['sh', SCRIPT, *args], cwd=self.root, capture_output=True,
                              text=True, timeout=5, env=self.environment)

    def reject(self, *args):
        result = self.invoke(*args)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.marker.exists(), result.stderr)
        self.assertFalse(self.destination.exists())
        return result.stderr

    def test_explicit_empty_inputs_never_select_defaults(self):
        for option in ('--version', '--install-dir', '--local-binary', '--local-checksum'):
            for args in ((option, ''), (option + '=',), (option,), (option, '--help')):
                with self.subTest(args=args):
                    self.assertIn(option, self.reject(*args))
        self.assertIn('--local-checksum', self.reject('--local-binary=build', '--local-checksum='))

    def test_repeated_inputs_cannot_replace_prior_approval(self):
        for option in ('--version', '--install-dir', '--local-binary', '--local-checksum'):
            for args in ((option, 'first', option + '=second'), (option + '=first', option, 'first')):
                with self.subTest(args=args):
                    self.assertIn('duplicate option: ' + option, self.reject(*args))

    def test_distinct_inputs_preserve_spaces_and_equals(self):
        (self.root / 'uname').write_text('#!/bin/sh\ncase "$1" in -s) echo Linux;; -m) echo x86_64;; esac\n')
        source = self.root / 'my build=local'
        source.write_bytes(b'#!/bin/sh\necho nrea 1.0.0\n')
        checksum = self.root / 'checksum=local'
        checksum.write_text(hashlib.sha256(source.read_bytes()).hexdigest() + '  nrea\n')
        if not shutil.which('sha256sum'):
            wrapper = self.root / 'sha256sum'
            wrapper.write_text('#!/bin/sh\nexec shasum -a 256 "$1"\n')
            wrapper.chmod(0o700)
        result = self.invoke('--local-binary=' + str(source), '--local-checksum', checksum,
                             '--install-dir', self.destination)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual((self.destination / 'nrea').read_bytes(), source.read_bytes())


if __name__ == '__main__':
    unittest.main()
