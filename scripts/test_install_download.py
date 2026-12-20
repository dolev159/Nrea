"""Offline release sidecar checks with a local curl double."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().with_name('install.sh')
ASSET = 'nrea-linux-x86_64'


@unittest.skipUnless(os.name == 'posix', 'requires a POSIX shell')
class DownloadChecks(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.destination = self.root / 'bin'
        self.destination.mkdir()
        self.installed = self.destination / 'nrea'
        self.installed.write_bytes(b'previous')
        self.marker = self.root / 'executed'
        self.payload = b'#!/bin/sh\ntouch "$STUB/executed"\necho nrea 2.0.0-rc.1\n'
        (self.root / ASSET).write_bytes(self.payload)
        self.digest = hashlib.sha256(self.payload).hexdigest().encode()
        self.record = self.digest + b'  ' + ASSET.encode()
        self.stub('uname', 'case "$1" in -s) echo Linux;; -m) echo x86_64;; esac')
        self.stub('curl', '''while [ "$1" != -o ]; do shift; done
cp "$STUB/${3##*/}" "$2"''')
        if not shutil.which('sha256sum'):
            self.stub('sha256sum', 'exec shasum -a 256 "$1"')

    def stub(self, name, body):
        tool = self.root / name
        tool.write_text('#!/bin/sh\nset -eu\n' + body + '\n')
        tool.chmod(0o700)

    def install(self, checksum):
        (self.root / (ASSET + '.sha256')).write_bytes(checksum)
        return subprocess.run(['sh', SCRIPT, '--install-dir', self.destination], timeout=10,
                              env=dict(os.environ, STUB=str(self.root), TMPDIR=str(self.root),
                                       PATH=str(self.root) + os.pathsep + os.environ['PATH']),
                              capture_output=True, text=True)

    def test_accepts_exact_record_with_supported_endings(self):
        for ending in (b'', b'\n', b'\r\n'):
            with self.subTest(ending=ending):
                self.marker.unlink(missing_ok=True)
                result = self.install(self.record.replace(self.digest, self.digest.upper()) + ending)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(self.marker.exists())
                self.assertEqual(self.installed.read_bytes(), self.payload)

    def test_bad_record_never_executes_or_replaces(self):
        for record in (self.digest, self.digest + b'  nrea-macos-x86_64', self.record + b'\n\n',
                       self.record + b'\n' + self.record, self.record + b'\x00', self.record + b'\r',
                       self.record.replace(b'  ', b'\t'), self.record + b' ' * 256,
                       self.record.replace(self.digest, b'0' * 64)):
            with self.subTest(record=record):
                self.installed.write_bytes(b'previous')
                self.marker.unlink(missing_ok=True)
                result = self.install(record)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('checksum' if self.digest in record else 'mismatch', result.stderr)
                self.assertFalse(self.marker.exists())
                self.assertEqual(self.installed.read_bytes(), b'previous')


if __name__ == '__main__':
    unittest.main()
