"""Exercise offline pip selection only, with inert wheel metadata and no installation."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from zipfile import ZipFile

import desktop_wheels as wheels


class IntelSelection(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.lock = self.root / 'reviewed lock.txt'
        self.approved = 'a' * 64

    def invoke(self, *args):
        with mock.patch.object(sys, 'argv', ['check', str(self.root), *args]), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            code = wheels.main()
        return code, json.loads(output.getvalue())['targets']

    def test_missing_duplicate_or_unused_approval_stops_before_pip(self):
        lock = ['--intel-lock', str(self.lock)]
        digest = ['--approved-sha256', self.approved]
        for args in ([wheels.INTEL, *lock], [wheels.INTEL, *digest], ['win_amd64', *lock, *digest],
                     [wheels.INTEL, *lock, *lock, *digest], [wheels.INTEL, *lock, *digest, *digest]):
            with mock.patch.object(subprocess, 'run') as run, contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as failure:
                self.invoke(*args)
            self.assertEqual(failure.exception.code, 2)
            run.assert_not_called()

    def test_wrong_digest_never_falls_back_to_baseline(self):
        self.lock.write_bytes(b'not approved')
        with mock.patch.object(subprocess, 'run') as run:
            code, targets = self.invoke(wheels.INTEL, '--intel-lock', str(self.lock),
                                        '--approved-sha256', self.approved)
        run.assert_not_called()
        self.assertEqual(code, 1)
        self.assertFalse(targets[wheels.INTEL]['ok'])
        self.assertNotIn('lock_sha256', targets[wheels.INTEL])

    def test_only_intel_uses_the_approved_lock(self):
        with mock.patch.object(wheels, 'check', return_value={}) as select:
            code, targets = self.invoke(*wheels.TARGETS, '--intel-lock', str(self.lock),
                                        '--approved-sha256', self.approved)
        self.assertEqual(code, 0)
        for target, call in zip(wheels.TARGETS, select.call_args_list, strict=True):
            expected = {'intel_lock': self.lock, 'approved_sha256': self.approved} if target == wheels.INTEL else {}
            self.assertEqual(call.kwargs, expected)
            self.assertEqual(targets[target].get('lock_sha256'), expected.get('approved_sha256'))

    def test_isolated_cli_selects_approved_intel_files_and_rejects_drift(self):
        versions = wheels.check_intel_pins.requirements(wheels.PINS.read_bytes(), baseline=True)
        lines = []
        for name, version in versions.items():
            tag = 'cp313-cp313-macosx_15_0_x86_64' if name != 'pycparser' else 'py3-none-any'
            wheel = self.root / f'{name}-{version}-{tag}.whl'
            info = f'{name}-{version}.dist-info'
            with ZipFile(wheel, 'w') as archive:
                archive.writestr(f'{info}/WHEEL', f'Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: {tag}\n')
                archive.writestr(f'{info}/METADATA', f'Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n')
                archive.writestr(f'{info}/RECORD', '')
            lines.append(f'{name}=={version} --hash=sha256:{hashlib.sha256(wheel.read_bytes()).hexdigest()}')
        self.lock.write_bytes(('\r\n'.join(lines) + '\r\n').encode('ascii'))
        digest = hashlib.sha256(self.lock.read_bytes()).hexdigest()
        command = [sys.executable, '-I', '-B', wheels.__file__, str(self.root), wheels.INTEL,
                   '--intel-lock', str(self.lock), '--approved-sha256', digest]
        result = subprocess.run(command, capture_output=True, check=True, timeout=100)
        selection = json.loads(result.stdout)
        self.assertTrue(selection['selection_only'])
        intel = selection['targets'][wheels.INTEL]
        self.assertEqual(intel['lock_sha256'], digest)
        self.assertEqual(intel['files'].keys(), versions.keys())
        with (self.root / intel['files']['cryptography']['wheel']).open('ab') as stream:
            stream.write(b'changed')
        result = subprocess.run(command, capture_output=True, timeout=100)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)['targets'][wheels.INTEL]['ok'])


if __name__ == '__main__':
    unittest.main()
