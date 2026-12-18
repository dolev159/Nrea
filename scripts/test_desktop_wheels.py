import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest import mock
from zipfile import ZipFile

import desktop_wheels as wheels


class DesktopWheelTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.pins = wheels.PINS.read_text(encoding='ascii')

    def test_windows_marker_is_evaluated_for_target(self):
        for target in wheels.TARGETS:
            pins = wheels.requirements(self.pins, target)
            self.assertEqual('pywin32' in pins, target == 'win_amd64')
            self.assertNotIn(';', '\n'.join(pins.values()))
            self.assertTrue(wheels.COMMON <= pins.keys())

    def test_pin_drift_requires_review(self):
        for change in [self.pins.splitlines()[0], '--no-index', 'unrecognized==1']:
            with self.subTest(change=change), self.assertRaises(ValueError):
                wheels.requirements(self.pins.rstrip() + '\n' + change, 'win_amd64')
        with self.assertRaises(ValueError):
            wheels.requirements('\n'.join(self.pins.splitlines()[:-1]), 'macosx_11_0_arm64')

    def test_empty_wheelhouse_fails_offline(self):
        with self.assertRaisesRegex(ValueError, 'offline pip'):
            wheels.check(self.root, 'win_amd64')

    def test_pip_selects_for_target_then_rejects_a_changed_wheel(self):
        directory = self.root / 'offline inputs'
        directory.mkdir()
        pins = self.root / 'fixture.txt'
        lines = []
        for name in sorted(wheels.COMMON | {'pywin32'}):
            windows = name == 'pywin32'
            tag = 'cp313-cp313-win_amd64' if windows else 'py3-none-any'
            wheel = directory / f'{name}-1.0-{tag}.whl'
            info = f'{name}-1.0.dist-info'
            with ZipFile(wheel, 'w') as archive:
                archive.writestr(f'{info}/WHEEL', f'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: {tag}\n')
                archive.writestr(f'{info}/METADATA', f'Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n')
                archive.writestr(f'{info}/RECORD', '')
            digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
            marker = " ; sys_platform == 'win32'" if windows else ''
            lines.append(f'{name}==1.0{marker} --hash=sha256:{digest}')
        pins.write_text('\n'.join(lines), encoding='ascii')
        with mock.patch.object(wheels, 'PINS', pins):
            selected = wheels.check(directory, 'win_amd64')
            self.assertEqual(selected.keys(), wheels.COMMON | {'pywin32'})
            native = directory / selected['pywin32']['wheel']
            with native.open('ab') as stream:
                stream.write(b'changed')
            with self.assertRaisesRegex(ValueError, 'offline pip'):
                wheels.check(directory, 'win_amd64')
            self.assertEqual(wheels.check(directory, 'macosx_11_0_arm64').keys(), wheels.COMMON)

    def test_success_exit_alone_is_not_evidence(self):
        def select(command, **kwargs):
            self.assertIn('--no-index', command)
            self.assertIn('--require-hashes', command)
            self.assertIn('--only-binary=:all:', command)
            destination = Path(command[-1])
            destination.mkdir()
            if damaged:
                (destination / 'cffi-test.whl').write_bytes(b'inert')
            return subprocess.CompletedProcess(command, 0)

        for damaged in (False, True):
            with mock.patch.object(subprocess, 'run', side_effect=select), self.assertRaises(ValueError):
                wheels.check(self.root, 'win_amd64')

    def test_partial_matrix_is_nonzero_and_keeps_other_receipts(self):
        args = ['check', str(self.root), *wheels.TARGETS]
        outcomes = [{'test': {}}, subprocess.TimeoutExpired('pip', 90), {'test': {}}]
        with mock.patch.object(sys, 'argv', args), mock.patch.object(wheels, 'check', side_effect=outcomes), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(wheels.main(), 1)
        report = json.loads(output.getvalue())
        self.assertTrue(report['selection_only'])
        self.assertEqual([report['targets'][target]['ok'] for target in wheels.TARGETS], [True, False, True])


if __name__ == '__main__':
    unittest.main()
