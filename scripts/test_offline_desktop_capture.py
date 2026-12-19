"""Exercise command sequencing without running installers or producing receipts."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import offline_desktop_capture as capture


class OfflineCaptureTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.work = root / 'private work'
        self.work.mkdir()
        self.args = argparse.Namespace(host='windows', wheels=root / 'wheel house', out=root / 'out',
                                       commit='a' * 40, intel_lock=None, approved_sha256=None)
        self.args.out.mkdir()
        self.args.wheels.mkdir()
        self.windows = self.enterContext(mock.patch.object(capture.stage_windows_wheels, 'stage'))
        self.host = self.enterContext(mock.patch.object(capture, 'require_host'))
        self.git = self.enterContext(mock.patch.object(subprocess, 'check_output'))
        self.checkout = root / 'src'
        self.checkout.mkdir()
        self.enterContext(mock.patch.object(capture, 'ROOT', self.checkout))
        (self.checkout / 'source').write_bytes(b'abc')
        digest = hashlib.sha1(b'blob 3\0abc', usedforsecurity=False).hexdigest().encode()
        self.clean = [b'', self.args.commit.encode(), b'']
        self.review = self.clean + [b'100644 blob ' + digest + b' 3\tsource\0'] + self.clean
        self.git.side_effect = self.review * 2
        self.run = self.enterContext(mock.patch.object(subprocess, 'run'))

    def collect(self):
        capture.collect(self.args, self.work)

    def test_windows_offline_then_native_checks_and_mandatory_output(self):
        with self.assertRaises(FileNotFoundError):
            self.collect()
        calls = self.run.call_args_list
        create, install, check, probe, build, capture_command = [call.args[0] for call in calls]
        self.assertIn('venv', create)
        for option in ('--isolated', '--no-index', '--no-cache-dir', '--no-deps', '--only-binary=:all:',
                       '--require-hashes', str(self.work / 'wheels')):
            self.assertIn(option, install)
        self.windows.assert_called_once_with(self.args.wheels, self.work / 'wheels')
        self.assertNotIn(str(self.args.wheels), install)
        self.assertEqual(install[install.index('--find-links') + 1], str(self.work / 'wheels'))
        for call in calls[:3]:
            self.assertEqual(call.kwargs['env']['PIP_CONFIG_FILE'], os.devnull)
        self.assertEqual(Path(install[-1]).read_bytes(), (capture.HERE / 'signed-desktop-requirements.txt').read_bytes())
        self.assertEqual(check[-1], 'check')
        self.assertEqual(probe[-2:], [str(capture.HERE / 'desktop_preflight.py'), 'windows'])
        self.assertIn('--frozen', build)
        self.assertEqual(capture_command[-4:], [str(self.work / 'target/release'), '--require-publisher',
                                               '--receipt-dir', str(self.args.out)])
        self.assertEqual(install[0], capture_command[0])
        self.assertTrue(all(call.kwargs['check'] and call.kwargs['timeout'] for call in calls))
        self.assertEqual(self.git.call_count, 2 * len(self.review))

    def test_bad_revision_and_ignored_files_block_venv(self):
        for head, dirty in [(b'b' * 40, b''), (b'a' * 40, b'!! scripts/cache')]:
            self.git.side_effect = [b'', head, dirty]
            with self.assertRaises(ValueError):
                self.collect()
        self.run.assert_not_called()

    def test_build_drift_never_runs_capture(self):
        self.git.side_effect = self.review + [b'', b'b' * 40, b'']
        with self.assertRaises(ValueError):
            self.collect()
        self.assertEqual(self.run.call_args.args[0][0], 'cargo')

    def test_clean_status_cannot_hide_bytes_changed_during_build(self):
        def change_input(command, **kwargs):
            if command[0] == 'cargo':
                (self.checkout / 'source').write_bytes(b'ABC')

        self.run.side_effect = change_input
        with self.assertRaisesRegex(ValueError, 'tracked bytes'):
            self.collect()
        self.assertEqual(self.run.call_args.args[0][0], 'cargo')
        self.assertFalse(any(self.args.out.iterdir()))

    def test_macos_requires_checked_snapshot(self):
        self.args.host = 'macos'
        with self.assertRaises(ValueError):
            self.collect()
        self.args.intel_lock = self.work / 'candidate'
        self.args.approved_sha256 = 'b' * 64
        policy = mock.Mock()
        policy.check.side_effect = ValueError('rejected')
        with mock.patch.dict(sys.modules, check_intel_pins=policy), self.assertRaisesRegex(ValueError, 'rejected'):
            self.collect()
        policy.check.assert_called_once_with(self.args.intel_lock, self.args.approved_sha256, self.work / 'approved.txt')
        self.run.assert_not_called()

    def test_windows_refuses_intel_options_and_nonempty_output(self):
        self.args.intel_lock = self.work / 'candidate'
        with self.assertRaisesRegex(ValueError, 'Intel'):
            self.collect()
        self.args.intel_lock = None
        (self.args.out / 'old').touch()
        with self.assertRaisesRegex(ValueError, 'empty'):
            self.collect()
        self.run.assert_not_called()

    def test_intel_install_uses_approved_copy_not_mutable_source(self):
        self.intel_inputs()
        original = self.args.intel_lock.read_bytes()

        def approve(source, digest, destination):
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), digest)
            destination.write_bytes(source.read_bytes())
            source.write_bytes(b'changed')

        policy = mock.Mock()
        policy.check.side_effect = approve
        with mock.patch.dict(sys.modules, check_intel_pins=policy), self.assertRaises(FileNotFoundError):
            self.collect()
        install = self.run.call_args_list[1].args[0]
        approved = Path(install[install.index('-r') + 1])
        self.assertEqual(approved, self.work / 'approved.txt')
        self.assertEqual(approved.read_bytes(), original)
        self.assertEqual(self.args.intel_lock.read_bytes(), b'changed')
        self.assertNotIn(str(self.args.intel_lock), install)
        self.assertEqual(self.run.call_args_list[3].args[0][-1], 'macos')
        self.assertIn('macos', self.run.call_args.args[0])

    def test_timeout_stops_each_phase_without_continuing(self):
        for phase in range(6):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory(dir=self.work) as scratch:
                self.git.side_effect = self.review * 2
                self.run.reset_mock()
                self.run.side_effect = [None] * phase + [subprocess.TimeoutExpired('fixture', 1)]
                with self.assertRaises(subprocess.TimeoutExpired):
                    capture.collect(self.args, Path(scratch))
                self.assertEqual(self.run.call_count, phase + 1)
                self.assertFalse(any(self.args.out.iterdir()))

    def test_failed_windows_copy_blocks_venv(self):
        self.windows.side_effect = ValueError('changed wheel')
        with self.assertRaisesRegex(ValueError, 'changed wheel'):
            self.collect()
        self.run.assert_not_called()

    def intel_inputs(self):
        self.args.host = 'macos'
        names = ['cryptography-51.0.1-cp311-abi3-macosx_13_0_x86_64.whl',
                 'cffi-2.1.1-cp313-cp313-macosx_10_15_x86_64.whl', 'pycparser-3.12-py3-none-any.whl']
        self.args.intel_lock = self.work / 'candidate.txt'
        lines = []
        for name in names:
            package, version, _ = name.split('-', 2)
            raw = name.encode('ascii')
            (self.args.wheels / name).write_bytes(raw)
            lines.append(f'{package}=={version} --hash=sha256:{hashlib.sha256(raw).hexdigest()}')
        self.args.intel_lock.write_text('\n'.join(lines), encoding='ascii')
        self.args.approved_sha256 = hashlib.sha256(self.args.intel_lock.read_bytes()).hexdigest()
        return names

    def test_intel_private_copy_excludes_index_and_preserves_approved_bytes(self):
        names = self.intel_inputs()
        (self.args.wheels / 'index.html').touch()
        (self.args.wheels / 'other.whl').touch()
        with self.assertRaises(FileNotFoundError):
            self.collect()
        install = self.run.call_args_list[1].args[0]
        directory = Path(install[install.index('--find-links') + 1])
        self.assertEqual(directory, self.work / 'wheels')
        (self.args.wheels / names[0]).write_bytes(b'changed')
        self.assertEqual({item.name: item.read_bytes() for item in directory.iterdir()},
                         {name: name.encode('ascii') for name in names})

    def test_intel_changed_input_blocks_venv(self):
        names = self.intel_inputs()
        (self.args.wheels / names[1]).write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.collect()
        self.run.assert_not_called()

    def test_intel_missing_or_ambiguous_dependencies(self):
        names = self.intel_inputs()
        source = self.args.wheels
        lock = self.args.intel_lock
        def reject(reason):
            with self.assertRaisesRegex(ValueError, reason):
                capture.isolate_wheels('macos', source, lock, self.work / 'unused')
        other = source / names[0].replace('13_0', '14_0')
        other.touch()
        reject('ambiguous')
        other.unlink()
        (source / names[0]).unlink()
        reject('missing')
        with lock.open('a') as stream:
            stream.write(' --hash=sha256:' + 'a' * 64)
        reject('one approved digest')

    def test_preflight_failure_blocks_build(self):
        self.run.side_effect = [None, None, None, subprocess.CalledProcessError(1, 'preflight')]
        with self.assertRaises(subprocess.CalledProcessError):
            self.collect()
        self.assertEqual(self.run.call_count, 4)
        self.assertFalse(any(self.args.out.iterdir()))


if __name__ == '__main__':
    unittest.main()
