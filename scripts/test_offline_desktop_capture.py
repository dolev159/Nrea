"""Exercise command sequencing without running installers or producing receipts."""
import argparse
import hashlib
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
                       '--require-hashes', str(self.args.wheels)):
            self.assertIn(option, install)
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
        self.args.host = 'macos'
        self.args.intel_lock = self.work / 'candidate'
        self.args.intel_lock.write_bytes(b'initial')
        self.args.approved_sha256 = hashlib.sha256(b'initial').hexdigest()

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
        self.assertEqual(approved.read_bytes(), b'initial')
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

    def test_preflight_failure_blocks_build(self):
        self.run.side_effect = [None, None, None, subprocess.CalledProcessError(1, 'preflight')]
        with self.assertRaises(subprocess.CalledProcessError):
            self.collect()
        self.assertEqual(self.run.call_count, 4)
        self.assertFalse(any(self.args.out.iterdir()))


if __name__ == '__main__':
    unittest.main()
