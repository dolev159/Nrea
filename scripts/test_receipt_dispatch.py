"""Offline contract checks for the owner-reviewed manual workflow proposal."""
from contextlib import chdir
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

import check_intel_pins as policy


ROOT = Path(__file__).resolve().parents[1]
PATCH = ROOT / 'docs/proposals/desktop-receipts.patch'


class ReceiptDispatch(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(chdir(self.temp))
        subprocess.run(['git', 'apply', str(PATCH)], check=True)
        self.workflow = Path('.github/workflows/desktop-receipts.yml').read_text(encoding='utf-8')
        self.preflight, self.capture = [textwrap.dedent(block) for block in re.findall(
            r'        run: \|\n((?:          .*\n)+)', self.workflow)]
        self.revision = 'ab' * 20
        self.pins = Path('reviewed.txt')
        self.enterContext(mock.patch.dict(os.environ, APPROVED=self.revision, GITHUB_SHA=self.revision,
                                          RUNNER_TEMP=str(self.temp), HOST='macos', PINS=str(self.pins),
                                          CARGO_TARGET_DIR=str(self.temp / 'target')))
        self.enterContext(mock.patch.object(sys, 'path', list(sys.path)))
        self.desktop = policy.DESKTOP.read_bytes()
        versions = policy.requirements(self.desktop, baseline=True)
        self.intel = ''.join(f'{name}=={version} --hash=sha256:{"a" * 64}\n'
                             for name, version in versions.items()).encode('ascii')
        self.enterContext(mock.patch.dict(os.environ, WINDOWS_LOCK=hashlib.sha256(self.desktop).hexdigest(),
                                          INTEL_LOCK=hashlib.sha256(self.intel).hexdigest()))
        self.lock = self.temp / 'receipt-approved.txt'
        self.checkout = mock.Mock()
        self.enterContext(mock.patch.dict(sys.modules, native_checkout=self.checkout))
        self.head = self.enterContext(mock.patch.object(subprocess, 'check_output', return_value=self.revision))
        self.run = self.enterContext(mock.patch.object(subprocess, 'run'))

    def test_manual_read_only_and_single_file_upload(self):
        self.assertIn('on:\n  workflow_dispatch:', self.workflow)
        self.assertIn('contents: read', self.workflow)
        self.assertNotIn('write', self.workflow)
        self.assertNotIn('secrets.', self.workflow)
        self.assertIn('persist-credentials: false', self.workflow)
        self.assertIn('if-no-files-found: error', self.workflow)
        self.assertIn('path: ${{ runner.temp }}/native-receipts/${{ matrix.host }}.json\n', self.workflow)
        self.assertNotIn('continue-on-error', self.workflow)
        self.assertEqual(self.workflow.count('uses:'), len(re.findall(r'uses: [^@\n]+@[a-f0-9]{40}\n', self.workflow)))

    def test_bad_revision_or_missing_pins_stop_before_install(self):
        for approved in ('', self.revision[:7], '00' * 20, self.revision):
            with mock.patch.dict(os.environ, APPROVED=approved), self.assertRaises(SystemExit):
                exec(self.preflight, {})
        self.pins.write_text('fixture', encoding='ascii')
        self.head.return_value = 'cd' * 20
        with self.assertRaises(SystemExit):
            exec(self.preflight, {})
        self.checkout.check_host.assert_not_called()
        self.run.assert_not_called()

    def test_host_and_hash_requirements(self):
        self.pins.write_bytes(self.intel)
        self.checkout.check_host.side_effect = RuntimeError('wrong host')
        with self.assertRaisesRegex(RuntimeError, 'wrong host'):
            exec(self.preflight, {})
        self.run.assert_not_called()
        self.checkout.check_host.side_effect = None
        exec(self.preflight, {})
        self.checkout.check_host.assert_called_with('macos')
        create, install_call, check, probe = self.run.call_args_list
        self.assertIn('venv', create.args[0])
        install = install_call.args[0]
        self.assertEqual(check.args[0], [install[0], '-I', '-B', '-m', 'pip', '--isolated', 'check'])
        self.assertEqual(probe.args[0], [install[0], '-I', '-B', 'scripts/desktop_preflight.py', 'macos'])
        self.assertTrue(all(call.kwargs['check'] for call in self.run.call_args_list))
        self.assertIn('--require-hashes', install)
        self.assertIn('--only-binary=:all:', install)
        self.assertIn('--no-deps', install)
        self.assertEqual(install[-2:], ['-r', str(self.lock)])
        self.assertEqual(self.lock.read_bytes(), self.intel)
        self.assertTrue(self.run.call_args.kwargs['check'])

    def test_failed_dependency_or_installer_probe_stops_preflight(self):
        for host in ('windows', 'macos'):
            for phase in ('check', 'probe'):
                with self.subTest(host=host, phase=phase), mock.patch.dict(os.environ, HOST=host):
                    self.lock.unlink(missing_ok=True)
                    self.pins.write_bytes(self.desktop if host == 'windows' else self.intel)
                    self.run.reset_mock()
                    self.run.side_effect = [None] * (2 if phase == 'check' else 3) + [
                        subprocess.CalledProcessError(1, phase)]
                    with self.assertRaises(subprocess.CalledProcessError):
                        exec(self.preflight, {})
                    last = self.run.call_args.args[0]
                    self.assertEqual(last[-1], 'check' if phase == 'check' else host)
                    self.assertTrue(self.run.call_args.kwargs['check'])

    def test_approval_is_host_specific_and_binds_exact_bytes_before_venv(self):
        for host, variable, raw in [('macos', 'INTEL_LOCK', self.intel),
                                    ('windows', 'WINDOWS_LOCK', self.desktop)]:
            for candidate, digest in [(raw + b'\n', hashlib.sha256(raw).hexdigest()), (raw, ''),
                                      (raw, '0' * 64), (b'-r other.txt', hashlib.sha256(b'-r other.txt').hexdigest())]:
                with self.subTest(host=host, digest=digest), mock.patch.dict(
                        os.environ, HOST=host, **{variable: digest}):
                    self.pins.write_bytes(candidate)
                    with self.assertRaises((ValueError, SystemExit)):
                        exec(self.preflight, {})
                    self.assertFalse(self.lock.exists())
                    self.run.assert_not_called()

    def test_windows_installs_only_snapshot_and_never_reuses_one(self):
        with mock.patch.dict(os.environ, HOST='windows'):
            self.pins.write_bytes(self.desktop)
            exec(self.preflight, {})
            self.assertEqual(self.run.call_args_list[1].args[0][-2:], ['-r', str(self.lock)])
            self.assertEqual(self.lock.read_bytes(), self.desktop)
            self.run.reset_mock()
            with self.assertRaises(ValueError):
                exec(self.preflight, {})
            self.run.assert_not_called()

    def test_capture_has_no_checksum_fallback_or_redirection(self):
        for host in ('macos', 'windows'):
            with self.subTest(host=host), mock.patch.dict(os.environ, HOST=host, RUNNER_TEMP=str(self.temp / host)):
                (self.temp / host).mkdir()
                exec(self.capture, {})
                build, capture = self.run.call_args_list[-2:]
                self.assertIn('--locked', build.args[0])
                self.assertTrue(build.kwargs['check'])
                self.assertEqual(capture.kwargs, {'check': True})
                self.assertEqual(capture.args[0][1:], ['scripts/native_checkout.py', host,
                                 str(self.temp / 'target/release'), '--require-publisher', '--receipt-dir',
                                 str(self.temp / host / 'native-receipts')])
                with self.assertRaises(FileExistsError):
                    exec(self.capture, {})


if __name__ == '__main__':
    unittest.main()
