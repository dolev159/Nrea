"""Offline contract checks for the owner-reviewed manual workflow proposal."""
from contextlib import chdir
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock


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
        self.pins.write_text('fixture', encoding='ascii')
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
        self.assertEqual(install[-2:], ['-r', str(self.pins)])
        self.assertTrue(self.run.call_args.kwargs['check'])

    def test_failed_dependency_or_installer_probe_stops_preflight(self):
        self.pins.write_text('fixture', encoding='ascii')
        for host in ('windows', 'macos'):
            for phase in ('check', 'probe'):
                with self.subTest(host=host, phase=phase), mock.patch.dict(os.environ, HOST=host):
                    self.run.reset_mock()
                    self.run.side_effect = [None] * (2 if phase == 'check' else 3) + [
                        subprocess.CalledProcessError(1, phase)]
                    with self.assertRaises(subprocess.CalledProcessError):
                        exec(self.preflight, {})
                    last = self.run.call_args.args[0]
                    self.assertEqual(last[-1], 'check' if phase == 'check' else host)
                    self.assertTrue(self.run.call_args.kwargs['check'])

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
