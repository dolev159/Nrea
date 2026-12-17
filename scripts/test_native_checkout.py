"""Native checkout smoke controls. Never execute a downloaded asset."""
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

import native_checkout as smoke


class CheckoutTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def test_wrong_runner_fails(self):
        with mock.patch.object(platform, 'system', return_value='Darwin'), mock.patch.object(
                platform, 'machine', return_value='arm64'):
            with self.assertRaisesRegex(RuntimeError, 'expected Darwin'):
                smoke.check_host('macos')

    @unittest.skipUnless((platform.system(), platform.machine()) == ('Linux', 'x86_64'), 'Linux fixture')
    def test_real_elf_staged_but_not_executed(self):
        source = self.root / 'nrea'
        shutil.copyfile(sys.executable, source)
        asset, _ = smoke.check_host('linux')
        with mock.patch.object(subprocess, 'run', side_effect=AssertionError('unexpected execution')):
            installed, digest = smoke.install_build(source, self.root, asset, 'v1.0.0')
        self.assertEqual(source.read_bytes(), installed.read_bytes())
        self.assertEqual(len(digest), 64)

    @unittest.skipUnless((platform.system(), platform.machine()) == ('Linux', 'x86_64'), 'shell control')
    def test_local_checksum_path_with_inert_version_stub(self):
        source = self.root / 'nrea'
        source.write_text('#!/bin/sh\ntest "$1" = --version\n', encoding='ascii')
        installed, _ = smoke.install_build(source, self.root, smoke.release.MACOS, 'v1.0.0')
        self.assertEqual(source.read_bytes(), installed.read_bytes())

    def test_signed_desktop_control_checks_both_publishers_without_execution(self):
        from test_signed_desktop import MACHO, PE

        for host, header in [('macos', MACHO), ('windows', PE)]:
            system, machine, asset, name = smoke.HOSTS[host]
            root = self.root / host
            root.mkdir()
            source = root / name
            source.write_bytes(header)
            installer = smoke.install_signed
            with self.subTest(host=host), mock.patch.object(platform, 'system', return_value=system), \
                    mock.patch.object(platform, 'machine', return_value=machine), \
                    mock.patch.object(installer, 'check_windows_acl'), \
                    mock.patch.object(installer, 'check_download_mark'), \
                    mock.patch.object(installer, 'install', wraps=installer.install) as install, \
                    mock.patch.object(subprocess, 'run', side_effect=AssertionError('unexpected execution')):
                installed, _ = smoke.install_build(source, root, asset, 'v1.0.0', require_publisher=True)
                self.assertEqual(install.call_count, 2)
                self.assertEqual(installed.read_bytes(), header)
                self.assertTrue((installed.parent / installer.STATE).is_file())

    def test_signed_mode_stops_on_wrong_outcome(self):
        for outcome, expected in [(None, RuntimeError), (ValueError('unrelated error'), ValueError)]:
            with self.subTest(outcome=outcome), TemporaryDirectory() as temp, \
                    mock.patch.object(smoke.install_signed, 'install', side_effect=outcome) as install, \
                    mock.patch.object(subprocess, 'run', side_effect=AssertionError('checksum fallback')):
                root = Path(temp)
                source = root / 'nrea'
                source.write_bytes(b'inert')
                with self.assertRaises(expected):
                    smoke.install_build(source, root, smoke.release.MACOS, 'v1.0.0', require_publisher=True)
                install.assert_called_once()

    def test_rejected_publisher_must_leave_no_state(self):
        def reject(assets, output, *args):
            (output / smoke.install_signed.STATE).touch()
            raise ValueError('release signature mismatch')

        source = self.root / 'nrea'
        source.write_bytes(b'inert')
        with mock.patch.object(smoke.install_signed, 'install', side_effect=reject):
            with self.assertRaisesRegex(RuntimeError, 'left installation state'):
                smoke.install_build(source, self.root, smoke.release.LINUX, 'v1.0.0')

    def replay(self, *, trusted=True, modified='app.js', status=1, arch='x86_64'):
        def respond(args, **kwargs):
            command = args[2]
            code = 0
            if command == 'keygen':
                return subprocess.CompletedProcess(args, code)
            if command == 'doctor':
                data = {'arch': arch, 'os': 'windows', 'tool': {'version': '1.0.0'}}
            elif command == 'protect':
                stage = args[args.index('--output') + 1]
                stage.mkdir()
                (stage / 'app.js').write_bytes(b'original')
                data = {}
            elif command == 'verify':
                self.assertIn('--require-signature', args)
                if (args[3] / 'app.js').read_bytes() == b'original':
                    data = {'ok': True, 'signature_trusted': trusted, 'files_verified': 1, 'files_expected': 1}
                else:
                    code = status
                    data = {'ok': False, 'files_modified': 1, 'issues': [{'kind': 'modified', 'path': modified}]}
            else:
                self.fail(command)
            args[-1].write_text(json.dumps(data), encoding='utf-8')
            return subprocess.CompletedProcess(args, code)

        with mock.patch.object(subprocess, 'run', side_effect=respond):
            return smoke.exercise(self.root / 'nrea.exe', self.root, 'windows', '1.0.0')

    def test_expected_reports(self):
        self.assertEqual(self.replay(), 1)

    def test_untrusted_inventory(self):
        with self.assertRaisesRegex(RuntimeError, 'untrusted'):
            self.replay(trusted=False)

    def test_other_failure_is_not_tamper_evidence(self):
        with self.assertRaisesRegex(RuntimeError, 'expected exit 1'):
            self.replay(status=2)

    def test_wrong_path_is_not_tamper_evidence(self):
        with self.assertRaisesRegex(RuntimeError, 'app.js'):
            self.replay(modified='other.js')

    def test_wrong_binary_architecture(self):
        with self.assertRaisesRegex(RuntimeError, 'platform'):
            self.replay(arch='aarch64')


if __name__ == '__main__':
    unittest.main()
