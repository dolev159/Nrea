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

    def replay(self, *, trusted=True, modified='app.js', status=1, arch='x86_64', clean_changes=None, **changes):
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
                data = {'manifest_present': True, 'manifest_ok': True, 'signature_present': True,
                        'signature_ok': True, 'signature_trusted': True, 'files_expected': 1,
                        'files_missing': 0, 'files_modified': 0, 'files_unexpected': 0, 'issues': []}
                if (args[3] / 'app.js').read_bytes() == b'original':
                    data.update(ok=True, signature_trusted=trusted, files_verified=1)
                    data.update(clean_changes or {})
                else:
                    code = status
                    data.update(ok=False, files_verified=0, files_modified=1,
                                issues=[{'kind': 'modified', 'path': modified}])
                    data.update(changes)
            else:
                self.fail(command)
            args[-1].write_text(json.dumps(data), encoding='utf-8')
            return subprocess.CompletedProcess(args, code)

        with mock.patch.object(subprocess, 'run', side_effect=respond):
            return smoke.exercise(self.root / 'nrea.exe', self.root, 'windows', '1.0.0')

    def test_contradictory_clean_report_stops_before_modification(self):
        for change in [{'files_modified': 1}, {'files_missing': 1}, {'files_unexpected': 1},
                       {'issues': [{'kind': 'unexpected'}]}, {'files_verified': 1.0},
                       {'files_expected': True}, {'files_verified': -1, 'files_expected': -1},
                       {'signature_ok': None}, {'manifest_present': False}, {'manifest_ok': False},
                       {'signature_present': False}, {'files_missing': False}]:
            with self.subTest(change=change):
                with self.assertRaisesRegex(RuntimeError, 'untrusted'):
                    self.replay(clean_changes=change)
                self.assertEqual((self.root / 'staged copy/app.js').read_bytes(), b'original')
            shutil.rmtree(self.root / 'staged copy')

    def test_tamper_control_requires_typed_counts_and_valid_signature(self):
        for change in [{'manifest_present': False}, {'manifest_ok': False}, {'signature_ok': 1},
                       {'signature_present': None}, {'files_modified': True}, {'files_expected': 1.0},
                       {'files_verified': False}, {'files_unexpected': 0.0}, {'issues': [None]},
                       {'issues': []}, {'issues': 'invalid'}, {'files_expected': 2, 'files_verified': 1}]:
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, 'app.js'):
                self.replay(**change)
            shutil.rmtree(self.root / 'staged copy')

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
