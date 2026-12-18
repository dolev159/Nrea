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

    def test_intel_translation_probe(self):
        def probe(key, value, size, new_value, new_size):
            self.assertEqual(key, b'sysctl.proc_translated')
            value._obj.value = translated
            size._obj.value = length
            return status

        cases = [(0, 0, 4, 0, True), (-1, -1, 4, smoke.errno.ENOENT, True),
                 (0, 1, 4, 0, False), (0, 0, 1, 0, False), (-1, 0, 4, smoke.errno.EPERM, False)]
        with mock.patch.object(platform, 'system', return_value='Darwin'), mock.patch.object(
                platform, 'machine', return_value='x86_64'), mock.patch.object(smoke.ctypes, 'CDLL') as libc:
            libc.return_value.sysctlbyname.side_effect = probe
            for status, translated, length, error, accepted in cases:
                with self.subTest(case=(status, translated, length, error)), mock.patch.object(
                        smoke.ctypes, 'get_errno', return_value=error):
                    if accepted:
                        self.assertEqual(smoke.check_host('macos'), (smoke.release.MACOS, 'nrea'))
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'macOS'):
                            smoke.check_host('macos')

    def test_windows_native_architecture_probe(self):
        def probe(handle, process, native):
            process._obj.value = guest
            native._obj.value = host
            return status

        cases = [(1, 0, 0x8664, True), (1, 0x8664, 0xaa64, False), (1, 0, 0xaa64, False),
                 (1, 0x14c, 0x8664, False), (0, 0, 0x8664, False)]
        with mock.patch.object(platform, 'system', return_value='Windows'), mock.patch.object(
                platform, 'machine', return_value='AMD64'), mock.patch.object(
                smoke.ctypes, 'WinDLL', create=True) as kernel:
            kernel.return_value.IsWow64Process2.side_effect = probe
            for status, guest, host, accepted in cases:
                with self.subTest(case=(status, guest, host)):
                    if accepted:
                        self.assertEqual(smoke.check_host('windows'), (smoke.release.WINDOWS, 'nrea.exe'))
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'Windows'):
                            smoke.check_host('windows')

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
