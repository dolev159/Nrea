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

    def test_source_download_mark_stops_both_installers_before_copy(self):
        for host in ('windows', 'macos'):
            _, _, asset, name = smoke.HOSTS[host]
            root = self.root / host
            root.mkdir()
            source = root / name
            source.write_bytes(b'local build')
            with self.subTest(host=host), mock.patch.object(
                    smoke.install_signed, 'check_download_mark', side_effect=ValueError('marked')) as mark, \
                    mock.patch.object(smoke.install_signed, 'install') as install, \
                    mock.patch.object(subprocess, 'run') as run:
                with self.assertRaisesRegex(ValueError, 'marked'):
                    smoke.install_build(source, root, asset, 'v1.0.0')
                mark.assert_called_once_with(source)
                install.assert_not_called()
                run.assert_not_called()
                self.assertEqual(list(root.iterdir()), [source])

    def test_replaced_source_is_not_staged_or_executed(self):
        source = self.root / 'nrea'
        source.write_bytes(b'original')
        other = self.root / 'other'
        other.write_bytes(b'replaced')
        with mock.patch.object(smoke.install_signed, 'check_download_mark', side_effect=other.replace), \
                mock.patch.object(subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'changed'):
                smoke.install_build(source, self.root, smoke.release.MACOS, 'v1.0.0')
            run.assert_not_called()

    def test_local_source_size_is_checked_before_hashing(self):
        for index, data in enumerate((b'', b'too big')):
            root = self.root / str(index)
            root.mkdir()
            source = root / 'nrea'
            source.write_bytes(data)
            with self.subTest(size=len(data)), mock.patch.object(smoke.release, 'MAX_BINARY', 6), \
                    mock.patch.object(smoke.release, 'binary_digest') as digest, \
                    mock.patch.object(subprocess, 'run') as run:
                with self.assertRaisesRegex(ValueError, 'size'):
                    smoke.install_build(source, root, smoke.release.MACOS, 'v1.0.0')
                digest.assert_not_called()
                run.assert_not_called()

    def test_snapshot_is_independent_and_preserves_build_bytes(self):
        source = self.root / 'nrea'
        data = b'build' * 220000
        source.write_bytes(data)
        snapshot, digest, size = smoke.snapshot_build(source, self.root)
        source.write_bytes(b'rebuilt')
        self.assertEqual(snapshot.read_bytes(), data)
        self.assertEqual(size, len(data))
        self.assertEqual(smoke.release.binary_digest(snapshot, size), digest)

    def test_nonregular_source_never_reaches_mark_check(self):
        with mock.patch.object(smoke.install_signed, 'check_download_mark') as mark:
            with self.assertRaisesRegex(ValueError, 'regular'):
                smoke.snapshot_build(self.root, self.root)
            mark.assert_not_called()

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
