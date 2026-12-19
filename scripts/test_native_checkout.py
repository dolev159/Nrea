"""Native checkout smoke controls. Never execute a downloaded asset."""
from contextlib import redirect_stderr, redirect_stdout
import io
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

    def test_cli_emits_one_receipt_and_distinguishes_unmeasured_controls(self):
        def stage(source, root, asset, tag, *, require_publisher):
            print('installation diagnostic')
            self.assertEqual(require_publisher, signed)
            return source, 'a' * 64

        for host, flags in [('macos', []), ('macos', ['--require-publisher']), ('windows', [])]:
            signed = host != 'macos' or bool(flags)
            args = ['smoke', host, str(self.root), *flags]
            output, diagnostics = io.StringIO(), io.StringIO()
            with self.subTest(host=host, flags=flags), mock.patch.object(sys, 'argv', args), \
                    mock.patch.object(smoke, 'check_host', return_value=('asset', 'nrea')), \
                    mock.patch.object(smoke, 'install_build', side_effect=stage), \
                    mock.patch.object(smoke, 'exercise', return_value=2), \
                    redirect_stdout(output), redirect_stderr(diagnostics):
                smoke.main()
                receipt = json.loads(output.getvalue())
                self.assertIs(receipt['wrong_publisher_rejected'], True if signed else None)
                self.assertEqual(receipt['installer'], 'test-signed' if signed else 'local-checksum')
                self.assertIn('installation diagnostic', diagnostics.getvalue())

    def capture(self, host, exercise, *, directory=None):
        _, _, asset, name = smoke.HOSTS[host]
        build = self.root / 'build'
        build.mkdir(exist_ok=True)
        source = build / name
        source.write_bytes(b'fixture')
        args = ['smoke', host, str(build), '--receipt-dir', str(directory or self.root)]

        def stage(source, root, asset, tag, *, require_publisher):
            self.assertTrue(require_publisher)
            installed = root / name
            shutil.copyfile(source, installed)
            return installed, smoke.release.binary_digest(source, source.stat().st_size)

        with mock.patch.object(sys, 'argv', args), mock.patch.object(smoke, 'check_host', return_value=(asset, name)), \
                mock.patch.object(smoke, 'install_build', side_effect=stage), \
                mock.patch.object(smoke, 'exercise', side_effect=exercise), \
                redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            smoke.main()
            return output.getvalue()

    def test_saved_receipt_matches_signed_stdout_without_shell_encoding(self):
        for host in ('windows', 'macos'):
            with self.subTest(host=host):
                output = self.capture(host, lambda *args: 2)
                path = self.root / (host + '.json')
                self.assertEqual(path.read_bytes(), output.encode('ascii'))
                record = json.loads(output)
                self.assertEqual(record['host'], host)
                self.assertIs(record['wrong_publisher_rejected'], True)
                self.assertEqual(record['installer'], 'test-signed')
                self.assertEqual(record['verified'], 2)
                if sys.platform != 'win32':
                    self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_capture_refuses_existing_or_racing_file(self):
        path = self.root / 'windows.json'

        def race(*args):
            path.write_bytes(b'preserve')
            return 1

        with self.assertRaisesRegex(ValueError, 'overwrite'):
            self.capture('windows', race)
        with self.assertRaises(SystemExit):
            self.capture('windows', lambda *args: self.fail('unexpected exercise'))
        self.assertEqual(path.read_bytes(), b'preserve')

    def test_capture_rejects_build_directory(self):
        with self.assertRaisesRegex(ValueError, 'outside'):
            self.capture('macos', lambda *args: self.fail('unexpected exercise'), directory=self.root / 'build')

    def test_capture_rechecks_source_and_installed_bytes(self):
        for replace_source in (True, False):
            def change(installed, *args):
                target = self.root / 'build' / 'nrea' if replace_source else installed
                target.write_bytes(b'changed')
                return 1

            with self.subTest(source=replace_source), self.assertRaisesRegex(RuntimeError, 'bytes changed'):
                self.capture('macos', change)
            self.assertFalse((self.root / 'macos.json').exists())

    def test_capture_never_saves_failed_or_invalid_exercise(self):
        for outcome in (RuntimeError('failed'), True, 0):
            def exercise(*args):
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome

            with self.subTest(outcome=outcome), self.assertRaises(RuntimeError):
                self.capture('windows', exercise)
            self.assertFalse((self.root / 'windows.json').exists())

    def replay(self, *, trusted=True, modified='app.js', status=1, arch='x86_64', clean_changes=None,
               protect_changes=None, report_changes=None, **changes):
        def respond(args, **kwargs):
            command = args[2]
            code = 0
            if command == 'keygen':
                return subprocess.CompletedProcess(args, code)
            if command == 'doctor':
                data = {'arch': arch, 'os': 'windows'}
            elif command == 'protect':
                stage = args[args.index('--output') + 1]
                stage.mkdir()
                (stage / 'app.js').write_bytes(b'original')
                data = {'dry_run': False, 'manifest_written': True, 'manifest_signed': True, 'files_copied': 1}
                data.update(protect_changes or {})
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
            data.update(schema_version='1.0', tool={'name': 'nrea', 'version': '1.0.0'})
            data.update((report_changes or {}).get((command, code), {}))
            args[-1].write_text(json.dumps(data), encoding='utf-8')
            return subprocess.CompletedProcess(args, code)

        with mock.patch.object(subprocess, 'run', side_effect=respond):
            return smoke.exercise(self.root / 'nrea.exe', self.root, 'windows', '1.0.0')

    def test_each_native_report_requires_checkout_identity(self):
        for phase in (('doctor', 0), ('protect', 0), ('verify', 0), ('verify', 1)):
            for change in ({'schema_version': None}, {'tool': None},
                           {'tool': {'name': 'other', 'version': '1.0.0'}},
                           {'tool': {'name': 'nrea', 'version': '0.9.0'}}):
                with self.subTest(phase=phase, change=change), self.assertRaisesRegex(RuntimeError, 'identity'):
                    self.replay(report_changes={phase: change})
                stage = self.root / 'staged copy'
                if stage.exists():
                    shutil.rmtree(stage)

    def test_protection_must_sign_and_cover_the_verified_inventory(self):
        for change in ({'dry_run': True}, {'dry_run': 0}, {'manifest_written': False},
                       {'manifest_signed': 1}, {'files_copied': True}, {'files_copied': 0},
                       {'files_copied': 1.0}, {'files_copied': 2}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.replay(protect_changes=change)
            self.assertEqual((self.root / 'staged copy/app.js').read_bytes(), b'original')
            shutil.rmtree(self.root / 'staged copy')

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

    def test_mixed_failures_do_not_prove_isolated_file_tampering(self):
        issues = [{'kind': 'modified', 'path': 'app.js'}, {'kind': 'unsigned', 'path': 'manifest'}]
        for change in [{'files_missing': 1}, {'files_unexpected': 1}, {'files_verified': 1},
                       {'files_expected': 2}, {'signature_trusted': False}, {'issues': issues}]:
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, 'app.js'):
                self.replay(**change)
            shutil.rmtree(self.root / 'staged copy')

    def test_wrong_binary_architecture(self):
        with self.assertRaisesRegex(RuntimeError, 'platform'):
            self.replay(arch='aarch64')


if __name__ == '__main__':
    unittest.main()
