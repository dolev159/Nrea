"""Tests for release-workflow asset allowlisting and optional metadata signing."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prepare_release_assets as prep
import release_metadata as rm
import release_workflow_sign as signer
import check_native_receipts as receipts
import check_release_preflight as preflight


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github' / 'workflows' / 'release.yml'
NATIVE = ROOT / 'fixtures/native-audit-demo/release/stripped'
MACHO = ROOT / 'fixtures/macho-audit-demo/release/stripped/macho'
def _with_elf_machine(data, machine):
    buf = bytearray(data)
    buf[18:20] = machine
    return bytes(buf)


def _with_macho_cpu(data, cpu):
    buf = bytearray(data)
    buf[4:8] = cpu.to_bytes(4, 'little')
    return bytes(buf)


_LINUX_X64 = (NATIVE / 'linux/native-audit-stripped.elf').read_bytes()
_MACOS_X64 = (MACHO / 'native-audit-stripped.macho').read_bytes()
BINARY_BYTES = {
    'nrea-linux-x86_64': _LINUX_X64,
    'nrea-linux-aarch64': _with_elf_machine(_LINUX_X64, b'\xb7\0'),
    'nrea-macos-x86_64': _MACOS_X64,
    'nrea-macos-aarch64': _with_macho_cpu(_MACOS_X64, 0x0100000C),
    'nrea-windows-x86_64.exe': (NATIVE / 'win/native-audit-stripped.exe').read_bytes(),
}


def sha_line(name, data, newline='\n'):
    return f'{hashlib.sha256(data).hexdigest()}  {name}{newline}'.encode('ascii')


def write_dist(root, binaries=None, newline='\n'):
    binaries = BINARY_BYTES if binaries is None else binaries
    dist = Path(root) / 'dist'
    for name, data in binaries.items():
        folder = dist / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(data)
        (folder / (name + '.sha256')).write_bytes(sha_line(name, data, newline))
    return dist


def keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode('ascii')
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('ascii')
    return private_pem, public_pem


class PrepareReleaseAssetsTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)

    def test_collects_only_allowlisted_verified_assets(self):
        dist = write_dist(self.root)
        out = self.root / 'release-assets'
        names = prep.collect(dist, out)
        self.assertEqual(names, list(prep.EXPECTED_ASSETS))
        self.assertEqual(sorted(p.name for p in out.iterdir()), sorted(prep.EXPECTED_ASSETS))
        for name, data in BINARY_BYTES.items():
            self.assertEqual((out / name).read_bytes(), data)
            self.assertEqual((out / (name + '.sha256')).read_bytes(), sha_line(name, data))

    def test_entry_limit_is_shared_by_all_artifact_directories(self):
        dist = write_dist(self.root)
        count = len(prep.EXPECTED_ASSETS) + len(BINARY_BYTES)
        with mock.patch.object(prep, 'MAX_DIST_ENTRIES', count):
            self.assertEqual(set(prep.scan_dist(dist)), set(prep.EXPECTED_ASSETS))
            (dist / 'extra').mkdir()
            with mock.patch.object(prep, 'binary_digest', side_effect=AssertionError), \
                    self.assertRaisesRegex(ValueError, 'entry limit'):
                prep.collect(dist, self.root / 'out')
            self.assertFalse((self.root / 'out').exists())

    def test_wide_directory_stops_at_first_excess_entry(self):
        def entries():
            for index in range(prep.MAX_DIST_ENTRIES + 1):
                yield self.root / str(index)
            self.fail('read past the first excess entry')

        with mock.patch.object(os, 'scandir', return_value=contextlib.nullcontext(entries())), \
                self.assertRaisesRegex(ValueError, 'entry limit'):
            prep.scan_dist(self.root)

    def test_depth_limit_includes_empty_directories(self):
        dist = write_dist(self.root)
        deepest = dist.joinpath(*(['nested'] * prep.MAX_DIST_DEPTH))
        deepest.mkdir(parents=True)
        self.assertEqual(set(prep.scan_dist(dist)), set(prep.EXPECTED_ASSETS))
        (deepest / 'extra').mkdir()
        with self.assertRaisesRegex(ValueError, 'depth limit'):
            prep.collect(dist, self.root / 'out')
        self.assertFalse((self.root / 'out').exists())

    def test_queued_directory_replaced_before_descent(self):
        dist = write_dist(self.root)
        original = rm.real_directory

        def replace(path, label):
            if path.parent == dist:
                path.rename(self.root / 'saved')
                path.mkdir()
            return original(path, label)

        with mock.patch.object(rm, 'real_directory', replace), self.assertRaisesRegex(ValueError, 'directory changed'):
            prep.collect(dist, self.root / 'out')
        self.assertFalse((self.root / 'out').exists())

    def test_accepts_crlf_checksums(self):
        dist = write_dist(self.root, newline='\r\n')
        out = self.root / 'release-assets'
        prep.collect(dist, out)
        self.assertEqual((out / 'nrea-linux-x86_64.sha256').read_bytes(),
                         sha_line('nrea-linux-x86_64', BINARY_BYTES['nrea-linux-x86_64'], '\r\n'))

    def test_checksum_replacement_between_inspection_and_open_fails(self):
        name = prep.BINARIES[0]
        path = self.root / (name + '.sha256')
        path.write_bytes(sha_line(name, BINARY_BYTES[name]))
        replacement = self.root / 'replacement'
        replacement.write_bytes(path.read_bytes())
        inspect = rm.regular_file_info

        def replace_after_inspection(source, label):
            before = inspect(source, label)
            replacement.replace(source)
            return before

        with mock.patch.object(rm, 'regular_file_info', side_effect=replace_after_inspection):
            with self.assertRaises(ValueError):
                prep.parse_sha_file(path, name)

    def test_relabelled_binaries_with_matching_checksums_fail(self):
        for expected in BINARY_BYTES:
            for actual, payload in BINARY_BYTES.items():
                if expected == actual:
                    continue
                with self.subTest(expected=expected, actual=actual):
                    root = self.root / expected / actual
                    dist = write_dist(root, {**BINARY_BYTES, expected: payload})
                    out = root / 'release-assets'
                    with self.assertRaisesRegex(ValueError, 'platform header mismatch') as error:
                        prep.collect(dist, out)
                    self.assertIn(expected, str(error.exception))
                    self.assertFalse(out.exists())

    def test_library_cannot_replace_macos_executable(self):
        name = 'nrea-macos-x86_64'
        library = (MACHO / 'native-audit-stripped.dylib').read_bytes()
        dist = write_dist(self.root, {**BINARY_BYTES, name: library})
        out = self.root / 'release-assets'
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            status = prep.main(['--dist', str(dist), '--out-dir', str(out)])
        self.assertEqual(status, 1)
        self.assertIn(name, errors.getvalue())
        self.assertIn('Mach-O', errors.getvalue())
        self.assertFalse(out.exists())

    def test_checksum_mismatch_fails_without_output(self):
        dist = write_dist(self.root)
        (dist / 'nrea-linux-x86_64' / 'nrea-linux-x86_64').write_bytes(b'tampered')
        out = self.root / 'release-assets'
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            prep.collect(dist, out)
        self.assertFalse(out.exists())

    def test_collector_obeys_the_release_size_limit_before_copying(self):
        name = 'nrea-linux-x86_64'
        for size in (0, 65):
            with self.subTest(size=size), mock.patch.object(rm, 'MAX_ASSET', 64):
                root = self.root / str(size)
                dist = write_dist(root, {**BINARY_BYTES, name: bytes(size)})
                out = root / 'release-assets'
                with self.assertRaisesRegex(ValueError, 'invalid asset size') as error:
                    prep.collect(dist, out)
                self.assertTrue(any(item in str(error.exception) for item in BINARY_BYTES))
                self.assertFalse(out.exists())

    def test_exact_limit_is_allowed(self):
        maximum = max(map(len, BINARY_BYTES.values()))
        dist = write_dist(self.root)
        with mock.patch.object(rm, 'MAX_ASSET', maximum):
            self.assertEqual(prep.collect(dist, self.root / 'out'), list(prep.EXPECTED_ASSETS))

    def test_oversized_checksum_fails_before_output(self):
        dist = write_dist(self.root)
        name = 'nrea-linux-x86_64'
        (dist / name / (name + '.sha256')).write_bytes(bytes(prep.MAX_SHA_FILE + 1))
        with self.assertRaisesRegex(ValueError, 'invalid checksum size'):
            prep.collect(dist, self.root / 'out')
        self.assertFalse((self.root / 'out').exists())

    def test_copy_never_writes_beyond_validated_length(self):
        source, target = self.root / 'source', self.root / 'target'
        source.write_bytes(b'authorized' + b'extra')
        with mock.patch.object(prep, 'CHUNK', 3), self.assertRaisesRegex(ValueError, 'size changed'):
            prep.copy_exact(source, target, len(b'authorized'))
        self.assertEqual(target.read_bytes(), b'authorized')

    def test_copy_length_changes_are_rejected_and_cleaned_up(self):
        name = 'nrea-linux-x86_64'
        for payload in [b'', BINARY_BYTES[name] + b'changed']:
            root = self.root / str(len(payload))
            dist = write_dist(root)
            out = root / 'out'
            original = Path.mkdir

            def change_after_validation(path, *args, **kwargs):
                original(path, *args, **kwargs)
                if path == out:
                    (dist / name / name).write_bytes(payload)

            with self.subTest(size=len(payload)), mock.patch.object(Path, 'mkdir', change_after_validation):
                with self.assertRaisesRegex(ValueError, 'size changed during copy'):
                    prep.collect(dist, out)
                self.assertFalse(out.exists())

    def test_rollback_preserves_foreign_files_and_exclusive_create_collisions(self):
        dist = write_dist(self.root)
        out = self.root / 'out'
        original = Path.mkdir
        collision = out / prep.EXPECTED_ASSETS[-1]

        def populate(path, *args, **kwargs):
            original(path, *args, **kwargs)
            if path == out:
                (out / 'unrelated').write_bytes(b'keep')
                collision.write_bytes(b'not ours')

        with mock.patch.object(Path, 'mkdir', populate), self.assertRaises(FileExistsError):
            prep.collect(dist, out)
        self.assertTrue(out.is_dir())
        self.assertEqual({entry.name for entry in out.iterdir()}, {'unrelated', collision.name})
        self.assertEqual(collision.read_bytes(), b'not ours')
        self.assertEqual((out / 'unrelated').read_bytes(), b'keep')

    def test_rollback_preserves_replaced_asset_and_original_failure(self):
        dist = write_dist(self.root)
        out = self.root / 'out'
        replacement = self.root / 'replacement'
        replacement.write_bytes(b'keep')
        binary = prep.BINARIES[0]

        def replace_then_fail(path):
            replacement.replace(path)
            raise OSError('header read failed')

        with mock.patch.dict(prep.HEADER_CHECKS, {binary: replace_then_fail}):
            with self.assertRaisesRegex(OSError, 'header read failed'):
                prep.collect(dist, out)
        self.assertTrue(out.is_dir())
        self.assertEqual(list(out.iterdir()), [out / binary])
        self.assertEqual((out / binary).read_bytes(), b'keep')

    def test_rollback_does_not_enter_substituted_output_directory(self):
        dist = write_dist(self.root)
        out = self.root / 'out'
        binary = prep.BINARIES[0]

        def swap_directory(path):
            out.rename(self.root / 'moved')
            out.mkdir()
            path.write_bytes(b'keep')
            raise KeyboardInterrupt

        with mock.patch.dict(prep.HEADER_CHECKS, {binary: swap_directory}), self.assertRaises(KeyboardInterrupt):
            prep.collect(dist, out)
        self.assertTrue((out / binary).is_file())
        self.assertEqual((out / binary).read_bytes(), b'keep')

    @unittest.skipIf(os.name == 'nt', 'symlink privilege is not assumed on Windows')
    def test_rollback_ignores_redirected_output_and_keeps_original_error(self):
        dist = write_dist(self.root)
        out = self.root / 'out'
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        unrelated = elsewhere / prep.BINARIES[0]
        unrelated.write_bytes(b'keep')

        def redirect(path):
            out.rename(self.root / 'moved')
            out.symlink_to(elsewhere, target_is_directory=True)
            raise OSError('stop collection')

        with mock.patch.dict(prep.HEADER_CHECKS, {prep.BINARIES[0]: redirect}):
            with self.assertRaisesRegex(OSError, 'stop collection'):
                prep.collect(dist, out)
        self.assertTrue(out.is_symlink())
        self.assertEqual(unrelated.read_bytes(), b'keep')

    def test_changed_sidecar_after_validation_is_not_owned_for_cleanup(self):
        dist = write_dist(self.root)
        out = self.root / 'out'
        sidecar = out / (prep.BINARIES[0] + '.sha256')

        def edit_after_review(path):
            sidecar.write_bytes(b'changed')

        with mock.patch.dict(prep.HEADER_CHECKS, {prep.BINARIES[-1]: edit_after_review}):
            with self.assertRaisesRegex(ValueError, 'output changed'):
                prep.collect(dist, out)
        self.assertEqual(list(out.iterdir()), [sidecar])
        self.assertEqual(sidecar.read_bytes(), b'changed')

    @unittest.skipUnless(os.name == 'posix', 'POSIX inode change time')
    def test_same_size_edit_with_restored_mtime_is_not_removed(self):
        dist = write_dist(self.root)
        out = self.root / 'out'
        sidecar = out / (prep.BINARIES[0] + '.sha256')
        changed = b'x' * len(sha_line(prep.BINARIES[0], BINARY_BYTES[prep.BINARIES[0]]))

        inspect = rm.regular_file_info

        def changed_ctime(path, label):
            current = inspect(path, label)
            if path == sidecar and label == 'copied asset':
                return mock.Mock(wraps=current, st_dev=current.st_dev, st_ino=current.st_ino,
                                 st_nlink=current.st_nlink, st_mtime_ns=current.st_mtime_ns,
                                 st_size=current.st_size, st_ctime_ns=current.st_ctime_ns + 1)
            return current

        def edit_after_review(path):
            before = sidecar.stat()
            sidecar.write_bytes(changed)
            os.utime(sidecar, ns=(before.st_atime_ns, before.st_mtime_ns))
            raise OSError('review stopped')

        with mock.patch.dict(prep.HEADER_CHECKS, {prep.BINARIES[-1]: edit_after_review}):
            with mock.patch.object(rm, 'regular_file_info', changed_ctime), self.assertRaisesRegex(OSError, 'review stopped'):
                prep.collect(dist, out)
        self.assertTrue(sidecar.exists())
        self.assertEqual(sidecar.read_bytes(), changed)

    def test_late_extra_file_blocks_handoff_without_deleting_it(self):
        dist = write_dist(self.root)
        out = self.root / 'out'

        def add_extra(path):
            (path.parent / 'extra').write_bytes(b'keep')

        with mock.patch.dict(prep.HEADER_CHECKS, {prep.BINARIES[-1]: add_extra}):
            with self.assertRaisesRegex(ValueError, 'output changed'):
                prep.collect(dist, out)
        self.assertEqual(list(out.iterdir()), [out / 'extra'])
        self.assertEqual((out / 'extra').read_bytes(), b'keep')

    def test_missing_asset_fails(self):
        dist = write_dist(self.root)
        (dist / 'nrea-windows-x86_64.exe' / 'nrea-windows-x86_64.exe.sha256').unlink()
        with self.assertRaisesRegex(ValueError, 'missing release asset'):
            prep.collect(dist, self.root / 'release-assets')

    def test_unexpected_asset_fails(self):
        dist = write_dist(self.root)
        (dist / 'extra.bin').write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError, 'unexpected release asset'):
            prep.collect(dist, self.root / 'release-assets')

    def test_duplicate_asset_fails(self):
        dist = write_dist(self.root)
        duplicate = dist / 'duplicate'
        duplicate.mkdir()
        (duplicate / 'nrea-linux-x86_64').write_bytes(b'dup')
        with self.assertRaisesRegex(ValueError, 'duplicate release asset'):
            prep.collect(dist, self.root / 'release-assets')

    def test_malformed_or_wrong_checksum_file_fails(self):
        cases = [
            b'not-a-checksum',
            b'0' * 64 + b'  wrong-name\n',
            b'A' * 64 + b'  nrea-linux-x86_64\n',
            b'0' * 64 + b' nrea-linux-x86_64\n',
            b'0' * 64 + b'  nrea-linux-x86_64\n' + b'0' * 64 + b'  nrea-linux-x86_64\n',
            b'\xff' * 10,
        ]
        for index, payload in enumerate(cases):
            root = self.root / f'case-{index}'
            root.mkdir()
            dist = write_dist(root)
            (dist / 'nrea-linux-x86_64' / 'nrea-linux-x86_64.sha256').write_bytes(payload)
            with self.assertRaises(ValueError):
                prep.collect(dist, root / 'release-assets')

    def test_existing_output_directory_is_rejected(self):
        dist = write_dist(self.root)
        out = self.root / 'release-assets'
        out.mkdir()
        with self.assertRaisesRegex(ValueError, 'must not already exist'):
            prep.collect(dist, out)

    @unittest.skipIf(os.name == 'nt', 'symlink privilege is not assumed on Windows')
    def test_symlink_in_dist_is_rejected(self):
        dist = write_dist(self.root)
        link = dist / 'link'
        link.symlink_to(dist / 'nrea-linux-x86_64' / 'nrea-linux-x86_64')
        with self.assertRaisesRegex(ValueError, 'link or reparse point'):
            prep.collect(dist, self.root / 'release-assets')

    @unittest.skipIf(os.name == 'nt', 'symlink privilege is not assumed on Windows')
    def test_nested_directory_and_dangling_links_are_reported_before_copy(self):
        dist = write_dist(self.root)
        out = self.root / 'release-assets'
        link = dist / 'nrea-macos-x86_64' / 'linked-entry'
        for target in (dist / 'nrea-linux-x86_64', self.root / 'missing'):
            with self.subTest(target=target.name):
                link.symlink_to(target, target_is_directory=True)
                with self.assertRaisesRegex(ValueError, 'link or reparse point is not allowed: linked-entry'):
                    prep.collect(dist, out)
                self.assertFalse(out.exists())
                link.unlink()

    def test_cli_success_and_failure_exit_codes(self):
        dist = write_dist(self.root)
        out = self.root / 'release-assets'
        self.assertEqual(prep.main(['--dist', str(dist), '--out-dir', str(out)]), 0)
        self.assertTrue(out.is_dir())
        (dist / 'nrea-linux-x86_64' / 'nrea-linux-x86_64').write_bytes(b'tampered')
        self.assertEqual(prep.main(['--dist', str(dist), '--out-dir', str(self.root / 'second')]), 1)


class ReleaseWorkflowSignTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.assets = self.root / 'assets'
        self.assets.mkdir()
        for name, data in BINARY_BYTES.items():
            (self.assets / name).write_bytes(data)
            (self.assets / (name + '.sha256')).write_bytes(sha_line(name, data))
        self.out = self.root / 'nrea-release-metadata.json'
        self.private_pem, self.public_pem = keypair()
        self.env = {
            signer.PRIVATE_ENV: self.private_pem,
            signer.PUBLIC_ENV: self.public_pem,
        }
        self.public_path = self.root / 'public.pem'
        self.public_path.write_text(self.public_pem, encoding='ascii')

    def call(self, env=None, tag='v1.2.3', out=None, provenance_out=None, commit='a' * 40, run_id='12345',
             require_signing=False):
        stdout = io.StringIO()
        stderr = io.StringIO()
        args = [
            '--assets-dir', str(self.assets),
            '--tag', tag,
            '--out', str(self.out if out is None else out),
            '--issued-utc', '2020-01-01T00:00:00Z',
        ]
        if require_signing:
            args.append('--require-signing')
        if provenance_out is not None:
            args += ['--provenance-out', str(provenance_out), '--commit', commit, '--run-id', run_id]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = signer.main(args, env=self.env if env is None else env)
        return code, stdout.getvalue(), stderr.getvalue()

    def build_receipts(self):
        folder = self.root / 'receipts'
        folder.mkdir()
        for host, name in receipts.HOSTS.items():
            data = BINARY_BYTES[name]
            (self.assets / name).write_bytes(data)
            (self.assets / (name + '.sha256')).write_bytes(sha_line(name, data))
            receipt = {'host': host, 'arch': 'x86_64', 'version': '1.2.3',
                       'checkout_sha256': hashlib.sha256(data).hexdigest(), 'verified': 3,
                       'modified_rejected': True, 'installer': 'test-signed',
                       'wrong_publisher_rejected': True}
            (folder / (host + '.json')).write_text(json.dumps(receipt), encoding='ascii')
        self.assertEqual(self.call()[0], 0)
        return folder

    def match_receipts(self, expected, *options):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = receipts.main(['--tag', 'v1.2.3', '--metadata', str(self.out),
                                  '--assets-dir', str(self.assets), '--public-key', str(self.public_path),
                                  '--receipts-dir', str(self.root / 'receipts'), *options])
        self.assertEqual(code, expected, output.getvalue())
        result = json.loads(output.getvalue())
        self.assertIs(result['matched'], expected == 0)
        return result

    def desktop_policy(self):
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        self.build_receipts()
        private, public = keypair()
        key = load_pem_private_key(private.encode('ascii'), password=None)
        proof = self.root / 'release.sig'
        proof.write_bytes(key.sign(receipts.release.publisher_statement(self.assets, 'v1.2.3')))
        publisher = self.root / 'publisher.pem'
        publisher.write_text(public, encoding='ascii')
        return ['--signed-desktop-pair', '--signature', str(proof), '--publisher-key', str(publisher),
                '--minimum-tag', 'v1.2.3']

    def test_desktop_pair_requires_exact_hosts_and_signed_installs(self):
        options = self.desktop_policy()
        folder = self.root / 'receipts'
        self.match_receipts(1, *options)
        (folder / 'linux.json').unlink()
        self.match_receipts(1)
        result = self.match_receipts(0, *options)
        self.assertEqual(set(result['hosts']), {'windows', 'macos'})
        self.assertIs(result['detached_signature_verified'], True)
        self.assertIs(result['receipts_authenticated'], False)
        for host in ('macos', 'windows'):
            path = folder / (host + '.json')
            original = path.read_bytes()
            record = json.loads(original)
            for changes in [{'installer': 'local-checksum', 'wrong_publisher_rejected': None},
                            {'wrong_publisher_rejected': False}, {'checkout_sha256': '0' * 64}]:
                path.write_text(json.dumps({**record, **changes}), encoding='ascii')
                self.assertEqual(self.match_receipts(1, *options)['error'], host + ' receipt rejected')
            path.write_bytes(original)

    def test_receipt_matching_rejects_repeated_approvals_before_io(self):
        required = ['--tag', '--metadata', '--assets-dir', '--public-key', '--receipts-dir']
        optional = ['--signature', '--publisher-key', '--minimum-tag', '--provenance',
                    '--require-commit', '--require-run-id']
        base = [item for option in required for item in (option, 'first-input')]
        for option in required + optional:
            for repeated in ('first-input', 'other-input'):
                args = base if option in required else [*base, option, 'first-input']
                with self.subTest(option=option, repeated=repeated), mock.patch.object(receipts, 'check', return_value={}) as check:
                    errors = io.StringIO()
                    with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as exit_code:
                        receipts.main([*args, f'{option}={repeated}'])
                    self.assertEqual(exit_code.exception.code, 2)
                    self.assertIn(f'supply {option} only once', errors.getvalue())
                    self.assertNotIn('first-input', errors.getvalue())
                    self.assertNotIn('other-input', errors.getvalue())
                    check.assert_not_called()

    def test_receipt_revocation_policy_is_unambiguous(self):
        listing = ['--revocation-list', 'private-list']
        key = ['--revocation-public-key', 'private-key-path']
        ring = ['--revocation-keyring', 'private-keyring']
        for options in (listing, key, ring, listing + key + ring, listing * 2 + key,
                        listing + key * 2, listing + ring * 2):
            with self.subTest(options=options):
                result = self.match_receipts(1, *options)
                self.assertIn('one signed revocation list', result['error'])
                self.assertNotIn('private', str(result))

    def test_signed_revocations_cover_each_receipt_mode(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        pair, pin = self.pinned_pair()
        authority = Ed25519PrivateKey.generate()
        public = authority.public_key()
        pem = self.root / 'authority.pem'
        pem.write_bytes(public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        ring = self.root / 'authority.json'
        ring.write_text(json.dumps({'schema': rm.KEYRING_SCHEMA, 'keys': [
            {'key_id': rm.key_id_for(public), 'public_key': public.public_bytes_raw().hex()}]}))
        listing = self.root / 'list.json'
        signer_id = json.loads(self.out.read_bytes())['key_id']
        for mode in (pair + pin, pair, []):
            if not mode:
                linux = self.root / 'receipts' / 'linux.json'
                record = json.loads(linux.with_name('windows.json').read_bytes())
                linux.write_text(json.dumps(dict(record, host='linux', checkout_sha256=hashlib.sha256(
                    BINARY_BYTES[receipts.HOSTS['linux']]).hexdigest())))
            self.assertIs(self.match_receipts(0, *mode)['signed_revocations_checked'], False)
            for option, path in (('--revocation-public-key', pem), ('--revocation-keyring', ring)):
                args = [*mode, '--revocation-list', str(listing), option, str(path)]
                with self.subTest(mode=mode, option=option):
                    listing.write_text(json.dumps(rm.build_signed_revocation_list([], ['v1.0.0'], authority)))
                    with mock.patch.object(rm, 'scan_assets', wraps=rm.scan_assets) as scan:
                        report = self.match_receipts(0, *args)
                    scan.assert_called_once()
                    self.assertIs(report['signed_revocations_checked'], True)
                    self.assertIs(report['receipts_authenticated'], False)
                    for rejected in (rm.build_signed_revocation_list([signer_id], [], authority),
                                     rm.build_signed_revocation_list([], ['v1.2.3'], authority),
                                     rm.build_signed_revocation_list([], ['v1.0.0'], Ed25519PrivateKey.generate()),
                                     {'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': []}):
                        listing.write_text(json.dumps(rejected))
                        with mock.patch.object(receipts, 'check_receipt') as review:
                            self.match_receipts(1, *args)
                        review.assert_not_called()

    def test_desktop_pair_checks_detached_policy_and_sidecars(self):
        options = self.desktop_policy()
        self.match_receipts(1, *options[1:])
        (self.root / 'receipts' / 'linux.json').unlink()
        for index in (1, 3, 5):
            self.match_receipts(1, *options[:index], *options[index + 2:])
        self.match_receipts(1, *options[:-1], 'v1.2.4')
        self.match_receipts(1, *options[:4], str(self.public_path), *options[5:])
        proof = Path(options[2])
        original = proof.read_bytes()
        proof.write_bytes(bytes(64))
        self.match_receipts(1, *options)
        proof.write_bytes(original)
        name = receipts.HOSTS['macos']
        (self.assets / (name + '.sha256')).write_bytes(sha_line(name, b'different'))
        self.out.unlink()
        self.assertEqual(self.call()[0], 0)
        self.assertIn('checksum differs', self.match_receipts(1, *options)['error'])

    def pinned_pair(self):
        options = self.desktop_policy()
        (self.root / 'receipts' / 'linux.json').unlink()
        self.out.unlink()
        proof = self.root / 'provenance.json'
        self.assertEqual(self.call(provenance_out=proof)[0], 0)
        return options, ['--provenance', str(proof), '--require-commit', 'a' * 40, '--require-run-id', '12345']

    def test_pair_returns_verified_release_build_without_reopening_metadata(self):
        options, pin = self.pinned_pair()
        self.assertIsNone(self.match_receipts(0, *options)['verified_release_build'])
        with mock.patch.object(rm, 'scan_assets', wraps=rm.scan_assets) as scan, \
                mock.patch.object(rm, 'read_json_bytes', wraps=rm.read_json_bytes) as read:
            result = self.match_receipts(0, *options, *pin)
        scan.assert_called_once()
        self.assertEqual(sum(call.args[0] == self.out for call in read.call_args_list), 1)
        self.assertIs(result['receipts_authenticated'], False)
        self.assertIs(result['detached_signature_verified'], True)
        self.assertEqual(result['verified_release_build'], {
            'commit': 'a' * 40, 'run_id': '12345', 'metadata_sha256': hashlib.sha256(self.out.read_bytes()).hexdigest()})

    def test_pair_binds_exact_receipt_bytes_separately_from_build(self):
        options, build = self.pinned_pair()
        folder = self.root / 'receipts'
        paths = {host: folder / (host + '.json') for host in ('windows', 'macos')}
        digests = {host: hashlib.sha256(path.read_bytes()).hexdigest() for host, path in paths.items()}
        pins = ['--windows-receipt-sha256', digests['windows'], '--macos-receipt-sha256', digests['macos']]
        self.assertIsNone(self.match_receipts(0, *options)['verified_receipt_sha256'])
        with mock.patch.object(rm, 'read_checked_input', wraps=rm.read_checked_input) as read:
            result = self.match_receipts(0, *options, *build, *pins)
        self.assertEqual(result['verified_receipt_sha256'], digests)
        self.assertFalse(result['receipts_authenticated'])
        for host, path in paths.items():
            self.assertEqual(sum(call.args[0] == path for call in read.call_args_list), 1)
            original = path.read_bytes()
            path.write_bytes(original + b'\n')
            self.match_receipts(0, *options, *build)
            self.assertEqual(self.match_receipts(1, *options, *build, *pins)['error'], host + ' receipt rejected')
            path.write_bytes(original)
        self.match_receipts(1, *options, pins[0], pins[3], pins[2], pins[1])
        self.match_receipts(1, *options, *pins, *build[:-1], '54321')

    def test_receipt_pins_require_one_per_host_and_pair_mode(self):
        options, _ = self.pinned_pair()
        pins = ['--windows-receipt-sha256', 'a' * 64, '--macos-receipt-sha256', 'b' * 64]
        for invalid in [pins[:2], pins[2:], pins + pins[:2], pins + pins[2:],
                        pins[:-1] + [''], pins[:-1] + ['A' * 64], pins[:-1] + ['z' * 64]]:
            with self.subTest(args=invalid):
                self.assertIn('one lowercase', self.match_receipts(1, *options, *invalid)['error'])
        self.assertIn('one lowercase', self.match_receipts(1, *pins)['error'])

    def test_build_pin_requires_all_fields_and_pair_mode(self):
        options, pin = self.pinned_pair()
        for index in (0, 2, 4):
            with self.subTest(missing=pin[index]):
                result = self.match_receipts(1, *options, *pin[:index], *pin[index + 2:])
                self.assertIn('build pin requires', result['error'])
        self.assertIn('build pin requires', self.match_receipts(1, *pin)['error'])

    def test_build_pin_rejects_wrong_run_commit_or_provenance_signature(self):
        options, pin = self.pinned_pair()
        for index, value in [(3, 'b' * 40), (3, 'A' * 40), (5, '54321'), (5, '012345'), (5, 'invalid')]:
            with self.subTest(value=value):
                changed = pin.copy()
                changed[index] = value
                self.match_receipts(1, *options, *changed)
        path = Path(pin[1])
        record = json.loads(path.read_bytes())
        record['signature'] = '0' * 128
        path.write_text(json.dumps(record), encoding='ascii')
        self.match_receipts(1, *options, *pin)

    def test_pair_rejects_equivalent_checksum_substitution_after_authentication(self):
        pair, build = self.pinned_pair()
        authenticate = receipts.release.authenticate
        for name in receipts.release.BINARIES:
            path = self.assets / (name + '.sha256')
            original = path.read_bytes()

            def substitute(*args):
                authenticate(*args)
                path.write_bytes(sha_line(name, BINARY_BYTES[name], '\r\n'))

            for mode in (pair, pair + build):
                with self.subTest(name=name, mode=mode), mock.patch.object(
                        receipts.release, 'authenticate', side_effect=substitute), mock.patch.object(
                        receipts, 'check_receipt', wraps=receipts.check_receipt) as review:
                    try:
                        self.match_receipts(1, *mode)
                        review.assert_not_called()
                    finally:
                        path.write_bytes(original)

    def test_build_pin_cannot_replace_receipt_or_detached_checks(self):
        options, pin = self.pinned_pair()
        receipt = self.root / 'receipts' / 'macos.json'
        original = receipt.read_bytes()
        receipt.write_bytes(b'{}')
        self.assertIn('macos receipt rejected', self.match_receipts(1, *options, *pin)['error'])
        receipt.write_bytes(original)
        Path(options[2]).write_bytes(bytes(64))
        self.match_receipts(1, *options, *pin)

    def test_build_pin_rejects_equivalent_but_different_metadata_bytes(self):
        options, pin = self.pinned_pair()
        self.out.write_bytes(self.out.read_bytes() + b' ')
        self.match_receipts(0, *options)
        self.match_receipts(1, *options, *pin)

    def test_required_evidence_cannot_disappear_with_wrapper_arguments(self):
        pair, build = self.pinned_pair()
        self.match_receipts(0, *pair)
        with mock.patch.object(rm, 'scan_assets') as scan:
            for gate, reason in (('--require-release-build', 'build pin requires'),
                                 ('--require-receipt-pins', 'one lowercase'),
                                 ('--require-signed-revocations', 'one signed revocation list')):
                for mode in ([], pair):
                    with self.subTest(gate=gate, mode=mode):
                        self.assertIn(reason, self.match_receipts(1, *mode, gate)['error'])
            scan.assert_not_called()
        self.assertIsNotNone(self.match_receipts(0, *pair, *build, '--require-release-build')['verified_release_build'])

    def test_required_evidence_composes_and_still_verifies_inputs(self):
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        pair, build = self.pinned_pair()
        folder = self.root / 'receipts'
        hashes = {host: hashlib.sha256((folder / (host + '.json')).read_bytes()).hexdigest()
                  for host in ('windows', 'macos')}
        private, public = keypair()
        authority = load_pem_private_key(private.encode('ascii'), password=None)
        pem = self.root / 'authority.pem'
        pem.write_text(public, encoding='ascii')
        listing = self.root / 'revocations.json'
        listing.write_text(json.dumps(rm.build_signed_revocation_list([], ['v1.0.0'], authority)))
        gates = ['--require-signed-revocations', '--require-release-build', '--require-receipt-pins']
        options = [*pair, *gates, '--revocation-list', str(listing), '--revocation-public-key', str(pem),
                   '--windows-receipt-sha256', hashes['windows'], '--macos-receipt-sha256', hashes['macos']]
        result = self.match_receipts(0, *options, *build)
        self.assertTrue(result['signed_revocations_checked'])
        self.assertEqual(result['verified_receipt_sha256'], hashes)
        self.assertEqual(result['verified_release_build']['run_id'], build[-1])
        self.assertFalse(result['receipts_authenticated'])
        self.match_receipts(1, *options, *build[:-1], '54321')
        self.match_receipts(1, *options[:-1], hashes['windows'], *build)
        listing.write_text(json.dumps(rm.build_signed_revocation_list([], ['v1.2.3'], authority)))
        self.match_receipts(1, *options, *build)

    def test_receipt_publisher_control_and_legacy_mode(self):
        folder = self.build_receipts()
        result = self.match_receipts(0, '--require-publisher-control')
        self.assertIs(result['receipts_authenticated'], False)
        self.assertEqual(set(result['hosts']), {'linux', 'windows', 'macos'})
        path = folder / 'macos.json'
        data = json.loads(path.read_bytes())
        del data['wrong_publisher_rejected']
        for mode in ('test-signed', 'local-checksum'):
            path.write_text(json.dumps(dict(data, installer=mode)), encoding='ascii')
            self.assertIsNone(self.match_receipts(0)['hosts']['macos']['wrong_publisher_rejected'])
            self.match_receipts(1, '--require-publisher-control')

    def test_receipt_mismatch_or_missing_controls(self):
        path = self.build_receipts() / 'windows.json'
        data = json.loads(path.read_bytes())
        for field, value in [('host', 'linux'), ('version', '1.2.2'), ('arch', 'arm64'),
                             ('verified', True), ('verified', 0), ('modified_rejected', 1),
                             ('checkout_sha256', '0' * 64), ('installer', 'local-checksum'),
                             ('wrong_publisher_rejected', False), ('extra', 'unexpected')]:
            with self.subTest(field=field):
                path.write_text(json.dumps({**data, field: value}), encoding='ascii')
                self.assertEqual(self.match_receipts(1)['error'], 'windows receipt rejected')
        path.write_text('{"host":"linux",' + json.dumps(data)[1:], encoding='ascii')
        self.match_receipts(1)
        path.unlink()
        self.match_receipts(1)

    def test_receipt_match_requires_original_assets_and_key(self):
        self.build_receipts()
        binary = self.assets / 'nrea-linux-x86_64'
        original = binary.read_bytes()
        binary.write_bytes(b'changed')
        self.match_receipts(1)
        binary.write_bytes(original)
        self.public_path.write_text(keypair()[1], encoding='ascii')
        self.match_receipts(1)

    def test_no_key_skips_and_leaves_release_unsigned(self):
        code, stdout, stderr = self.call(env={})
        self.assertEqual(code, 0)
        self.assertIn('release remains unsigned', stdout)
        self.assertEqual(stderr, '')
        self.assertFalse(self.out.exists())

    def test_unsigned_prerelease_rejects_stale_outputs_without_modifying_them(self):
        provenance = self.root / 'nrea-release-provenance.json'
        for existing in (self.out, provenance):
            with self.subTest(existing=existing.name):
                existing.write_bytes(b'earlier output')
                code, stdout, stderr = self.call_stable_policy('v1.2.3-rc.1', {}, provenance)
                self.assertEqual(code, 1)
                self.assertEqual(stdout, '')
                self.assertIn('already exists', stderr)
                self.assertEqual(existing.read_bytes(), b'earlier output')
                existing.unlink()
                self.assertFalse(self.out.exists())
                self.assertFalse(provenance.exists())

    @unittest.skipIf(os.name == 'nt', 'requires unprivileged POSIX symlinks')
    def test_unsigned_skip_rejects_dangling_output(self):
        self.out.symlink_to(self.root / 'missing')
        code, stdout, stderr = self.call(env={})
        self.assertEqual(code, 1)
        self.assertIn('already exists', stderr)
        self.assertEqual(stdout, '')
        self.assertTrue(self.out.is_symlink())

    def test_required_signing_refuses_missing_key_without_output(self):
        provenance = self.root / 'required-provenance.json'
        for config in ({}, {signer.PRIVATE_ENV: ''}, {signer.PUBLIC_ENV: self.public_pem}):
            for destination in (None, provenance):
                code, stdout, stderr = self.call(env=config, provenance_out=destination, require_signing=True)
                self.assertEqual(code, 1)
                self.assertEqual(stdout, '')
                self.assertIn('signing is required', stderr)
                self.assertNotIn(self.public_pem, stderr)
                self.assertFalse(self.out.exists())
                self.assertFalse(provenance.exists())

    def call_stable_policy(self, tag, env, provenance=None):
        stdout = io.StringIO()
        stderr = io.StringIO()
        args = ['--assets-dir', str(self.assets), '--tag', tag, '--out', str(self.out),
                '--issued-utc', '2020-01-01T00:00:00Z', '--require-signing-for-stable']
        if provenance is not None:
            args += ['--provenance-out', str(provenance), '--commit', 'a' * 40, '--run-id', '12345']
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = signer.main(args, env=env)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_stable_tag_policy_requires_signing_only_for_stable_tags(self):
        for tag in ('v1.2.3', 'v10.0.0'):
            code, stdout, stderr = self.call_stable_policy(tag, {})
            self.assertEqual(code, 1, tag)
            self.assertIn('signing is required', stderr)
            self.assertFalse(self.out.exists())
        for tag in ('v1.2.3-rc.1', 'v1.3.0-dev'):
            code, stdout, stderr = self.call_stable_policy(tag, {})
            self.assertEqual(code, 0, tag)
            self.assertIn('release remains unsigned', stdout)
            self.assertFalse(self.out.exists())
        code, stdout, stderr = self.call_stable_policy('v1.2.3', self.env)
        self.assertEqual(code, 0, stderr)
        self.assertTrue(self.out.exists())

    def test_unsigned_exception_requires_a_canonical_prerelease(self):
        invalid = ('version', 'v1.2', 'v1.02.3', 'v1.2.3+build.7', 'v1.2.3+build-rc',
                   'v1.2.3-', 'v1.2.3-rc..1', 'v1.2.3-rc.01', 'v1.2.3-rc+build+',
                   'v1.2.3-rc.', 'v1.2.3-rc/1', 'v1.2.3-rc\n', 'v1000000000.0.0-rc')
        for tag in invalid:
            with self.subTest(tag=tag), mock.patch.object(signer, 'sign_release') as sign:
                code, stdout, stderr = self.call_stable_policy(tag, {})
                self.assertEqual(code, 1)
                self.assertIn('invalid release tag', stderr)
                self.assertEqual(stdout, '')
                sign.assert_not_called()
        for tag in ('v0.0.0-0', 'v1.2.3-alpha-beta.1+build.001', 'v1.2.3-preview.0'):
            with self.subTest(tag=tag):
                code, stdout, stderr = self.call_stable_policy(tag, {})
                self.assertEqual(code, 0, stderr)
                self.assertIn('release remains unsigned', stdout)
                self.assertFalse(self.out.exists())
        self.assertEqual(self.call_stable_policy('v1.2.3-rc.1', self.env)[0], 1)
        self.assertEqual(self.call(tag='v1.2.3-rc.1', env={}, require_signing=True)[0], 1)

    def test_repeated_signing_inputs_stop_before_key_or_file_access(self):
        options = {'--tag': 'v1.2.3', '--assets-dir': 'input-folder', '--out': 'output.json',
                   '--issued-utc': '2026-01-01T00:00:00Z', '--expires-utc': '2027-01-01T00:00:00Z',
                   '--provenance-out': 'statement.json', '--commit': 'a' * 40, '--run-id': '123'}
        args = ['--require-signing-for-stable', *(item for pair in options.items() for item in pair)]
        for flag, first in options.items():
            for second in (first, 'v1.2.3-rc.1'):
                with self.subTest(flag=flag, second=second), mock.patch.object(signer, 'sign_release') as sign:
                    with contextlib.redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit) as exit_code:
                        signer.main([*args, f'{flag}={second}'], env={})
                    self.assertEqual(exit_code.exception.code, 2)
                    self.assertIn(flag + ' only once', errors.getvalue())
                    self.assertNotIn(second, errors.getvalue())
                    sign.assert_not_called()

    def test_required_signing_checks_both_outputs(self):
        import release_provenance as provenance
        destination = self.root / 'required-provenance.json'
        code, stdout, stderr = self.call(provenance_out=destination, require_signing=True)
        self.assertEqual(code, 0, stderr)
        self.assertNotIn(self.private_pem, stdout + stderr)
        report = provenance.verify_provenance_file(destination, self.out, self.assets, self.public_path,
                                                   require_tag='v1.2.3', require_commit='a' * 40)
        self.assertIs(report['valid'], True)
        self.assertEqual(report['run_id'], '12345')

    def test_private_key_without_public_key_fails_closed(self):
        code, stdout, stderr = self.call(env={signer.PRIVATE_ENV: self.private_pem})
        self.assertEqual(code, 1)
        self.assertIn(signer.PUBLIC_ENV, stderr)
        self.assertFalse(self.out.exists())

    def test_signs_and_verifies_assets(self):
        code, stdout, stderr = self.call()
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, '')
        self.assertTrue(self.out.exists())
        self.assertNotIn(self.private_pem, stdout + stderr)
        metadata = rm.verify_metadata_file(self.out, self.assets, self.public_path, now=None)
        self.assertEqual(metadata['tag'], 'v1.2.3')
        self.assertEqual([a['name'] for a in metadata['assets']],
                         sorted(name + suffix for name in BINARY_BYTES for suffix in ('', '.sha256')))
        self.assertIn('Signed and verified', stdout)

    def test_changed_serialization_before_workflow_verification_is_rejected(self):
        write = rm.write_exclusive
        provenance = self.root / 'provenance.json'

        def change(path, payload):
            return write(path, payload + b' ' if path == self.out else payload)

        with mock.patch.object(rm, 'write_exclusive', side_effect=change):
            code, _, error = self.call(provenance_out=provenance)
        self.assertEqual(code, 1)
        self.assertIn('metadata changed after signing', error)
        self.assertFalse(self.out.exists())
        self.assertFalse(provenance.exists())

    def test_valid_provenance_from_another_run_is_rejected(self):
        destination = self.root / 'provenance.json'
        code, _, error = self.call(provenance_out=destination, run_id='12344')
        self.assertEqual(code, 0, error)
        previous = destination.read_bytes()
        destination.unlink()
        self.out.unlink()
        write = rm.write_exclusive

        def replay(path, payload):
            return write(path, previous if path == destination else payload)

        with mock.patch.object(rm, 'write_exclusive', side_effect=replay):
            code, stdout, error = self.call(provenance_out=destination, run_id='12345')
        self.assertEqual(code, 1)
        self.assertIn('run_id', error)
        self.assertEqual(stdout, '')
        self.assertFalse(self.out.exists())
        self.assertFalse(destination.exists())

    def test_provenance_failure_keeps_replaced_metadata(self):
        destination = self.root / 'provenance.json'
        other = self.root / 'other'
        other.write_bytes(b'keep')

        def replace(*args, **kwargs):
            other.replace(self.out)
            raise ValueError('verification stopped')

        with mock.patch.object(signer.provenance, 'verify_provenance_file', replace):
            code, stdout, error = self.call(provenance_out=destination)
        self.assertEqual(code, 1)
        self.assertEqual(stdout, '')
        self.assertIn('verification stopped', error)
        self.assertFalse(destination.exists())
        self.assertTrue(self.out.exists())
        self.assertEqual(self.out.read_bytes(), b'keep')


    def test_workflow_stages_only_the_normalized_public_key(self):
        staging = self.root / 'signing'
        staging.mkdir()
        destination = self.root / 'provenance.json'
        supplied = dict(self.env)
        supplied[signer.PUBLIC_ENV] = self.public_pem.replace('\n', '\r\n')
        with mock.patch.object(signer.tempfile, 'TemporaryDirectory', return_value=contextlib.nullcontext(staging)), \
                mock.patch.object(rm, 'load_private_key', side_effect=AssertionError):
            code, stdout, stderr = self.call(env=supplied, provenance_out=destination)
        self.assertEqual(code, 0)
        self.assertTrue(destination.is_file())
        self.assertEqual([path.name for path in staging.iterdir()], ['public.pem'])
        self.assertTrue((staging / 'public.pem').read_bytes() == self.public_pem.encode('ascii'))
        self.assertFalse(self.private_pem in stdout + stderr)

    def test_invalid_signing_material_never_reaches_staging(self):
        _, other = keypair()
        for name, value in ((signer.PUBLIC_ENV, other), (signer.PUBLIC_ENV, self.private_pem),
                            (signer.PRIVATE_ENV, 'invalid private input'),
                            (signer.PUBLIC_ENV, self.public_pem + ' ' * rm.MAX_KEY_FILE),
                            (signer.PRIVATE_ENV, self.private_pem + ' ' * rm.MAX_KEY_FILE)):
            with self.subTest(name=name), mock.patch.object(signer.tempfile, 'TemporaryDirectory', side_effect=AssertionError), \
                    mock.patch.object(rm, 'write_exclusive', side_effect=AssertionError):
                code, stdout, stderr = self.call(env={**self.env, name: value})
                self.assertEqual(code, 1)
                self.assertEqual(stdout, '')
                self.assertFalse(value in stderr or self.private_pem in stderr)
                self.assertFalse(self.out.exists())

    def test_wrong_public_key_fails_and_removes_metadata(self):
        _, wrong_public = keypair()
        env = {signer.PRIVATE_ENV: self.private_pem, signer.PUBLIC_ENV: wrong_public}
        code, _, stderr = self.call(env=env)
        self.assertEqual(code, 1)
        self.assertIn('key_id', stderr)
        self.assertFalse(self.out.exists())

    def test_invalid_tag_and_output_inside_assets_fail(self):
        code, _, stderr = self.call(tag='1.2.3')
        self.assertEqual(code, 1)
        self.assertIn('invalid release tag', stderr)
        code, _, stderr = self.call(out=self.assets / 'metadata.json')
        self.assertEqual(code, 1)
        self.assertIn('outside the assets directory', stderr)
        self.assertFalse((self.assets / 'metadata.json').exists())

    def test_existing_output_is_not_overwritten(self):
        self.out.write_text('existing', encoding='ascii')
        code, _, stderr = self.call()
        self.assertEqual(code, 1)
        self.assertIn('already exists', stderr)
        self.assertEqual(self.out.read_text(encoding='ascii'), 'existing')

    def test_signs_and_verifies_provenance_and_skips_without_key(self):
        import release_provenance as provenance
        prov_out = self.root / 'nrea-release-provenance.json'
        code, stdout, stderr = self.call(provenance_out=prov_out)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, '')
        self.assertTrue(prov_out.exists())
        self.assertIn('Signed and verified release provenance for v1.2.3', stdout)
        report = provenance.verify_provenance_file(
            prov_out, self.out, self.assets, public_key_path=self.public_path,
            require_tag='v1.2.3', require_commit='a' * 40, now=None)
        self.assertIs(report['valid'], True)
        self.assertEqual(report['run_id'], '12345')
        self.assertNotIn(self.private_pem, stdout + stderr)

        skipped = self.root / 'skipped-provenance.json'
        skipped_metadata = self.root / 'skipped-metadata.json'
        code, stdout, stderr = self.call(env={}, out=skipped_metadata, provenance_out=skipped)
        self.assertFalse(skipped_metadata.exists())
        self.assertEqual(code, 0, stderr)
        self.assertIn('release remains unsigned', stdout)
        self.assertFalse(skipped.exists())

        prov_out.unlink()
        self.out.unlink()
        code, _, stderr = self.call(provenance_out=prov_out, commit='A' * 40)
        self.assertEqual(code, 1)
        self.assertIn('invalid commit', stderr)
        self.assertFalse(prov_out.exists())
        self.assertFalse(self.out.exists())

        prov_out.write_text('existing', encoding='ascii')
        code, _, stderr = self.call(provenance_out=prov_out)
        self.assertEqual(code, 1)
        self.assertIn('already exists', stderr)
        self.assertEqual(prov_out.read_text(encoding='ascii'), 'existing')
        self.assertFalse(self.out.exists())


@unittest.skipUnless(sys.platform == 'linux', 'Linux fixture host with simulated desktop selection')
class ReleaseHandoffTests(unittest.TestCase):
    def prepare(self, tag):
        from cryptography.hazmat.primitives import serialization
        import release_checks as release
        from test_install_signed import HEADER
        from test_signed_desktop import MACHO, PE

        root = self.root / tag
        header_arm = HEADER[:18] + b'\xb7\0' + HEADER[20:]
        macho_arm = MACHO[:4] + (0x0100000C).to_bytes(4, 'little') + MACHO[8:]
        binaries = {
            release.LINUX: HEADER,
            release.LINUX_ARM: header_arm,
            release.MACOS: MACHO,
            release.MACOS_ARM: macho_arm,
            release.WINDOWS: PE,
        }
        payloads = {name: header + tag.encode('ascii') for name, header in binaries.items()}
        assets = root / 'assets'
        prep.collect(write_dist(root, payloads, newline='\r\n'), assets)
        metadata = root / 'metadata.json'
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(signer.sign_release(assets, tag, metadata, self.signing_env))
        key = serialization.load_pem_private_key(self.signing_env[signer.PRIVATE_ENV].encode(), password=None)
        signature = root / 'release.sig'
        signature.write_bytes(key.sign(release.publisher_statement(assets, tag)))
        return dict(assets=assets, tag=tag, minimum='v0.9.0', public_key=self.public,
                    signature=signature, metadata=metadata)

    def test_signed_workflow_to_installer_and_recovery(self):
        import install_signed as installer
        import release_checks as release

        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        private, public = keypair()
        self.signing_env = {signer.PRIVATE_ENV: private, signer.PUBLIC_ENV: public}
        self.public = self.root / 'independent public.pem'
        self.public.write_text(public, encoding='ascii')
        original = self.prepare('v0.9.0')
        revoked = self.prepare('v0.9.1')
        upgrade = self.prepare('v0.10.0')
        revocations = self.root / 'revocations.json'
        revocations.write_text(json.dumps({'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': [revoked['tag']]}))
        for bundle in (original, revoked, upgrade):
            bundle['revocation_list'] = revocations
        for system, arch, asset, name in [('Linux', 'x86_64', release.LINUX, 'nrea'),
                                          ('Darwin', 'x86_64', release.MACOS, 'nrea'),
                                          ('Windows', 'AMD64', release.WINDOWS, 'nrea.exe')]:
            with self.subTest(system=system), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(installer.platform, 'system', return_value=system))
                stack.enter_context(mock.patch.object(installer.platform, 'machine', return_value=arch))
                stack.enter_context(mock.patch.object(installer, 'check_windows_acl'))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                output = self.root / system
                output.mkdir(mode=0o700)
                binary = output / name
                installer.install(output=output, **original)
                before = {path.name: path.read_bytes() for path in output.iterdir()}
                self.assertEqual(before[name], (original['assets'] / asset).read_bytes())
                with self.assertRaisesRegex(ValueError, 'tag is revoked'):
                    installer.install(output=output, **revoked)
                self.assertEqual({path.name: path.read_bytes() for path in output.iterdir()}, before)
                installer.install(output=output, **upgrade)
                self.assertEqual(binary.read_bytes(), (upgrade['assets'] / asset).read_bytes())
                self.assertEqual(installer.rollback(output), original['tag'])
                self.assertEqual(binary.read_bytes(), before[name])
                self.assertEqual(installer.load_state(output)[0], upgrade['tag'])
                with self.assertRaisesRegex(ValueError, 'rollback below'):
                    installer.install(output=output, **original)


class ReleaseWorkflowPolicyTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding='utf-8')

    def test_publish_assets_are_allowlisted_and_not_clobbered(self):
        self.assertNotIn('--clobber', self.text)
        self.assertNotIn('gh release upload "$TAG" nrea-*', self.text)
        self.assertIn('prepare_release_assets.py --dist dist --out-dir release-assets', self.text)
        for name in prep.EXPECTED_ASSETS:
            self.assertIn(f'release-assets/{name}', self.text)

    def test_publish_command_replays_unsigned_policy_without_secrets(self):
        command = 'python3 scripts/release_workflow_sign.py '
        self.assertEqual(self.text.count(command), 1)
        block = self.text.split(command, 1)[1].split('\n      - name:', 1)[0]
        options = shlex.split(block.replace('\\\n', ' '))
        self.assertEqual(options.count('$TAG'), 1)
        self.assertEqual(options.count('--require-signing-for-stable'), 1)
        with tempfile.TemporaryDirectory() as temp:
            for tag, status, message in [('v1.2.3', 1, 'signing is required'),
                                         ('v1.2.3+build', 1, 'invalid release tag'),
                                         ('v1.2.3-rc.1', 0, 'release remains unsigned')]:
                with self.subTest(tag=tag):
                    values = {'$TAG': tag, '$COMMIT': 'a' * 40, '$RUN_ID': '123'}
                    args = [values.get(item, item) for item in options]
                    result = subprocess.run([sys.executable, '-I', signer.__file__, *args], cwd=temp,
                                            env={}, capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertIn(message, result.stderr if status else result.stdout)
                    self.assertEqual(list(Path(temp).iterdir()), [])

    def test_stable_releases_fail_closed_without_signing(self):
        self.assertIn('--require-signing-for-stable', self.text)
        self.assertIn('UNSIGNED DEVELOPMENT BUILD', self.text)
        self.assertIn('--prerelease', self.text)
        self.assertIn('--latest=false', self.text)
        self.assertIn('*-*) extra+=(--prerelease --latest=false)', self.text)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'requires Bash on POSIX')
    def test_bash_harness_runs_release_suites_and_propagates_failures(self):
        with tempfile.TemporaryDirectory() as temp:
            tools = Path(temp).resolve()
            for utility in ('dirname', 'mktemp', 'rm', 'cat', 'sed', 'wc', 'tr', 'tail'):
                (tools / utility).symlink_to(shutil.which(utility))
            cargo = tools / 'cargo'
            cargo.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
            cargo.chmod(0o755)
            recorder = tools / 'python3'
            recorder.write_text('#!/bin/sh\necho "$1" >> "$TMPDIR/calls"\n'
                                'test "$1" != "$FAIL_SUITE"\n', encoding='ascii')
            recorder.chmod(0o755)
            suites = ['scripts/test_' + name + '.py' for name in (
                'release_metadata', 'release_ledger', 'release_workflow', 'native_checkout',
                'signed_desktop', 'install_signed', 'verify_release')]
            calls = tools / 'calls'
            for failure in ['', 'scripts/test_release_ledger.py', 'scripts/test_release_workflow.py',
                            'scripts/test_native_checkout.py']:
                with self.subTest(failure=failure):
                    calls.write_text('', encoding='ascii')
                    result = subprocess.run(
                        [shutil.which('bash'), str(ROOT / 'scripts/verify-all.sh')], cwd=temp,
                        env={'PATH': str(tools), 'TMPDIR': temp, 'FAIL_SUITE': failure},
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(result.returncode, int(bool(failure)), result.stdout)
                    ran = calls.read_text(encoding='ascii').splitlines()
                    for suite in suites:
                        self.assertEqual(ran.count(suite), 1, suite)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'requires Bash on POSIX')
    def test_absent_release_tests_are_not_optional_in_bash(self):
        with tempfile.TemporaryDirectory() as temp:
            scripts = Path(temp) / 'scripts'
            scripts.mkdir()
            script = scripts / 'verify-all.sh'
            shutil.copyfile(ROOT / 'scripts/verify-all.sh', script)
            result = subprocess.run([shutil.which('bash'), str(script), '--skip-build'],
                                    cwd=temp, env={'PATH': '/usr/bin:/bin', 'TMPDIR': temp},
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 1)
            for name in ('release_metadata', 'release_ledger', 'release_workflow', 'native_checkout',
                         'signed_desktop', 'install_signed', 'verify_release'):
                self.assertIn(f'FAIL: missing scripts/test_{name}.py', result.stdout)

    def test_release_builds_are_locked(self):
        self.assertIn('cargo build --release --locked -p nrea-cli', self.text)
        self.assertIn('cargo build --release --locked --target x86_64-apple-darwin -p nrea-cli', self.text)

    def test_signing_is_owner_key_gated_and_protected(self):
        self.assertIn('environment: release-signing', self.text)
        self.assertIn('NREA_RELEASE_METADATA_KEY_PEM: ${{ secrets.NREA_RELEASE_METADATA_KEY_PEM }}', self.text)
        self.assertIn('NREA_RELEASE_METADATA_PUBLIC_KEY_PEM: ${{ secrets.NREA_RELEASE_METADATA_PUBLIC_KEY_PEM }}', self.text)
        self.assertIn('scripts/release_workflow_sign.py', self.text)
        self.assertIn('nrea-release-metadata.json', self.text)
        self.assertIn('--provenance-out nrea-release-provenance.json', self.text)
        self.assertIn('nrea-release-provenance.json', self.text)
        self.assertIn('--commit "$COMMIT"', self.text)
        self.assertIn('--run-id "$RUN_ID"', self.text)
        self.assertNotIn('echo "$NREA_RELEASE_METADATA_KEY_PEM"', self.text)
        self.assertNotIn('cat "$NREA_RELEASE_METADATA_KEY_PEM"', self.text)
        self.assertIn('persist-credentials: false', self.text)
        self.assertIn('set -euo pipefail', self.text)

    def test_preflight_requires_green_checks_for_the_tagged_commit(self):
        self.assertIn('scripts/check_release_preflight.py', self.text)
        self.assertIn('--sha "$GITHUB_SHA"', self.text)
        self.assertIn('--tag "$TAG"', self.text)
        self.assertNotIn('grep -qx success', self.text)
        self.assertNotIn('gh run list --repo "$GITHUB_REPOSITORY" --commit "$GITHUB_SHA" --workflow ci.yml', self.text)
        self.assertIn('timeout-minutes: 30', self.text)


SHA = '32f688aa72dc54df05327872f628a6eaa56df183'
TAG = 'v2.0.0'


def _run(workflow, *, run_id, conclusion='success', status='completed', branch=TAG, sha=SHA):
    return {
        'id': run_id,
        'path': f'.github/workflows/{workflow}',
        'head_sha': sha,
        'head_branch': branch,
        'status': status,
        'conclusion': conclusion,
    }


def _job(name, conclusion='success', status='completed'):
    return {'name': name, 'status': status, 'conclusion': conclusion}


class ReleasePreflightTests(unittest.TestCase):
    def jobs_for(self, runs, overrides=None):
        jobs = {}
        for run in runs:
            jobs[run['id']] = [_job(f"{run['path']} job")]
        if overrides:
            jobs.update(overrides)
        return jobs

    def test_tag_push_success_is_accepted_even_when_branch_ci_also_passed(self):
        runs = [
            _run('ci.yml', run_id=1, branch='main'),
            _run('ci.yml', run_id=2),
            _run('secret-scan.yml', run_id=3, branch='main'),
            _run('secret-scan.yml', run_id=4),
            _run('dogfood.yml', run_id=5),
        ]
        pending, failures = preflight.evaluate(runs, self.jobs_for(runs), sha=SHA, tag=TAG)
        self.assertEqual(pending, [])
        self.assertEqual(failures, [])

    def test_earlier_branch_success_does_not_mask_failing_tag_ci(self):
        runs = [
            _run('ci.yml', run_id=1, branch='main', conclusion='success'),
            _run('ci.yml', run_id=2, conclusion='failure'),
            _run('secret-scan.yml', run_id=3),
        ]
        pending, failures = preflight.evaluate(runs, self.jobs_for(runs), sha=SHA, tag=TAG)
        self.assertEqual(pending, [])
        self.assertTrue(any('ci.yml run 2 concluded failure' in item for item in failures), failures)

    def test_missing_tag_ci_stays_pending_despite_green_branch_ci(self):
        runs = [
            _run('ci.yml', run_id=1, branch='main'),
            _run('secret-scan.yml', run_id=2, branch='main'),
        ]
        pending, failures = preflight.evaluate(runs, self.jobs_for(runs), sha=SHA, tag=TAG)
        self.assertEqual(failures, [])
        self.assertTrue(any('ci.yml: no tag-push run yet' in item for item in pending), pending)
        self.assertTrue(any('secret-scan.yml: no tag-push run yet' in item for item in pending), pending)

    def test_in_progress_tag_ci_is_pending(self):
        runs = [
            _run('ci.yml', run_id=1, branch='main'),
            _run('ci.yml', run_id=2, status='in_progress', conclusion=None),
            _run('secret-scan.yml', run_id=3),
        ]
        pending, failures = preflight.evaluate(runs, self.jobs_for(runs), sha=SHA, tag=TAG)
        self.assertEqual(failures, [])
        self.assertTrue(any('ci.yml: tag-push run' in item for item in pending), pending)

    def test_skipped_or_failed_required_job_is_rejected(self):
        runs = [
            _run('ci.yml', run_id=2),
            _run('secret-scan.yml', run_id=4),
        ]
        jobs = self.jobs_for(runs, {2: [_job('rust'), _job('schemas-and-secrets', conclusion='skipped')]})
        pending, failures = preflight.evaluate(runs, jobs, sha=SHA, tag=TAG)
        self.assertEqual(pending, [])
        self.assertTrue(any('schemas-and-secrets concluded skipped' in item for item in failures), failures)

        jobs = self.jobs_for(runs, {2: [_job('rust'), _job('schemas-and-secrets', conclusion='failure')]})
        _, failures = preflight.evaluate(runs, jobs, sha=SHA, tag=TAG)
        self.assertTrue(any('schemas-and-secrets concluded failure' in item for item in failures), failures)

    def test_secret_scan_failure_blocks_release(self):
        runs = [
            _run('ci.yml', run_id=2),
            _run('secret-scan.yml', run_id=4, conclusion='failure'),
        ]
        _, failures = preflight.evaluate(runs, self.jobs_for(runs), sha=SHA, tag=TAG)
        self.assertTrue(any('secret-scan.yml run 4 concluded failure' in item for item in failures), failures)

    def test_dogfood_is_required_when_the_tag_triggered_it(self):
        runs = [
            _run('ci.yml', run_id=2),
            _run('secret-scan.yml', run_id=4),
            _run('dogfood.yml', run_id=5, conclusion='failure'),
        ]
        _, failures = preflight.evaluate(runs, self.jobs_for(runs), sha=SHA, tag=TAG)
        self.assertTrue(any('dogfood.yml run 5 concluded failure' in item for item in failures), failures)

    def test_absent_dogfood_is_allowed_when_path_filters_skip_it(self):
        runs = [
            _run('ci.yml', run_id=2),
            _run('secret-scan.yml', run_id=4),
        ]
        pending, failures = preflight.evaluate(runs, self.jobs_for(runs), sha=SHA, tag=TAG)
        self.assertEqual(pending, [])
        self.assertEqual(failures, [])

    def test_wait_for_green_retries_pending_then_succeeds(self):
        calls = {'n': 0}

        def fake_check_once(*_args, **_kwargs):
            calls['n'] += 1
            if calls['n'] == 1:
                return (['ci.yml: tag-push run for v2.0.0 is still in progress'], [])
            return ([], [])

        sleeps = []
        with mock.patch.object(preflight, 'check_once', side_effect=fake_check_once):
            preflight.wait_for_green(
                fetch=lambda url: {},
                repo='dolev159/Nrea',
                sha=SHA,
                tag=TAG,
                timeout_seconds=30,
                poll_seconds=1,
                sleeper=sleeps.append,
                clock=iter([0.0, 0.0, 1.0, 1.0]).__next__,
            )
        self.assertEqual(calls['n'], 2)
        self.assertEqual(sleeps, [1])

    def test_wait_for_green_fails_closed_on_timeout(self):
        with mock.patch.object(
            preflight,
            'check_once',
            return_value=(['ci.yml: no tag-push run yet for v2.0.0 at ' + SHA], []),
        ):
            with self.assertRaisesRegex(preflight.PreflightError, 'have not completed green'):
                preflight.wait_for_green(
                    fetch=lambda url: {},
                    repo='dolev159/Nrea',
                    sha=SHA,
                    tag=TAG,
                    timeout_seconds=0,
                    poll_seconds=1,
                    sleeper=lambda _seconds: None,
                    clock=lambda: 1.0,
                )


if __name__ == '__main__':
    unittest.main()
