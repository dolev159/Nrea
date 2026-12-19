"""Offline first-party installation controls; keys are ephemeral and only public data is written."""
import contextlib
import io
import json
import os
from pathlib import Path
import platform
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import install_signed as installer
import release_checks as release
import release_metadata


HEADER = b'\x7fELF\x02\x01\x01' + bytes(9) + b'\x03\0\x3e\0' + bytes(44)


class AssetDigestTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.asset = self.root / 'asset'
        self.asset.write_bytes(b'first')
        self.other = self.root / 'other'
        self.other.write_bytes(b'later')

    @unittest.skipUnless(os.name == 'posix', 'FIFO and symlink controls')
    def test_json_rejects_links_and_pipes_before_open(self):
        self.asset.write_bytes(b'{}')
        link = self.root / 'link'
        link.symlink_to(self.asset)
        pipe = self.root / 'pipe'
        os.mkfifo(pipe)
        for path in (link, pipe):
            with self.subTest(name=path.name), mock.patch.object(os, 'open', side_effect=AssertionError), \
                    mock.patch.object(Path, 'open', side_effect=AssertionError), self.assertRaisesRegex(ValueError, 'regular'):
                release.load_object(path)

    @unittest.skipUnless(os.name == 'posix', 'renaming an open file')
    def test_json_rejects_same_bytes_replaced_during_read(self):
        self.asset.write_bytes(b'{}')
        self.other.write_bytes(b'{}')
        original = os.fstat

        def inspect(descriptor):
            info = original(descriptor)
            if self.other.exists():
                self.other.replace(self.asset)
            return info

        with mock.patch.object(os, 'fstat', inspect), self.assertRaisesRegex(ValueError, 'changed'):
            release.load_object(self.asset)

    def test_json_rejects_parseable_short_read(self):
        self.asset.write_bytes(b'{} trailing')
        original = os.fdopen

        @contextlib.contextmanager
        def shortened(descriptor, mode):
            with original(descriptor, mode) as stream:
                partial = mock.Mock(wraps=stream)
                partial.read.side_effect = lambda limit: stream.read(min(limit, 2))
                yield partial

        with mock.patch.object(os, 'fdopen', shortened), self.assertRaisesRegex(ValueError, 'changed during read'):
            release.load_object(self.asset)

    def test_json_rejects_timestamp_change_without_replacement(self):
        self.asset.write_bytes(b'{}')
        original = os.fstat
        timestamp = self.asset.stat().st_mtime_ns - 10_000_000_000

        def inspect(descriptor):
            info = original(descriptor)
            os.utime(self.asset, ns=(timestamp, timestamp))
            return info

        with mock.patch.object(os, 'fstat', inspect), self.assertRaisesRegex(ValueError, 'changed during read'):
            release.load_object(self.asset)

    def test_json_exact_bound_and_oversize(self):
        with mock.patch.object(release, 'MAX_JSON', 8):
            self.asset.write_bytes(b'{}      ')
            self.assertEqual(release.load_object(self.asset), {})
            self.asset.write_bytes(b'{}       ')
            with self.assertRaisesRegex(ValueError, 'oversized'):
                release.load_object(self.asset)

    def test_same_size_substitution_before_open(self):
        original = Path.stat

        def inspect(path, **kwargs):
            info = original(path, **kwargs)
            if path == self.asset and self.other.exists():
                self.other.replace(path)
            return info

        with mock.patch.object(Path, 'stat', inspect), self.assertRaisesRegex(ValueError, 'changed'):
            release.binary_digest(self.asset, 5)

    @unittest.skipUnless(os.name == 'posix', 'replacement of an open file')
    def test_rename_during_hashing_is_rejected(self):
        real = release.hashlib.sha256()
        hasher = mock.Mock(wraps=real)

        def update(block):
            real.update(block)
            self.other.replace(self.asset)

        hasher.update.side_effect = update
        with mock.patch.object(release.hashlib, 'sha256', return_value=hasher), self.assertRaisesRegex(
                ValueError, 'changed'):
            release.binary_digest(self.asset, 5)

    def test_timestamp_change_during_hashing_is_rejected(self):
        original_time = self.asset.stat().st_mtime_ns
        hasher = mock.Mock(wraps=release.hashlib.sha256())
        hasher.update.side_effect = lambda block: os.utime(
            self.asset, ns=(original_time, original_time - 10_000_000_000))
        with mock.patch.object(release.hashlib, 'sha256', return_value=hasher), self.assertRaisesRegex(
                ValueError, 'changed'):
            release.binary_digest(self.asset, 5)

    def test_regular_file_and_multiblock_size(self):
        content = b'abc' * 400000
        self.asset.write_bytes(content)
        self.assertEqual(release.binary_digest(self.asset, len(content)), release.hashlib.sha256(content).hexdigest())
        for path, size in [(self.asset, len(content) - 1), (self.root, 5)]:
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                release.binary_digest(path, size)


class SignedFixture(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.assets = self.root / 'release set'
        self.output = self.root / 'private bin'
        self.assets.mkdir()
        self.output.mkdir(mode=0o700)
        self.key = Ed25519PrivateKey.generate()
        self.public = self.root / 'trusted'
        self.public.write_bytes(self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        self.signature = self.root / 'signature'
        self.binary = self.output / 'nrea'
        self.record = self.output / installer.STATE
        self.backup = self.output / installer.BACKUP
        self.source = self.assets / release.LINUX
        for name in release.BINARIES:
            (self.assets / name).write_bytes(name.encode('ascii'))
        self.source.write_bytes(HEADER + b'original')
        self.sign()

    def sign(self, tag='v0.9.0'):
        self.signature.write_bytes(self.key.sign(release.publisher_statement(self.assets, tag)))

    def install(self, tag='v0.9.0', minimum='v0.1.0', **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            installer.install(self.assets, self.output, tag, minimum, self.public, self.signature, **kwargs)

    def check_floor_recovery(self):
        issued = '2026-12-01T00:00:00Z'
        now = '2026-12-15T00:00:00Z'
        floor = self.root / 'accepted metadata.json'
        document = self.root / 'metadata.json'
        authority = Ed25519PrivateKey.generate()
        public = self.root / 'policy authority.pem'
        public.write_bytes(authority.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        revocations = self.root / 'signed revocations.json'
        policy = dict(metadata=document, metadata_now=now, metadata_floor=floor,
                      revocation_list=revocations, revocation_public_key=public)

        def prepare(tag, timestamp):
            self.sign(tag)
            data = release_metadata.build_metadata(release_metadata.scan_assets(self.assets), tag,
                                                   self.key, timestamp, None)
            document.write_bytes(release_metadata.serialize_metadata(data))
            return data

        def publish_policy(tags):
            signed = release_metadata.build_signed_revocation_list([], tags, authority, issued)
            revocations.write_text(json.dumps(signed), encoding='utf-8')

        publish_policy([])
        original = prepare('v0.9.0', issued)
        release_metadata.record_metadata_floor(floor, original)
        self.install(**policy)
        first = self.binary.read_bytes()
        initial_floor = floor.read_bytes()
        self.source.write_bytes(first + b' update')
        upgrade = prepare('v0.10.0', '2026-12-10T00:00:00Z')
        replace = os.replace

        def interrupt(source, destination):
            if destination == floor:
                raise OSError('simulated floor write failure')
            replace(source, destination)

        with mock.patch.object(os, 'replace', interrupt):
            with self.assertRaisesRegex(installer.MetadataFloorUpdateError, 'activated.*freshness floor'):
                self.install(upgrade['tag'], **policy)
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())
        self.assertEqual(installer.load_state(self.output)[0], upgrade['tag'])
        self.assertEqual(floor.read_bytes(), initial_floor)
        self.assertFalse(list(self.root.glob('.accepted metadata.json.tmp-*')))
        accepted = {path.name: path.read_bytes() for path in self.output.iterdir()}
        publish_policy([upgrade['tag']])
        with self.assertRaisesRegex(ValueError, 'release tag is revoked'):
            self.install(upgrade['tag'], **policy)
        self.assertEqual({path.name: path.read_bytes() for path in self.output.iterdir()}, accepted)
        self.assertEqual(floor.read_bytes(), initial_floor)
        publish_policy([])
        self.install(upgrade['tag'], **policy)
        advanced = floor.read_bytes()
        self.assertEqual(json.loads(advanced)['tag'], upgrade['tag'])
        self.assertEqual(json.loads(advanced)['issued_utc'], upgrade['issued_utc'])
        self.assertEqual(self.backup.read_bytes(), accepted[self.backup.name])
        self.assertEqual(installer.rollback(self.output), original['tag'])
        self.assertEqual(self.binary.read_bytes(), first)
        self.assertEqual(self.record.read_bytes(), accepted[self.record.name])
        self.assertEqual(floor.read_bytes(), advanced)


@unittest.skipUnless((platform.system(), platform.machine()) == ('Linux', 'x86_64'), 'Linux x86-64 only')
class SignedInstall(SignedFixture):
    def test_cli_installs_without_execution(self):
        result = subprocess.run([
            sys.executable, '-I', installer.__file__, self.assets, '--install-dir', self.output,
            '--version', 'v0.9.0', '--minimum-tag', 'v0.9.0', '--publisher-key', self.public,
            '--signature', self.signature,
        ], cwd=self.root, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'binary not executed', result.stdout)
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())
        self.assertEqual(self.binary.stat().st_mode & 0o777, 0o700)
        self.assertEqual(set(self.output.iterdir()), {self.record, self.binary})

    def test_cli_cannot_replace_publisher_or_lower_minimum(self):
        other = self.root / 'different publisher.pem'
        other.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        base = [sys.executable, '-I', installer.__file__, self.assets, '--install-dir', self.output,
                '--version', 'v0.9.0', '--signature', self.signature]
        for flag, initial, replacement, policy in (
                ('--publisher-key', other, self.public, ['--minimum-tag', 'v0.9.0']),
                ('--minimum-tag', 'v1.0.0', 'v0.9.0', ['--publisher-key', self.public])):
            with self.subTest(flag=flag):
                args = [*base, *policy, flag, initial]
                denied = subprocess.run(args, cwd=self.root, capture_output=True, timeout=10)
                self.assertEqual(denied.returncode, 1)
                repeated = subprocess.run([*args, f'{flag}={replacement}'], cwd=self.root,
                                          capture_output=True, timeout=10)
                self.assertEqual(repeated.returncode, 2, repeated.stdout)
                self.assertIn(f'supply {flag} only once'.encode(), repeated.stderr)
                self.assertNotIn(str(self.root).encode(), repeated.stderr)
                self.assertEqual(list(self.output.iterdir()), [])

    def test_cli_refuses_duplicate_paths_and_policy_values(self):
        args = [sys.executable, '-I', installer.__file__, self.assets, '--install-dir', self.output,
                '--version', 'v0.9.0', '--signature', self.signature, '--minimum-tag', 'v0.9.0',
                '--publisher-key', self.public]
        for flag in ('--install-dir', '--version', '--signature', '--metadata', '--metadata-now',
                     '--revocation-list', '--revocation-public-key', '--metadata-floor', '--metadata-keyring',
                     '--revocation-keyring', '--metadata-ledger', '--metadata-ledger-public-key',
                     '--metadata-ledger-keyring', '--metadata-ledger-expected-head'):
            with self.subTest(flag=flag):
                first = [] if flag in args else [flag, 'private-value']
                result = subprocess.run([*args, *first, flag + '=private-value'], cwd=self.root,
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(f'supply {flag} only once'.encode(), result.stderr)
                self.assertNotIn(b'private-value', result.stderr)
                self.assertEqual(list(self.output.iterdir()), [])

    def test_cli_rollback_rejects_empty_release_values(self):
        for flag in ('--version', '--minimum-tag', '--metadata-now', '--metadata-ledger-expected-head'):
            with self.subTest(flag=flag):
                result = subprocess.run([sys.executable, '-I', installer.__file__, '--install-dir', self.output,
                                         '--rollback', flag + '='], cwd=self.root, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b'--rollback does not accept release inputs', result.stderr)
                self.assertEqual(list(self.output.iterdir()), [])

    def test_cli_requires_metadata_for_policy_options(self):
        for option, value in [('--metadata-ledger-expected-head', 'a' * 64),
                              ('--metadata-now', '2020-01-01T00:00:00Z'),
                              ('--metadata-floor', str(self.root / 'floor.json')),
                              ('--revocation-public-key', str(self.public)),
                              ('--metadata-keyring', str(self.root / 'metadata-keys.json')),
                              ('--revocation-keyring', str(self.root / 'revocation-keys.json')),
                              ('--revocation-list', str(self.root / 'local policy.json'))]:
            with self.subTest(option=option):
                result = subprocess.run([
                    sys.executable, '-I', installer.__file__, self.assets, '--install-dir', self.output,
                    '--version', 'v0.9.0', '--minimum-tag', 'v0.9.0', '--publisher-key', self.public,
                    '--signature', self.signature, option, value,
                ], cwd=self.root, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b'require release metadata', result.stderr)
                self.assertEqual(list(self.output.iterdir()), [])

    def test_cli_ledger_checkpoint_requires_exact_snapshot(self):
        import release_ledger

        metadata = self.root / 'metadata.json'
        doc = release_metadata.build_metadata(release_metadata.scan_assets(self.assets), 'v0.9.0',
                                              self.key, '2026-12-01T00:00:00Z')
        metadata.write_bytes(release_metadata.serialize_metadata(doc))
        ledger = self.root / 'ledger.jsonl'
        entry = release_ledger.append_entry(ledger, metadata, self.key, create=True)
        base = [sys.executable, '-I', installer.__file__, '--install-dir', self.output]
        args = [self.assets, '--version', 'v0.9.0', '--minimum-tag', 'v0.9.0', '--publisher-key', self.public,
                '--signature', self.signature, '--metadata', metadata, '--metadata-ledger', ledger,
                '--metadata-ledger-public-key', self.public, '--metadata-now', '2026-12-15T00:00:00Z']
        flag = '--metadata-ledger-expected-head'
        for policy, code in [(['--rollback', flag, ''], 2), (args + [flag, '0' * 64], 1),
                             (args + [flag, '0' * 64, flag, entry['entry_hash']], 2),
                             (args + [flag, entry['entry_hash']], 0)]:
            result = subprocess.run(base + policy, cwd=self.root, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, code, result.stderr)
            if code:
                self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())

    def test_even_signed_assets_must_match_the_linux_header(self):
        for bad in [b'short', bytes(64), HEADER[:18] + b'\xb7\0' + HEADER[20:],
                    HEADER[:16] + b'\x01\0' + HEADER[18:]]:
            self.source.write_bytes(bad)
            self.sign()
            with self.assertRaisesRegex(ValueError, 'ELF'):
                self.install()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_upgrade_repair_and_rollback(self):
        self.install()
        self.source.write_bytes(HEADER + b'new')
        self.sign('v0.10.0')
        self.install('v0.10.0')
        self.binary.write_bytes(b'corrupted')
        self.install('v0.10.0')
        saved = self.record.read_bytes()
        self.source.write_bytes(HEADER + b'older')
        self.sign()
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.install()
        self.sign('v0.10.0')
        with self.assertRaisesRegex(ValueError, 'different release'):
            self.install('v0.10.0')
        self.assertEqual(self.record.read_bytes(), saved)
        self.assertEqual(self.binary.read_bytes(), HEADER + b'new')

    def test_signature_and_floor_precede_replacement(self):
        with self.assertRaisesRegex(ValueError, 'minimum'):
            self.install(minimum='v0.10.0')
        for name in release.BINARIES:
            path = self.assets / name
            original = path.read_bytes()
            path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'signature mismatch'):
                self.install()
            path.write_bytes(original)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_detached_policy_refuses_links_even_to_correct_files(self):
        for path in (self.public, self.signature):
            original = path.with_suffix('.original')
            path.rename(original)
            path.symlink_to(original)
            with self.subTest(path=path.name), self.assertRaisesRegex(ValueError, 'regular'):
                self.install()
            path.unlink()
            original.rename(path)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_detached_policy_rejects_pipes_before_opening(self):
        for path in (self.public, self.signature):
            original = path.read_bytes()
            path.unlink()
            os.mkfifo(path)
            with self.subTest(path=path.name), mock.patch.object(os, 'open', side_effect=AssertionError('opened FIFO')), \
                    mock.patch.object(Path, 'open', side_effect=AssertionError('opened FIFO')), \
                    self.assertRaisesRegex(ValueError, 'regular'):
                release.read_policy_file(path, 4096, 'policy file')
            path.unlink()
            path.write_bytes(original)

    def test_detached_policy_rejects_replacement_before_open(self):
        original_open = os.open
        other = self.root / 'replacement'
        other.write_bytes(self.public.read_bytes())

        def replace(path, flags, *args, **kwargs):
            if Path(path) == self.public:
                other.replace(self.public)
            return original_open(path, flags, *args, **kwargs)

        with mock.patch.object(os, 'open', side_effect=replace), self.assertRaisesRegex(ValueError, 'changed'):
            release.read_policy_file(self.public, 4096, 'publisher key')

    def test_detached_policy_rejects_reparse_points(self):
        info = self.public.lstat()
        reparse = mock.Mock(st_mode=info.st_mode, st_file_attributes=release.stat.FILE_ATTRIBUTE_REPARSE_POINT)
        with mock.patch.object(Path, 'lstat', return_value=reparse), self.assertRaisesRegex(ValueError, 'regular'):
            release.read_policy_file(self.public, 4096, 'publisher key')

    def test_detached_policy_size_limit(self):
        self.public.write_bytes(b'x' * 4096)
        self.assertEqual(len(release.read_policy_file(self.public, 4096, 'publisher key')), 4096)
        self.public.write_bytes(b'x' * 4097)
        with self.assertRaisesRegex(ValueError, 'oversized'):
            self.install()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_staged_bytes_are_the_installed_bytes(self):
        original = self.source.read_bytes()
        authenticate = release.authenticate

        def change_source(*args):
            authenticate(*args)
            self.source.write_bytes(b'changed')

        with mock.patch.object(release, 'authenticate', change_source):
            self.install()
        self.assertEqual(self.binary.read_bytes(), original)

    def test_staged_upgrade_and_rollback_are_rehashed_before_publication(self):
        self.install()
        self.source.write_bytes(HEADER + b'new')
        self.sign('v0.10.0')
        check = installer.check_elf

        def alter(staged):
            check(staged)
            staged.write_bytes(staged.read_bytes()[:-1] + b'!')

        def reject(operation):
            before = {path.name: path.read_bytes() for path in self.output.iterdir()}
            with mock.patch.object(installer, 'check_elf', alter), self.assertRaisesRegex(ValueError, 'digest mismatch'):
                operation()
            self.assertEqual({path.name: path.read_bytes() for path in self.output.iterdir()}, before)

        reject(lambda: self.install('v0.10.0'))
        self.install('v0.10.0')
        reject(lambda: installer.rollback(self.output))

    def test_staged_link_cannot_change_unrelated_permissions(self):
        other = self.root / 'other'
        other.write_bytes(self.source.read_bytes())
        other.chmod(0o600)

        def link(staged):
            staged.unlink()
            staged.symlink_to(other)

        with mock.patch.object(installer, 'check_elf', link), self.assertRaisesRegex(ValueError, 'unsafe staged'):
            self.install()
        self.assertEqual(other.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_late_swap_after_record_preserves_binary_and_allows_repair(self):
        self.install()
        initial = self.binary.read_bytes()
        self.source.write_bytes(HEADER + b'new')
        self.sign('v0.10.0')
        replace = os.replace

        def swap(source, destination):
            replace(source, destination)
            if destination == self.record:
                staged = source.parent / self.binary.name
                changed = source.parent / 'other'
                changed.write_bytes(HEADER + b'bad')
                replace(changed, staged)

        with mock.patch.object(os, 'replace', swap), self.assertRaisesRegex(ValueError, 'changed during staging'):
            self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), initial)
        self.assertEqual(self.record.read_bytes().split()[0], b'v0.10.0')
        self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())

    def test_untracked_install_and_unreadable_policy(self):
        self.binary.write_bytes(b'keep')
        for bad in [None, b'', b'v0.8.0', b'v00.8.0 ' + b'a' * 64 + b'\n', b'x' * 256]:
            if bad is not None:
                self.record.write_bytes(bad)
            with self.assertRaises(ValueError):
                self.install()
            self.assertEqual(self.binary.read_bytes(), b'keep')

    def test_private_directory_and_links(self):
        self.output.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'private'):
            self.install()
        self.output.chmod(0o700)
        for path in (self.record, self.binary):
            path.symlink_to(self.source)
            with self.assertRaisesRegex(ValueError, 'unsafe'):
                self.install()
            path.unlink()
        self.source.unlink()
        self.source.symlink_to(self.public)
        with self.assertRaisesRegex(ValueError, 'regular'):
            self.install()

    def test_concurrent_writer_is_refused(self):
        import fcntl
        directory = os.open(self.output, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, directory)
        fcntl.flock(directory, fcntl.LOCK_EX)
        with self.assertRaises(BlockingIOError):
            self.install()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_cli_distinguishes_post_activation_failure(self):
        metadata = self.root / 'metadata.json'
        floor = self.root / 'floor.json'
        document = release_metadata.build_metadata(release_metadata.scan_assets(self.assets), 'v0.9.0',
                                                   self.key, '2026-12-01T00:00:00Z', None)
        metadata.write_bytes(release_metadata.serialize_metadata(document))
        release_metadata.record_metadata_floor(floor, document)
        args = [installer.__file__, self.assets, '--install-dir', self.output, '--version', 'v0.9.0',
                '--minimum-tag', 'v0.9.0', '--publisher-key', self.public, '--signature', self.signature,
                '--metadata', metadata, '--metadata-floor', floor, '--metadata-now', '2026-12-15T00:00:00Z']
        output = io.StringIO()
        with mock.patch.object(sys, 'argv', list(map(str, args))), mock.patch.object(sys, 'path', sys.path.copy()):
            with mock.patch.object(release_metadata, 'record_metadata_floor', side_effect=ValueError('floor changed')):
                with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as exit_info:
                    runpy.run_path(installer.__file__, run_name='__main__')
        self.assertTrue(str(exit_info.exception.code).startswith('NREA v0.9.0 activated but'))
        self.assertIn('Do not run the binary', str(exit_info.exception.code))
        self.assertNotIn('Installed NREA', output.getvalue())
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())

    def test_interrupted_metadata_floor_update_and_retry(self):
        self.check_floor_recovery()

    def test_interrupted_activation_cannot_lower_floor(self):
        self.install()
        original = self.binary.read_bytes()
        self.source.write_bytes(HEADER + b'new')
        self.sign('v0.10.0')
        replace = os.replace

        def interrupt(source, dest):
            if dest == self.binary:
                raise OSError('interrupted')
            replace(source, dest)

        with mock.patch.object(os, 'replace', interrupt), self.assertRaisesRegex(OSError, 'interrupted'):
            self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), original)
        self.assertEqual(self.record.read_bytes().split()[0], b'v0.10.0')
        self.assertTrue(self.backup.read_bytes().endswith(original))
        self.assertEqual(installer.rollback(self.output), 'v0.9.0')
        self.assertEqual(self.binary.read_bytes(), original)
        self.sign()
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.install()
        self.sign('v0.10.0')
        self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), HEADER + b'new')

    def test_cli_rollback_restores_previous_without_lowering_floor(self):
        self.install()
        first = self.binary.read_bytes()
        self.source.write_bytes(HEADER + b'new')
        self.sign('v0.10.0')
        self.install('v0.10.0')
        current = self.binary.read_bytes()
        saved = self.record.read_bytes()
        self.assertEqual(set(self.output.iterdir()), {self.binary, self.record, self.backup})
        self.assertEqual(self.backup.stat().st_mode & 0o777, 0o600)
        result = subprocess.run([
            sys.executable, '-I', installer.__file__, '--rollback', '--install-dir', self.output,
        ], cwd=self.root, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'Restored NREA v0.9.0', result.stdout)
        self.assertIn(b'binary not executed', result.stdout)
        self.assertEqual(self.binary.read_bytes(), first)
        self.assertEqual(self.binary.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.record.read_bytes(), saved)
        self.assertTrue(self.backup.exists())
        self.sign()
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.install()
        self.sign('v0.10.0')
        self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), current)
        self.backup.unlink()
        result = subprocess.run([
            sys.executable, '-I', installer.__file__, '--rollback', '--install-dir', self.output,
        ], cwd=self.root, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'Rollback failed', result.stderr)
        self.assertEqual(self.binary.read_bytes(), current)

    def test_symlink_backup_is_refused(self):
        self.install()
        self.source.write_bytes(HEADER + b'new')
        self.sign('v0.10.0')
        self.install('v0.10.0')
        current = self.binary.read_bytes()
        self.backup.unlink()
        self.backup.symlink_to(self.source)
        with self.assertRaisesRegex(ValueError, 'unsafe'):
            installer.rollback(self.output)
        self.assertEqual(self.binary.read_bytes(), current)
        with self.assertRaisesRegex(ValueError, 'unsafe'):
            self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), current)


if __name__ == '__main__':
    unittest.main()
