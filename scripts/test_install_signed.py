"""Offline first-party installation controls; keys are ephemeral and only public data is written."""
import contextlib
import io
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import install_signed as installer
import release_checks as release


HEADER = b'\x7fELF\x02\x01\x01' + bytes(9) + b'\x03\0\x3e\0' + bytes(44)


class AssetDigestTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.asset = self.root / 'asset'
        self.asset.write_bytes(b'first')
        self.other = self.root / 'other'
        self.other.write_bytes(b'later')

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

    def test_staged_bytes_are_the_installed_bytes(self):
        original = self.source.read_bytes()
        authenticate = release.authenticate

        def change_source(*args):
            authenticate(*args)
            self.source.write_bytes(b'changed')

        with mock.patch.object(release, 'authenticate', change_source):
            self.install()
        self.assertEqual(self.binary.read_bytes(), original)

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
