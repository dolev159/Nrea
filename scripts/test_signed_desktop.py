"""Exercise desktop installation with signed, inert files. Linux models desktop host selection."""
import hashlib
import json
import os
from pathlib import Path
import platform
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import install_signed as installer
import release_checks as release
import release_ledger
import release_metadata
from test_install_signed import SignedFixture


MACHO = struct.pack('<8I', 0xfeedfacf, 0x01000007, 3, 2, 1, 8, 0, 0) + bytes(8)
PE = (b'MZ' + bytes(58) + struct.pack('<I', 64)
      + struct.pack('<4sHH12xHHH', b'PE\0\0', 0x8664, 1, 240, 2, 0x20b) + bytes(278))


class DesktopCases:
    def setUp(self):
        super().setUp()
        self.source = self.assets / self.asset
        self.binary = self.output / self.filename
        self.source.write_bytes(self.header + b'first')
        self.sign()
        self.enterContext(mock.patch.object(platform, 'system', return_value=self.system))
        self.enterContext(mock.patch.object(platform, 'machine', return_value=self.machine))
        self.enterContext(mock.patch.object(sys, 'platform', self.sys_platform))
        if self.system == 'Darwin':
            # Default xattr inspection to "no attributes"; the quarantine case
            # overrides installer.subprocess.run itself. Other Mac cases must
            # not depend on macOS-only /usr/bin/xattr on Linux CI.
            self.enterContext(
                mock.patch.object(
                    installer.subprocess,
                    'run',
                    return_value=SimpleNamespace(returncode=0, stdout=b''),
                )
            )
        if self.system == 'Windows':
            self.enterContext(mock.patch.object(installer, 'check_windows_acl'))

    def test_install_repair_upgrade_and_rollback(self):
        self.install()
        self.assertEqual(self.binary.read_bytes(), self.header + b'first')
        self.assertEqual(set(self.output.iterdir()), {self.binary, self.record})
        self.binary.write_bytes(b'corrupt')
        self.install()
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())
        self.source.write_bytes(self.header + b'second')
        self.sign('v0.10.0')
        self.install('v0.10.0')
        before = self.record.read_bytes()
        self.source.write_bytes(self.header + b'first')
        self.sign()
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.install()
        self.sign('v0.10.0')
        with self.assertRaisesRegex(ValueError, 'different release'):
            self.install('v0.10.0')
        self.assertEqual(before, self.record.read_bytes())
        self.assertEqual(self.binary.read_bytes(), self.header + b'second')

    def test_wrong_signed_header_or_truncation(self):
        for bad in [self.header[:length] for length in range(1, len(self.header))] + self.invalid:
            self.source.write_bytes(bad)
            self.sign()
            with self.assertRaisesRegex(ValueError, 'executable header'):
                self.install()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_signature_covers_other_assets_and_minimum(self):
        with self.assertRaisesRegex(ValueError, 'minimum'):
            self.install(minimum='v1.0.0')
        for name in release.BINARIES:
            path = self.assets / name
            original = path.read_bytes()
            path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'signature mismatch'):
                self.install()
            path.write_bytes(original)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_source_changes_after_authentication(self):
        authenticate = release.authenticate

        def replace_source(*args):
            authenticate(*args)
            self.source.write_bytes(b'changed')

        with mock.patch.object(release, 'authenticate', replace_source):
            self.install()
        self.assertEqual(self.binary.read_bytes(), self.header + b'first')

    def test_activation_failure_advances_floor(self):
        self.install()
        self.sign('v0.10.0')
        replace = os.replace

        def interrupt(source, dest):
            if dest == self.binary:
                raise PermissionError('in use')
            replace(source, dest)

        with mock.patch.object(os, 'replace', interrupt), self.assertRaises(PermissionError):
            self.install('v0.10.0')
        self.sign()
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.install()
        self.sign('v0.10.0')
        self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())

    def test_invalid_state_and_linked_binary(self):
        self.binary.hardlink_to(self.source)
        with self.assertRaisesRegex(ValueError, 'unsafe'):
            self.install()
        self.binary.unlink()
        self.record.write_bytes(b'corrupt')
        with self.assertRaisesRegex(ValueError, 'version record'):
            self.install()
        self.assertFalse(self.binary.exists())

    def backup_metadata(self, tag, fingerprint, binary_hash):
        return (installer.BACKUP_MAGIC + f'{tag} {fingerprint} {binary_hash}\n'.encode('ascii'))

    def test_backup_creation_rotation_and_rollback(self):
        self.install()
        self.assertEqual(set(self.output.iterdir()), {self.binary, self.record})
        self.assertFalse(self.backup.exists())
        first = self.binary.read_bytes()
        first_record = self.record.read_bytes()
        self.assertEqual(len(first_record.split()), 3)
        self.source.write_bytes(self.header + b'second')
        self.sign('v0.10.0')
        self.install('v0.10.0')
        self.assertEqual(set(self.output.iterdir()), {self.binary, self.record, self.backup})
        first_hash = hashlib.sha256(first).hexdigest().encode('ascii')
        self.assertEqual(self.backup.read_bytes(), self.backup_metadata(
            'v0.9.0', first_record.split()[1].decode(), first_hash.decode()) + first)
        if self.system != 'Windows':
            self.assertEqual(self.backup.stat().st_mode & 0o777, 0o600)
        accepted = self.record.read_bytes()
        self.assertEqual(installer.rollback(self.output), 'v0.9.0')
        self.assertEqual(self.binary.read_bytes(), first)
        self.assertEqual(self.record.read_bytes(), accepted)
        self.assertTrue(self.backup.exists())
        self.sign()
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.install()
        self.sign('v0.10.0')
        self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), self.header + b'second')
        self.assertEqual(self.backup.read_bytes().split(b'\n', 2)[1],
                         b'v0.9.0 ' + first_record.split()[1] + b' ' + first_hash)
        self.source.write_bytes(self.header + b'third')
        self.sign('v0.11.0')
        self.install('v0.11.0')
        self.assertEqual(set(self.output.iterdir()), {self.binary, self.record, self.backup})
        self.assertEqual(self.backup.read_bytes().split(b'\n', 2)[1].split()[0], b'v0.10.0')
        self.assertTrue(self.backup.read_bytes().endswith(self.header + b'second'))
        self.assertEqual(installer.rollback(self.output), 'v0.10.0')
        self.assertEqual(self.binary.read_bytes(), self.header + b'second')
        self.assertEqual(self.record.read_bytes().split()[0], b'v0.11.0')

    def test_repair_keeps_existing_last_known_good_backup(self):
        self.install()
        first = self.binary.read_bytes()
        self.source.write_bytes(self.header + b'second')
        self.sign('v0.10.0')
        self.install('v0.10.0')
        saved = self.backup.read_bytes()
        self.binary.write_bytes(b'corrupt')
        self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), self.header + b'second')
        self.assertEqual(self.backup.read_bytes(), saved)
        self.assertEqual(installer.rollback(self.output), 'v0.9.0')
        self.assertEqual(self.binary.read_bytes(), first)

    def test_failed_activation_keeps_floor_and_allows_rollback(self):
        self.install()
        first = self.binary.read_bytes()
        self.source.write_bytes(self.header + b'second')
        self.sign('v0.10.0')
        replace = os.replace

        def interrupt(source, dest):
            if dest == self.binary:
                raise PermissionError('in use')
            replace(source, dest)

        with mock.patch.object(os, 'replace', interrupt), self.assertRaises(PermissionError):
            self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), first)
        self.assertEqual(self.record.read_bytes().split()[0], b'v0.10.0')
        self.assertTrue(self.backup.read_bytes().endswith(first))
        self.assertEqual(installer.rollback(self.output), 'v0.9.0')
        self.assertEqual(self.binary.read_bytes(), first)
        self.assertEqual(self.record.read_bytes().split()[0], b'v0.10.0')
        self.sign()
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.install()
        self.sign('v0.10.0')
        self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), self.header + b'second')

    def test_rollback_missing_or_corrupt_backup_fails_closed(self):
        self.install()
        first = self.binary.read_bytes()
        with self.assertRaisesRegex(ValueError, 'backup'):
            installer.rollback(self.output)
        self.assertEqual(self.binary.read_bytes(), first)
        self.source.write_bytes(self.header + b'second')
        self.sign('v0.10.0')
        self.install('v0.10.0')
        current = self.binary.read_bytes()
        record = self.record.read_bytes()
        saved = self.backup.read_bytes()
        for bad in [saved[:-1], saved + b'x', b'junk', saved[:len(installer.BACKUP_MAGIC)] + b'v0.9.0 bad\n',
                    saved[:-1] + bytes([saved[-1] ^ 1])]:
            self.backup.write_bytes(bad)
            with self.assertRaisesRegex(ValueError, 'backup'):
                installer.rollback(self.output)
            self.assertEqual(self.binary.read_bytes(), current)
            self.assertEqual(self.record.read_bytes(), record)
        self.backup.unlink()
        with self.assertRaisesRegex(ValueError, 'backup'):
            installer.rollback(self.output)
        self.assertEqual(self.binary.read_bytes(), current)
        self.backup.write_bytes(saved)
        self.record.write_bytes(b'corrupt')
        with self.assertRaisesRegex(ValueError, 'version record'):
            installer.rollback(self.output)
        self.assertEqual(self.binary.read_bytes(), current)

    def test_rollback_refuses_unsafe_backup(self):
        self.install()
        first = self.binary.read_bytes()
        self.source.write_bytes(self.header + b'second')
        self.sign('v0.10.0')
        self.install('v0.10.0')
        current = self.binary.read_bytes()
        saved = self.backup.read_bytes()
        self.backup.unlink()
        if os.name == 'posix':
            self.backup.symlink_to(self.source)
        else:
            self.backup.hardlink_to(self.source)
        with self.assertRaisesRegex(ValueError, 'unsafe'):
            installer.rollback(self.output)
        self.assertEqual(self.binary.read_bytes(), current)
        with self.assertRaisesRegex(ValueError, 'unsafe'):
            self.install('v0.10.0')
        self.assertEqual(self.binary.read_bytes(), current)
        self.backup.unlink()
        self.backup.write_bytes(saved)
        self.assertEqual(installer.rollback(self.output), 'v0.9.0')
        self.assertEqual(self.binary.read_bytes(), first)

    def test_legacy_record_without_binary_hash_still_installs(self):
        self.install()
        first = self.binary.read_bytes()
        fields = self.record.read_bytes().split()
        self.record.write_bytes(fields[0] + b' ' + fields[1] + b'\n')
        self.source.write_bytes(self.header + b'second')
        self.sign('v0.10.0')
        self.install('v0.10.0')
        self.assertTrue(self.backup.read_bytes().endswith(first))
        self.assertEqual(len(self.record.read_bytes().split()), 3)
        self.assertEqual(installer.rollback(self.output), 'v0.9.0')
        self.assertEqual(self.binary.read_bytes(), first)

    def test_optional_signed_release_metadata_gate(self):
        assets = release_metadata.scan_assets(self.assets)
        metadata_path = self.root / 'release-metadata.json'
        metadata = release_metadata.build_metadata(assets, 'v0.9.0', self.key)
        metadata_path.write_bytes(release_metadata.serialize_metadata(metadata))
        self.install(metadata=metadata_path)
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())
        # Wrong tag metadata is rejected before activation.
        self.binary.unlink()
        wrong = release_metadata.build_metadata(assets, 'v0.10.0', self.key)
        wrong_path = self.root / 'wrong-metadata.json'
        wrong_path.write_bytes(release_metadata.serialize_metadata(wrong))
        with self.assertRaisesRegex(ValueError, 'tag does not match'):
            self.install(metadata=wrong_path)
        self.assertFalse(self.binary.exists())
        # Expired metadata is rejected.
        expired = release_metadata.build_metadata(
            assets, 'v0.9.0', self.key, issued_utc='2020-01-01T00:00:00Z', expires_utc='2020-01-02T00:00:00Z'
        )
        expired_path = self.root / 'expired-metadata.json'
        expired_path.write_bytes(release_metadata.serialize_metadata(expired))
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.install(metadata=expired_path)
        self.assertFalse(self.binary.exists())
        # Tampered metadata signature is rejected.
        tampered = dict(metadata)
        tampered['tag'] = 'v0.9.0'
        tampered['signature'] = ('0' if metadata['signature'][0] != '0' else '1') + metadata['signature'][1:]
        tampered_path = self.root / 'tampered-metadata.json'
        tampered_path.write_bytes(release_metadata.serialize_metadata(tampered))
        with self.assertRaisesRegex(ValueError, 'signature mismatch'):
            self.install(metadata=tampered_path)
        self.assertFalse(self.binary.exists())
        # Revoked tag in a revocation list is rejected.
        revocation_path = self.root / 'revocations.json'
        revocation_path.write_text(json.dumps({
            'schema': release_metadata.REVOCATION_SCHEMA,
            'revoked_tags': ['v0.9.0'],
        }), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'tag is revoked'):
            self.install(metadata=metadata_path, revocation_list=revocation_path)
        self.assertFalse(self.binary.exists())
        self.assertTrue(assets)
        # Signed v2 revocation list requires the trusted revocation public key.
        signed_revoked = release_metadata.build_signed_revocation_list(
            [], ['v0.9.0'], self.key, issued_utc='2020-01-01T00:00:00Z', expires_utc='2030-01-01T00:00:00Z'
        )
        signed_revoked_path = self.root / 'signed-revocations.json'
        signed_revoked_path.write_text(json.dumps(signed_revoked, sort_keys=True), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'tag is revoked'):
            self.install(metadata=metadata_path, revocation_list=signed_revoked_path,
                         revocation_public_key=self.public)
        with self.assertRaisesRegex(ValueError, 'requires a trusted revocation public key'):
            self.install(metadata=metadata_path, revocation_list=signed_revoked_path)
        with self.assertRaisesRegex(ValueError, 'unsigned revocation list v1'):
            self.install(metadata=metadata_path, revocation_list=revocation_path,
                         revocation_public_key=self.public)
        self.assertFalse(self.binary.exists())
        clean_signed = release_metadata.build_signed_revocation_list(
            [], ['v1.0.0'], self.key, issued_utc='2020-01-01T00:00:00Z', expires_utc='2030-01-01T00:00:00Z'
        )
        clean_signed_path = self.root / 'clean-signed-revocations.json'
        clean_signed_path.write_text(json.dumps(clean_signed, sort_keys=True), encoding='utf-8')
        self.install(metadata=metadata_path, revocation_list=clean_signed_path,
                     revocation_public_key=self.public)
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())
        # Persisted metadata freshness floor is enforced and advanced on activation.
        floor_path = self.root / 'metadata-floor.json'
        with self.assertRaisesRegex(ValueError, 'freshness floor file is missing'):
            self.install(metadata=metadata_path, metadata_floor=floor_path)
        release_metadata.record_metadata_floor(floor_path, metadata)
        future_floor = self.root / 'future-floor.json'
        future_metadata = release_metadata.build_metadata(assets, 'v1.0.0', self.key)
        release_metadata.record_metadata_floor(future_floor, future_metadata)
        self.binary.unlink()
        with self.assertRaisesRegex(ValueError, 'below the persisted freshness floor'):
            self.install(metadata=metadata_path, metadata_floor=future_floor)
        self.assertFalse(self.binary.exists())
        self.install(metadata=metadata_path, metadata_floor=floor_path)
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())
        saved = json.loads(floor_path.read_text(encoding='utf-8'))
        self.assertEqual(saved['tag'], 'v0.9.0')

    def test_incomplete_metadata_options_fail_closed(self):
        before = set(self.output.iterdir())
        with self.assertRaisesRegex(ValueError, 'require release metadata'):
            self.install(metadata_now='2026-12-15T00:00:00Z')
        with self.assertRaisesRegex(ValueError, 'require release metadata'):
            self.install(revocation_list=self.root / 'revocations.json')
        with self.assertRaisesRegex(ValueError, 'require release metadata'):
            self.install(metadata_floor=self.root / 'floor.json')
        assets = release_metadata.scan_assets(self.assets)
        metadata_path = self.root / 'metadata-for-options.json'
        metadata = release_metadata.build_metadata(assets, 'v0.9.0', self.key)
        metadata_path.write_bytes(release_metadata.serialize_metadata(metadata))
        with self.assertRaisesRegex(ValueError, 'revocation public key requires a revocation list'):
            self.install(metadata=metadata_path, revocation_public_key=self.public)
        self.assertEqual(set(self.output.iterdir()), before)
        self.assertFalse((self.root / 'floor.json').exists())

    def test_metadata_keyring_rotation_gate(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        assets = release_metadata.scan_assets(self.assets)
        rotated_key = Ed25519PrivateKey.generate()
        rotated_raw = rotated_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        rotated_id = release_metadata.key_id_for(rotated_key.public_key())
        metadata = release_metadata.build_metadata(assets, 'v0.9.0', rotated_key)
        metadata_path = self.root / 'rotated-metadata.json'
        metadata_path.write_bytes(release_metadata.serialize_metadata(metadata))
        ring_path = self.root / 'metadata-keyring.json'
        ring_path.write_text(json.dumps({
            'schema': release_metadata.KEYRING_SCHEMA,
            'keys': [{'key_id': rotated_id, 'public_key': rotated_raw}],
        }, sort_keys=True), encoding='utf-8')
        other_key = Ed25519PrivateKey.generate()
        other_raw = other_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        other_ring = self.root / 'other-keyring.json'
        other_ring.write_text(json.dumps({
            'schema': release_metadata.KEYRING_SCHEMA,
            'keys': [{'key_id': release_metadata.key_id_for(other_key.public_key()), 'public_key': other_raw}],
        }, sort_keys=True), encoding='utf-8')
        empty_ring = self.root / 'empty-keyring.json'
        empty_ring.write_text(json.dumps({'schema': release_metadata.KEYRING_SCHEMA, 'keys': []}), encoding='utf-8')

        with self.assertRaisesRegex(ValueError, 'require release metadata'):
            self.install(metadata_keyring=ring_path)
        with self.assertRaisesRegex(ValueError, 'non-empty array'):
            self.install(metadata=metadata_path, metadata_keyring=empty_ring)
        with self.assertRaisesRegex(ValueError, 'not trusted by the keyring'):
            self.install(metadata=metadata_path, metadata_keyring=other_ring)
        self.assertEqual(list(self.output.iterdir()), [])
        self.install(metadata=metadata_path, metadata_keyring=ring_path)
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())

    def test_revocation_keyring_rotation_gate(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        assets = release_metadata.scan_assets(self.assets)
        metadata = release_metadata.build_metadata(assets, 'v0.9.0', self.key)
        metadata_path = self.root / 'metadata-revkeyring.json'
        metadata_path.write_bytes(release_metadata.serialize_metadata(metadata))
        rev_key = Ed25519PrivateKey.generate()
        rev_raw = rev_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        rev_id = release_metadata.key_id_for(rev_key.public_key())
        rev_list = self.root / 'rotated-revocations.json'
        rev_list.write_text(json.dumps(release_metadata.build_signed_revocation_list(
            [], ['v1.0.0'], rev_key, issued_utc='2026-12-01T00:00:00Z',
            expires_utc='2027-01-01T00:00:00Z'), sort_keys=True), encoding='utf-8')
        rev_ring = self.root / 'revocation-keyring.json'
        rev_ring.write_text(json.dumps({
            'schema': release_metadata.KEYRING_SCHEMA,
            'keys': [{'key_id': rev_id, 'public_key': rev_raw}],
        }, sort_keys=True), encoding='utf-8')
        old_ring = self.root / 'old-revocation-keyring.json'
        old_ring.write_text(json.dumps({
            'schema': release_metadata.KEYRING_SCHEMA,
            'keys': [{'key_id': release_metadata.key_id_for(self.key.public_key()),
                      'public_key': self.key.public_key().public_bytes(
                          serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()}],
        }, sort_keys=True), encoding='utf-8')

        with self.assertRaisesRegex(ValueError, 'requires a revocation list'):
            self.install(metadata=metadata_path, revocation_keyring=rev_ring)
        with self.assertRaisesRegex(ValueError, 'not both'):
            self.install(metadata=metadata_path, revocation_list=rev_list,
                         revocation_public_key=self.public, revocation_keyring=rev_ring)
        with self.assertRaisesRegex(ValueError, 'not trusted by the keyring'):
            self.install(metadata=metadata_path, revocation_list=rev_list,
                         revocation_keyring=old_ring)
        self.assertEqual(list(self.output.iterdir()), [])
        self.install(metadata=metadata_path, revocation_list=rev_list,
                     revocation_keyring=rev_ring)
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())

    def test_metadata_ledger_gate(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        assets = release_metadata.scan_assets(self.assets)
        metadata = release_metadata.build_metadata(assets, 'v0.9.0', self.key)
        metadata_path = self.root / 'metadata-ledger.json'
        metadata_path.write_bytes(release_metadata.serialize_metadata(metadata))
        ledger_key = Ed25519PrivateKey.generate()
        ledger_public = self.root / 'ledger-public.pem'
        ledger_public.write_bytes(ledger_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        ledger_path = self.root / 'ledger.jsonl'
        release_ledger.append_entry(
            ledger_path, metadata_path, ledger_key, recorded_utc='2026-12-10T00:00:00Z', create=True)
        ledger_raw = ledger_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        ledger_ring = self.root / 'ledger-keyring.json'
        ledger_ring.write_text(json.dumps({
            'schema': release_metadata.KEYRING_SCHEMA,
            'keys': [{'key_id': release_metadata.key_id_for(ledger_key.public_key()),
                      'public_key': ledger_raw}],
        }, sort_keys=True), encoding='utf-8')
        other_key = Ed25519PrivateKey.generate()
        other_public = self.root / 'other-ledger-public.pem'
        other_public.write_bytes(other_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        unrecorded = release_metadata.build_metadata(
            assets, 'v0.9.0', self.key, issued_utc='2026-12-11T00:00:00Z',
            expires_utc='2027-01-01T00:00:00Z')
        unrecorded_path = self.root / 'unrecorded-metadata.json'
        unrecorded_path.write_bytes(release_metadata.serialize_metadata(unrecorded))

        with self.assertRaisesRegex(ValueError, 'require release metadata'):
            self.install(metadata_ledger=ledger_path)
        with self.assertRaisesRegex(ValueError, 'requires a trusted public key or keyring|requires a trusted public key or keyring'):
            self.install(metadata=metadata_path, metadata_ledger=ledger_path)
        with self.assertRaisesRegex(ValueError, 'not both'):
            self.install(metadata=metadata_path, metadata_ledger=ledger_path,
                         metadata_ledger_public_key=ledger_public, metadata_ledger_keyring=ledger_ring)
        with self.assertRaisesRegex(ValueError, 'trust options require --metadata-ledger'):
            self.install(metadata=metadata_path, metadata_ledger_public_key=ledger_public)
        with self.assertRaisesRegex(ValueError, 'require-latest requires --metadata-ledger'):
            self.install(metadata=metadata_path, metadata_ledger_require_latest=True)
        with self.assertRaisesRegex(ValueError, 'signer_key_id'):
            self.install(metadata=metadata_path, metadata_ledger=ledger_path,
                         metadata_ledger_public_key=other_public)
        with self.assertRaisesRegex(ValueError, 'not recorded in the ledger'):
            self.install(metadata=unrecorded_path, metadata_ledger=ledger_path,
                         metadata_ledger_public_key=ledger_public)
        self.assertEqual(list(self.output.iterdir()), [])
        self.install(metadata=metadata_path, metadata_ledger=ledger_path,
                     metadata_ledger_keyring=ledger_ring, metadata_ledger_require_latest=True)
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())

    def test_ledger_cannot_substitute_recorded_bytes_after_verification(self):
        assets = release_metadata.scan_assets(self.assets)
        doc = release_metadata.build_metadata(assets, 'v0.9.0', self.key, issued_utc='2026-12-01T00:00:00Z')
        recorded = release_metadata.serialize_metadata(doc)
        metadata = self.root / 'metadata.json'
        metadata.write_bytes(recorded)
        ledger = self.root / 'ledger.jsonl'
        release_ledger.append_entry(ledger, metadata, self.key, recorded_utc='2026-12-02T00:00:00Z', create=True)
        metadata.write_bytes(recorded + b' ')
        verify = release_metadata.verify_metadata_file

        def replace_after_verification(*args, **kwargs):
            verified = verify(*args, **kwargs)
            metadata.write_bytes(recorded)
            return verified

        options = dict(metadata=metadata, metadata_now='2026-12-03T00:00:00Z', metadata_ledger=ledger,
                       metadata_ledger_public_key=self.public, metadata_ledger_require_latest=True)
        with mock.patch.object(release_metadata, 'verify_metadata_file', replace_after_verification):
            with self.assertRaisesRegex(ValueError, 'not recorded in the ledger'):
                self.install(**options)
        self.assertEqual(list(self.output.iterdir()), [])
        self.install(**options)
        self.assertEqual(self.binary.read_bytes(), self.source.read_bytes())
        self.assertEqual(set(self.output.iterdir()), {self.record, self.binary})

    def test_ledger_metadata_size_limit(self):
        metadata = self.root / 'metadata.json'
        metadata.write_bytes(b' ' * (release_metadata.MAX_METADATA + 1))
        with self.assertRaisesRegex(ValueError, 'size limit'):
            self.install(metadata=metadata, metadata_ledger=self.root / 'unused',
                         metadata_ledger_public_key=self.public)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_unsupported_architecture(self):
        with mock.patch.object(platform, 'machine', return_value='arm64'), self.assertRaisesRegex(ValueError, 'x86-64'):
            self.install()
        self.assertEqual(list(self.output.iterdir()), [])


@unittest.skipUnless(os.name == 'posix', 'requires POSIX file locks')
class MacInstall(DesktopCases, SignedFixture):
    system, sys_platform, machine = 'Darwin', 'darwin', 'x86_64'
    asset, filename, header = release.MACOS, 'nrea', MACHO
    invalid = [PE, MACHO[:4] + b'\x0c' + MACHO[5:], MACHO[:12] + b'\x06' + MACHO[13:],
               MACHO[:16] + bytes(4) + MACHO[20:], MACHO[:20] + b'\xff' * 4 + MACHO[24:]]

    def test_quarantine_or_inspection_failure(self):
        for code, names in [(0, b'com.apple.quarantine\n'), (1, b'')]:
            with mock.patch.object(sys, 'platform', 'darwin'), mock.patch.object(
                    installer.subprocess, 'run', return_value=SimpleNamespace(returncode=code, stdout=names)):
                with self.assertRaisesRegex(ValueError, 'quarantined'):
                    self.install()
        self.assertEqual(list(self.output.iterdir()), [])


class WindowsInstall(DesktopCases, SignedFixture):
    system, sys_platform, machine = 'Windows', 'win32', 'AMD64'
    asset, filename, header = release.WINDOWS, 'nrea.exe', PE
    invalid = [MACHO, PE[:60] + b'\xff' * 4 + PE[64:], PE[:68] + b'\x64\xaa' + PE[70:],
               PE[:86] + b'\x02\x20' + PE[88:], PE[:88] + b'\x0b\x01' + PE[90:]]

    def test_untracked_destination(self):
        self.binary.write_bytes(b'keep')
        with self.assertRaisesRegex(ValueError, 'untracked'):
            self.install()
        self.assertEqual(self.binary.read_bytes(), b'keep')

    def test_busy_lock(self):
        lock = self.output / '.nrea-installing'
        lock.mkdir()
        with self.assertRaises(FileExistsError):
            self.install()
        self.assertEqual(list(self.output.iterdir()), [lock])

    def test_reject_marked_file(self):
        with mock.patch.object(sys, 'platform', 'win32'), mock.patch('builtins.open', mock.mock_open()):
            with self.assertRaisesRegex(ValueError, 'zone-marked'):
                installer.check_download_mark(self.source)

    def test_refuse_broad_permissions_before_activation(self):
        for index in range(4):
            with mock.patch.object(installer, 'check_windows_acl', side_effect=[None] * index + [ValueError('acl')]):
                with self.assertRaisesRegex(ValueError, 'acl'):
                    self.install()
            self.assertEqual(list(self.output.iterdir()), [])


class WindowsControls(unittest.TestCase):
    def test_reparse_points(self):
        info = SimpleNamespace(st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT, st_mode=stat.S_IFREG)
        with mock.patch.object(Path, 'lstat', return_value=info), self.assertRaisesRegex(ValueError, 'unsafe'):
            installer.installed_file(Path('nrea.exe'), 'destination')

    def test_windows_acl_policy(self):
        descriptor = mock.Mock()
        security = SimpleNamespace(OpenProcessToken=lambda *_: None, TokenUser=1,
                                   GetTokenInformation=lambda *_: ('owner',), CreateWellKnownSid=lambda sid: sid,
                                   WinLocalSystemSid='system', WinBuiltinAdministratorsSid='admins',
                                   OWNER_SECURITY_INFORMATION=1, DACL_SECURITY_INFORMATION=4,
                                   GetFileSecurity=lambda *_: descriptor, ACCESS_ALLOWED_ACE_TYPE=0)
        api = SimpleNamespace(GetCurrentProcess=lambda: None, error=OSError)
        with mock.patch.dict(sys.modules, win32security=security, win32api=api, win32con=SimpleNamespace(TOKEN_QUERY=8)):
            descriptor.GetSecurityDescriptorOwner.return_value = 'owner'
            acl = descriptor.GetSecurityDescriptorDacl.return_value
            acl.GetAceCount.return_value = 1
            for principal in ('owner', 'system', 'admins'):
                acl.GetAce.return_value = ((0, 0), 1, principal)
                installer.check_windows_acl(Path('synthetic'))
            for entry in (((0, 0), 1, 'everyone'), ((5, 0), 1, 'owner')):
                acl.GetAce.return_value = entry
                with self.assertRaisesRegex(ValueError, 'private'):
                    installer.check_windows_acl(Path('synthetic'))
            descriptor.GetSecurityDescriptorDacl.return_value = None
            with self.assertRaisesRegex(ValueError, 'private'):
                installer.check_windows_acl(Path('synthetic'))


@unittest.skipUnless(os.name == 'nt', 'Windows PowerShell verifier parity tests')
class PowerShellVerifyRelease(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.assets = self.root / 'release-assets'
        self.assets.mkdir()
        self.names = [
            'nrea-windows-x86_64.exe', 'nrea-linux-x86_64', 'nrea-macos-x86_64',
        ]
        self.expected = []
        for name in self.names:
            data = b'fake-' + name.encode('ascii')
            (self.assets / name).write_bytes(data)
            (self.assets / (name + '.sha256')).write_text(
                f'{hashlib.sha256(data).hexdigest()}  {name}\n', encoding='utf-8', newline='\n')
            self.expected += [name, name + '.sha256']
        view = {
            'tagName': 'v0.9.0', 'isDraft': False, 'url': 'https://example.invalid/release',
            'assets': [
                {'name': name, 'size': (self.assets / name).stat().st_size,
                 'url': 'https://example.invalid/' + name, 'digest': ''}
                for name in self.expected
            ],
        }
        (self.root / 'view.json').write_text(json.dumps(view), encoding='utf-8')
        self.calls = self.root / 'calls.txt'
        self.fake = self.root / 'fake_gh.py'
        self.fake.write_text(
            'import shutil, sys\n'
            'from pathlib import Path\n'
            'root = Path(__file__).resolve().parent\n'
            'args = sys.argv[1:]\n'
            'with (root / "calls.txt").open("a", encoding="utf-8") as log:\n'
            '    log.write(" ".join(args) + "\\n")\n'
            'if args[:2] == ["release", "view"]:\n'
            '    print((root / "view.json").read_text(encoding="utf-8"))\n'
            '    sys.exit(0)\n'
            'if args[:2] == ["release", "download"]:\n'
            '    pattern = args[args.index("--pattern") + 1]\n'
            '    dest = Path(args[args.index("--dir") + 1])\n'
            '    shutil.copyfile(root / "release-assets" / pattern, dest / pattern)\n'
            '    sys.exit(0)\n'
            'sys.exit(1)\n', encoding='utf-8')
        (self.root / 'gh.cmd').write_text(
            f'@echo off\r\n"{sys.executable}" "{self.fake}" %*\r\nexit /b %ERRORLEVEL%\r\n',
            encoding='ascii')
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.private = Ed25519PrivateKey.generate()
        self.public = self.root / 'public.pem'
        self.public.write_bytes(self.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.metadata = self.root / 'metadata.json'
        self.metadata.write_bytes(release_metadata.serialize_metadata(release_metadata.build_metadata(
            release_metadata.scan_assets(self.assets), 'v0.9.0', self.private,
            issued_utc='2026-12-01T00:00:00Z', expires_utc='2027-01-01T00:00:00Z')))
        raw = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        self.keyring = self.root / 'keyring.json'
        self.keyring.write_text(json.dumps({
            'schema': release_metadata.KEYRING_SCHEMA,
            'keys': [{'key_id': release_metadata.key_id_for(self.private.public_key()), 'public_key': raw}],
        }, sort_keys=True), encoding='utf-8')
        self.clean = self.root / 'clean-revocations.json'
        self.clean.write_text(json.dumps(release_metadata.build_signed_revocation_list(
            [], ['v1.0.0'], self.private, issued_utc='2026-12-01T00:00:00Z',
            expires_utc='2027-01-01T00:00:00Z'), sort_keys=True), encoding='utf-8')
        self.revoked = self.root / 'revoked-revocations.json'
        self.revoked.write_text(json.dumps(release_metadata.build_signed_revocation_list(
            [], ['v0.9.0'], self.private, issued_utc='2026-12-01T00:00:00Z',
            expires_utc='2027-01-01T00:00:00Z'), sort_keys=True), encoding='utf-8')
        self.script = Path(__file__).with_name('verify-release.ps1').resolve()
        ledger_key = Ed25519PrivateKey.generate()
        self.ledger_public = self.root / 'ledger-public.pem'
        self.ledger_public.write_bytes(ledger_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.ledger = self.root / 'ledger.jsonl'
        release_ledger.append_entry(
            self.ledger, self.metadata, ledger_key, recorded_utc='2026-12-10T00:00:00Z', create=True)
        other = Ed25519PrivateKey.generate()
        self.other_ledger_public = self.root / 'other-ledger-public.pem'
        self.other_ledger_public.write_bytes(other.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    def run_ps(self, *args):
        env = dict(os.environ)
        env['PATH'] = str(self.root) + os.pathsep + env.get('PATH', '')
        return subprocess.run(
            ['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(self.script), *args],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60, env=env)

    def test_metadata_keyring_and_pem_gates(self):
        floor = self.root / 'floor.json'
        result = self.run_ps(
            '-Version', 'v0.9.0', '-SkipSmoke', '-Metadata', str(self.metadata),
            '-MetadataKeyring', str(self.keyring), '-MetadataNow', '2026-12-15T00:00:00Z',
            '-RevocationList', str(self.clean), '-RevocationPublicKey', str(self.public),
            '-MetadataFloor', str(floor), '-UpdateMetadataFloor')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Signed release metadata verified for v0.9.0', result.stdout)
        self.assertIn('RESULT: PASS', result.stdout)
        self.assertTrue(floor.is_file())

        floor2 = self.root / 'floor2.json'
        result = self.run_ps(
            '-Version', 'v0.9.0', '-SkipSmoke', '-Metadata', str(self.metadata),
            '-MetadataPublicKey', str(self.public), '-MetadataNow', '2026-12-15T00:00:00Z',
            '-RevocationList', str(self.clean), '-RevocationKeyring', str(self.keyring),
            '-MetadataFloor', str(floor2), '-UpdateMetadataFloor')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Signed release metadata verified for v0.9.0', result.stdout)
        self.assertTrue(floor2.is_file())

        result = self.run_ps(
            '-Version', 'v0.9.0', '-Metadata', str(self.metadata),
            '-MetadataPublicKey', str(self.public), '-MetadataNow', '2026-12-15T00:00:00Z',
            '-RevocationList', str(self.revoked), '-RevocationPublicKey', str(self.public))
        self.assertEqual(result.returncode, 1)
        self.assertIn('Signed release metadata verification failed', result.stdout)
        self.assertNotIn('Windows smoke checks', result.stdout)

    def test_metadata_ledger_gate(self):
        result = self.run_ps(
            '-Version', 'v0.9.0', '-SkipSmoke', '-Metadata', str(self.metadata),
            '-MetadataPublicKey', str(self.public), '-MetadataNow', '2026-12-15T00:00:00Z',
            '-MetadataLedger', str(self.ledger),
            '-MetadataLedgerPublicKey', str(self.ledger_public),
            '-MetadataLedgerRequireLatest')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Release metadata recorded in transparency ledger for v0.9.0', result.stdout)
        self.assertIn('RESULT: PASS', result.stdout)
        result = self.run_ps(
            '-Version', 'v0.9.0', '-Metadata', str(self.metadata),
            '-MetadataPublicKey', str(self.public), '-MetadataNow', '2026-12-15T00:00:00Z',
            '-MetadataLedger', str(self.ledger),
            '-MetadataLedgerPublicKey', str(self.other_ledger_public))
        self.assertEqual(result.returncode, 1)
        self.assertIn('Release transparency ledger verification failed', result.stdout)
        self.assertNotIn('Windows smoke checks', result.stdout)

    def test_incomplete_metadata_options_fail_before_network(self):
        for args, message in [
            (('-Metadata', str(self.metadata)), 'MetadataPublicKey or -MetadataKeyring'),
            (('-Metadata', str(self.metadata), '-MetadataPublicKey', str(self.public),
              '-MetadataKeyring', str(self.keyring)), 'not both'),
            (('-MetadataPublicKey', str(self.public)), 'Use -Metadata'),
            (('-Metadata', str(self.metadata), '-MetadataPublicKey', str(self.public),
              '-RevocationPublicKey', str(self.public)), 'Use -RevocationPublicKey with -RevocationList'),
            (('-Metadata', str(self.metadata), '-MetadataPublicKey', str(self.public),
              '-RevocationKeyring', str(self.keyring)), 'Use -RevocationKeyring with -RevocationList'),
            (('-Metadata', str(self.metadata), '-MetadataPublicKey', str(self.public),
              '-RevocationList', str(self.clean), '-RevocationPublicKey', str(self.public),
              '-RevocationKeyring', str(self.keyring)), 'not both'),
            (('-Metadata', str(self.metadata), '-MetadataPublicKey', str(self.public),
              '-UpdateMetadataFloor'), 'Use -UpdateMetadataFloor with -MetadataFloor'),
            (('-Metadata', str(self.metadata), '-MetadataPublicKey', str(self.public),
              '-MetadataLedger', str(self.ledger)), 'with -MetadataLedgerPublicKey'),
            (('-Metadata', str(self.metadata), '-MetadataPublicKey', str(self.public),
              '-MetadataLedgerPublicKey', str(self.ledger_public)), 'trust options with -MetadataLedger'),
            (('-Metadata', str(self.metadata), '-MetadataPublicKey', str(self.public),
              '-MetadataLedger', str(self.ledger), '-MetadataLedgerPublicKey', str(self.ledger_public),
              '-MetadataLedgerKeyring', str(self.keyring)), 'not both'),
            (('-Metadata', str(self.metadata), '-MetadataPublicKey', str(self.public),
              '-MetadataLedgerRequireLatest'), 'with -MetadataLedger'),
        ]:
            with self.subTest(args=args):
                self.calls.write_text('', encoding='utf-8')
                result = self.run_ps('-Version', 'v0.9.0', '-SkipSmoke', *args)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual(self.calls.read_text(encoding='utf-8'), '')


if __name__ == '__main__':
    unittest.main()
