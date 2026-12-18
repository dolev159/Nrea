"""Offline tests for signed release provenance (nrea-release-provenance-v1)."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_metadata as rm
import release_provenance as prov


SCRIPT = Path(__file__).with_name('release_provenance.py').resolve()
SCHEMA_PATH = Path(__file__).resolve().parents[1] / 'schemas' / 'release-provenance.schema.json'
ISSUED = '2026-12-01T00:00:00Z'
EXPIRES = '2027-01-01T00:00:00Z'
NOW = '2026-12-15T00:00:00Z'
COMMIT = 'a' * 40


def run_cli(*args, timeout=30):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        capture_output=True, text=True, encoding='utf-8', timeout=timeout,
    )


def keypair(directory, name='key'):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    private_path = directory / f'{name}-private.pem'
    public_path = directory / f'{name}-public.pem'
    private_path.write_bytes(private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    public_path.write_bytes(public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return private, private_path, public_path, rm.key_id_for(public), raw


class ReleaseProvenanceTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.assets = self.root / 'assets'
        self.assets.mkdir()
        (self.assets / 'alpha.bin').write_bytes(b'AAAA')
        (self.assets / 'beta.bin').write_bytes(b'BBBB')
        self.private, self.private_path, self.public_path, self.key_id, self.public_raw = keypair(self.root / 'keys')
        self.metadata = self.root / 'metadata.json'
        self.metadata.write_bytes(rm.serialize_metadata(rm.build_metadata(
            rm.scan_assets(self.assets), 'v0.9.0', self.private, ISSUED, EXPIRES)))
        self.provenance = self.root / 'provenance.json'
        self.keyring = self.root / 'keyring.json'
        self.keyring.write_text(json.dumps({
            'schema': rm.KEYRING_SCHEMA,
            'keys': [{'key_id': self.key_id, 'public_key': self.public_raw}],
        }, sort_keys=True), encoding='utf-8')

    def sign(self, *, tag='v0.9.0', commit=COMMIT, run_id='12345', out=None,
             metadata=None, key=None, issued=ISSUED, expected=0):
        result = run_cli(
            'sign', '--assets-dir', self.assets, '--tag', tag, '--commit', commit,
            '--run-id', run_id, '--metadata', metadata or self.metadata,
            '--key', key or self.private_path, '--out', out or self.provenance,
            '--issued-utc', issued)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def verify(self, *, provenance=None, metadata=None, key=None, keyring=None,
               extra=(), as_json=False, expected=0, now=NOW):
        command = ['verify', '--provenance', provenance or self.provenance,
                   '--metadata', metadata or self.metadata, '--assets-dir', self.assets,
                   '--now', now]
        if key is not None:
            command += ['--public-key', key]
        elif keyring is not None:
            command += ['--keyring', keyring]
        else:
            command += ['--public-key', self.public_path]
        if as_json:
            command.append('--json')
        command += list(extra)
        result = run_cli(*command)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def test_sign_verify_roundtrip_public_key_and_keyring(self):
        self.sign()
        data = json.loads(self.provenance.read_text(encoding='utf-8'))
        self.assertEqual(data['schema'], prov.SCHEMA)
        self.assertEqual(data['key_id'], self.key_id)
        self.assertEqual(data['commit'], COMMIT)
        result = self.verify(extra=('--require-tag', 'v0.9.0', '--require-commit', COMMIT), as_json=True)
        report = json.loads(result.stdout)
        self.assertIs(report['valid'], True)
        self.assertEqual(report['tag'], 'v0.9.0')
        self.assertEqual(report['commit'], COMMIT)
        self.assertEqual(report['run_id'], '12345')
        self.assertIs(report['signed_revocations_checked'], False)
        self.assertEqual(report['metadata_sha256'], hashlib.sha256(self.metadata.read_bytes()).hexdigest())
        result = self.verify(keyring=self.keyring, as_json=True)
        self.assertIs(json.loads(result.stdout)['valid'], True)
        human = self.verify()
        self.assertIn('Verified release provenance for v0.9.0', human.stdout)

    def test_tampered_provenance_fields_and_metadata_fail_closed(self):
        self.sign()
        original = json.loads(self.provenance.read_text(encoding='utf-8'))
        cases = []
        for label, change in [
            ('commit', lambda d: d.__setitem__('commit', 'b' * 40)),
            ('run_id', lambda d: d.__setitem__('run_id', '54321')),
            ('metadata_sha', lambda d: d.__setitem__('metadata_sha256', '0' * 64)),
            ('key_id', lambda d: d.__setitem__('key_id', '0' * 16)),
            ('signature', lambda d: d.__setitem__('signature', ('0' if d['signature'][0] != '0' else '1') + d['signature'][1:])),
            ('extra', lambda d: d.__setitem__('extra', True)),
            ('missing', lambda d: d.pop('run_id')),
            ('bad_tag', lambda d: d.__setitem__('tag', '0.9.0')),
            ('bad_commit', lambda d: d.__setitem__('commit', 'A' * 40)),
            ('bad_run', lambda d: d.__setitem__('run_id', 'abc')),
        ]:
            changed = json.loads(json.dumps(original))
            change(changed)
            cases.append((label, changed))
        for label, changed in cases:
            with self.subTest(case=label):
                path = self.root / f'bad-{label}.json'
                path.write_text(json.dumps(changed, sort_keys=True), encoding='utf-8')
                result = self.verify(provenance=path, as_json=True, expected=1)
                self.assertIs(json.loads(result.stdout)['valid'], False)
        tampered_metadata = self.root / 'tampered-metadata.json'
        metadata = json.loads(self.metadata.read_text(encoding='utf-8'))
        metadata['tag'] = 'v1.0.0'
        tampered_metadata.write_text(json.dumps(metadata, sort_keys=True), encoding='utf-8')
        result = self.verify(metadata=tampered_metadata, as_json=True, expected=1)
        self.assertIs(json.loads(result.stdout)['valid'], False)

    def test_wrong_key_trust_anchors_and_requires_fail_closed(self):
        self.sign()
        _, _, other_public, other_id, other_raw = keypair(self.root / 'other')
        result = self.verify(key=other_public, as_json=True, expected=1)
        self.assertIs(json.loads(result.stdout)['valid'], False)
        other_ring = self.root / 'other-keyring.json'
        other_ring.write_text(json.dumps({
            'schema': rm.KEYRING_SCHEMA,
            'keys': [{'key_id': other_id, 'public_key': other_raw}],
        }, sort_keys=True), encoding='utf-8')
        result = self.verify(keyring=other_ring, as_json=True, expected=1)
        self.assertIn('not trusted by the keyring', result.stdout)
        result = self.verify(extra=('--require-tag', 'v1.0.0'), as_json=True, expected=1)
        self.assertIn('does not match the required release tag', result.stdout)
        result = self.verify(extra=('--require-commit', 'b' * 40), as_json=True, expected=1)
        self.assertIn('does not match the required commit', result.stdout)
        result = self.verify(now='2028-01-01T00:00:00Z', as_json=True, expected=1)
        self.assertIn('expired', result.stdout)
        result = run_cli('verify', '--provenance', self.provenance, '--metadata', self.metadata,
                         '--assets-dir', self.assets, '--public-key', self.public_path,
                         '--keyring', self.keyring, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertIn('not both', result.stdout)
        result = run_cli('verify', '--provenance', self.provenance, '--metadata', self.metadata,
                         '--assets-dir', self.assets, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertIn('public key or keyring is required', result.stdout)

    def test_sign_validation_and_mismatched_metadata_fail_closed(self):
        self.sign(tag='1.2.3', expected=1)
        self.sign(commit='A' * 40, expected=1)
        self.sign(run_id='abc', expected=1)
        self.sign(out=self.assets / 'provenance.json', expected=1)
        self.assertFalse((self.assets / 'provenance.json').exists())
        self.provenance.write_text('existing', encoding='utf-8')
        self.sign(expected=1)
        self.assertEqual(self.provenance.read_text(encoding='utf-8'), 'existing')
        self.provenance.unlink()
        _, other_private_path, _, _, _ = keypair(self.root / 'other-signer')
        self.sign(key=other_private_path, expected=1)
        self.assertFalse(self.provenance.exists())
        result = run_cli('verify', '--provenance', self.root / 'missing.json',
                         '--metadata', self.metadata, '--assets-dir', self.assets,
                         '--public-key', self.public_path, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertIs(json.loads(result.stdout)['valid'], False)

    def test_signed_revocations_with_separate_authority(self):
        self.sign()
        authority, _, public, identifier, raw = keypair(self.root / 'authority')
        ring = self.root / 'authority.json'
        ring.write_text(json.dumps({'schema': rm.KEYRING_SCHEMA,
                                    'keys': [{'key_id': identifier, 'public_key': raw}]}))
        listing = self.root / 'revocations.json'
        for keys, tags, reason in (([], ['v1.0.0'], None), ([self.key_id], [], 'key_id is revoked'),
                                   ([], ['v0.9.0'], 'tag is revoked')):
            listing.write_text(json.dumps(rm.build_signed_revocation_list(keys, tags, authority, ISSUED, '2026-12-20T00:00:00Z')))
            for option, anchor in (('--revocation-public-key', public), ('--revocation-keyring', ring)):
                result = self.verify(extra=('--revocation-list', listing, option, anchor),
                                     expected=int(reason is not None), as_json=True)
                report = json.loads(result.stdout)
                self.assertIs(report['valid'], reason is None)
                if reason:
                    self.assertIn(reason, report['error'])
                else:
                    self.assertIs(report['signed_revocations_checked'], True)

    def test_revocation_authority_must_be_explicit_and_unambiguous(self):
        self.sign()
        path = self.root / 'revocations.json'
        listing = ('--revocation-list', path)
        pem = ('--revocation-public-key', self.public_path)
        ring = ('--revocation-keyring', self.keyring)
        for partial in (listing, pem, ring, listing + pem + ring):
            result = self.verify(extra=partial, as_json=True, expected=1)
            self.assertIn('exactly one trusted revocation', json.loads(result.stdout)['error'])
        path.write_text(json.dumps({'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': []}))
        self.assertIn('unsigned revocation', self.verify(extra=listing + pem, expected=1).stderr)
        for issued, expires, reason in ((ISSUED, NOW, 'expired'), ('2026-12-16T00:00:00Z', None, 'not yet valid')):
            path.write_text(json.dumps(rm.build_signed_revocation_list([], ['v1.0.0'], self.private, issued, expires)))
            self.assertIn(reason, self.verify(extra=listing + ring, expected=1).stderr)
        signed = rm.build_signed_revocation_list([], ['v0.9.0'], self.private, ISSUED)
        signed['revoked_tags'] = ['v1.0.0']
        path.write_text(json.dumps(signed))
        self.assertIn('signature mismatch', self.verify(extra=listing + pem, expected=1).stderr)

    @unittest.skipUnless(importlib.util.find_spec('jsonschema'), 'jsonschema package required')
    def test_schema_validation(self):
        import jsonschema

        schema = json.loads(SCHEMA_PATH.read_text(encoding='utf-8'))
        jsonschema.Draft202012Validator.check_schema(schema)
        validator = jsonschema.Draft202012Validator(schema)
        self.sign()
        data = json.loads(self.provenance.read_text(encoding='utf-8'))
        self.assertTrue(validator.is_valid(data))
        for change in [
            lambda d: d.__setitem__('extra', True),
            lambda d: d.__setitem__('commit', 'A' * 40),
            lambda d: d.__setitem__('run_id', 'abc'),
            lambda d: d.__setitem__('tag', '0.9.0'),
            lambda d: d.__setitem__('metadata_sha256', '0' * 63),
            lambda d: d.__setitem__('key_id', 'XYZ'),
            lambda d: d.__setitem__('issued_utc', 'soon'),
            lambda d: d.__setitem__('signature', '0' * 127),
            lambda d: d.pop('key_id'),
        ]:
            changed = json.loads(json.dumps(data))
            change(changed)
            self.assertFalse(validator.is_valid(changed))


if __name__ == '__main__':
    unittest.main()
