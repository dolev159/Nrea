"""Tests for release-workflow asset allowlisting and optional metadata signing."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prepare_release_assets as prep
import release_metadata as rm
import release_workflow_sign as signer
import check_native_receipts as receipts


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github' / 'workflows' / 'release.yml'
BINARY_BYTES = {
    'nrea-linux-x86_64': b'linux-binary-bytes',
    'nrea-macos-x86_64': b'macos-binary-bytes',
    'nrea-windows-x86_64.exe': b'windows-binary-bytes',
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

    def test_accepts_crlf_checksums(self):
        dist = write_dist(self.root, newline='\r\n')
        out = self.root / 'release-assets'
        prep.collect(dist, out)
        self.assertEqual((out / 'nrea-linux-x86_64.sha256').read_bytes(),
                         sha_line('nrea-linux-x86_64', BINARY_BYTES['nrea-linux-x86_64'], '\r\n'))

    def test_checksum_mismatch_fails_without_output(self):
        dist = write_dist(self.root)
        (dist / 'nrea-linux-x86_64' / 'nrea-linux-x86_64').write_bytes(b'tampered')
        out = self.root / 'release-assets'
        with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
            prep.collect(dist, out)
        self.assertFalse(out.exists())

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
        (self.assets / 'nrea-linux-x86_64').write_bytes(b'linux')
        (self.assets / 'nrea-linux-x86_64.sha256').write_bytes(b'x')
        self.out = self.root / 'nrea-release-metadata.json'
        self.private_pem, self.public_pem = keypair()
        self.env = {
            signer.PRIVATE_ENV: self.private_pem,
            signer.PUBLIC_ENV: self.public_pem,
        }
        self.public_path = self.root / 'public.pem'
        self.public_path.write_text(self.public_pem, encoding='ascii')

    def call(self, env=None, tag='v1.2.3', out=None):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = signer.main([
                '--assets-dir', str(self.assets),
                '--tag', tag,
                '--out', str(self.out if out is None else out),
                '--issued-utc', '2020-01-01T00:00:00Z',
            ], env=self.env if env is None else env)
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
                         ['nrea-linux-x86_64', 'nrea-linux-x86_64.sha256'])
        self.assertIn('Signed and verified', stdout)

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


class ReleaseWorkflowPolicyTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding='utf-8')

    def test_publish_assets_are_allowlisted_and_not_clobbered(self):
        self.assertNotIn('--clobber', self.text)
        self.assertNotIn('gh release upload "$TAG" nrea-*', self.text)
        self.assertIn('prepare_release_assets.py --dist dist --out-dir release-assets', self.text)
        for name in prep.EXPECTED_ASSETS:
            self.assertIn(f'release-assets/{name}', self.text)

    def test_release_builds_are_locked(self):
        self.assertIn('cargo build --release --locked -p nrea-cli', self.text)
        self.assertIn('cargo build --release --locked --target x86_64-apple-darwin -p nrea-cli', self.text)

    def test_signing_is_owner_key_gated_and_protected(self):
        self.assertIn('environment: release-signing', self.text)
        self.assertIn('NREA_RELEASE_METADATA_KEY_PEM: ${{ secrets.NREA_RELEASE_METADATA_KEY_PEM }}', self.text)
        self.assertIn('NREA_RELEASE_METADATA_PUBLIC_KEY_PEM: ${{ secrets.NREA_RELEASE_METADATA_PUBLIC_KEY_PEM }}', self.text)
        self.assertIn('scripts/release_workflow_sign.py', self.text)
        self.assertIn('nrea-release-metadata.json', self.text)
        self.assertNotIn('echo "$NREA_RELEASE_METADATA_KEY_PEM"', self.text)
        self.assertNotIn('cat "$NREA_RELEASE_METADATA_KEY_PEM"', self.text)
        self.assertIn('persist-credentials: false', self.text)
        self.assertIn('set -euo pipefail', self.text)


if __name__ == '__main__':
    unittest.main()
