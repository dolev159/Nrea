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
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prepare_release_assets as prep
import release_metadata as rm
import release_workflow_sign as signer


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


@unittest.skipUnless(sys.platform == 'linux', 'Linux fixture host with simulated desktop selection')
class ReleaseHandoffTests(unittest.TestCase):
    def prepare(self, tag):
        from cryptography.hazmat.primitives import serialization
        import release_checks as release
        from test_install_signed import HEADER
        from test_signed_desktop import MACHO, PE

        root = self.root / tag
        binaries = {release.LINUX: HEADER, release.MACOS: MACHO, release.WINDOWS: PE}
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
