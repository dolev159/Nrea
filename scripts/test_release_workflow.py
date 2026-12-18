"""Tests for release-workflow asset allowlisting and optional metadata signing."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prepare_release_assets as prep
import release_metadata as rm
import release_workflow_sign as signer


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github' / 'workflows' / 'release.yml'
NATIVE = ROOT / 'fixtures/native-audit-demo/release/stripped'
MACHO = ROOT / 'fixtures/macho-audit-demo/release/stripped/macho'
BINARY_BYTES = {
    'nrea-linux-x86_64': (NATIVE / 'linux/native-audit-stripped.elf').read_bytes(),
    'nrea-macos-x86_64': (MACHO / 'native-audit-stripped.macho').read_bytes(),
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

    def test_accepts_crlf_checksums(self):
        dist = write_dist(self.root, newline='\r\n')
        out = self.root / 'release-assets'
        prep.collect(dist, out)
        self.assertEqual((out / 'nrea-linux-x86_64.sha256').read_bytes(),
                         sha_line('nrea-linux-x86_64', BINARY_BYTES['nrea-linux-x86_64'], '\r\n'))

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

    def call(self, env=None, tag='v1.2.3', out=None, provenance_out=None, commit='a' * 40, run_id='12345'):
        stdout = io.StringIO()
        stderr = io.StringIO()
        args = [
            '--assets-dir', str(self.assets),
            '--tag', tag,
            '--out', str(self.out if out is None else out),
            '--issued-utc', '2020-01-01T00:00:00Z',
        ]
        if provenance_out is not None:
            args += ['--provenance-out', str(provenance_out), '--commit', commit, '--run-id', run_id]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = signer.main(args, env=self.env if env is None else env)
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
        code, stdout, stderr = self.call(env={}, provenance_out=skipped)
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
        self.assertIn('--provenance-out nrea-release-provenance.json', self.text)
        self.assertIn('nrea-release-provenance.json', self.text)
        self.assertIn('--commit "$COMMIT"', self.text)
        self.assertIn('--run-id "$RUN_ID"', self.text)
        self.assertNotIn('echo "$NREA_RELEASE_METADATA_KEY_PEM"', self.text)
        self.assertNotIn('cat "$NREA_RELEASE_METADATA_KEY_PEM"', self.text)
        self.assertIn('persist-credentials: false', self.text)
        self.assertIn('set -euo pipefail', self.text)


if __name__ == '__main__':
    unittest.main()
