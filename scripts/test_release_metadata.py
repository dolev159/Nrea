"""Offline tests for the nrea-release-metadata-v1 signed metadata primitive."""
from contextlib import redirect_stdout
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest.mock
import unittest
from unittest.mock import patch
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_checks as release
import release_metadata as rm


SCRIPT = Path(__file__).with_name('release_metadata.py').resolve()
SCHEMA_PATH = Path(__file__).resolve().parents[1] / 'schemas' / 'release-metadata.schema.json'
KEYRING_SCHEMA_PATH = Path(__file__).resolve().parents[1] / 'schemas' / 'release-keyring.schema.json'
ISSUED = '2026-12-01T00:00:00Z'
EXPIRES = '2027-01-01T00:00:00Z'
NOW = '2026-12-15T00:00:00Z'
ASSET_BYTES = {
    'alpha.bin': b'AAAA',
    'beta.bin': b'BBBB',
    'gamma.sha256': b'CCCCCC',
}


def run_cli(*args, timeout=30):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        capture_output=True, text=True, encoding='utf-8', timeout=timeout,
    )


def write_key_files(directory, name='key'):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    key_id = rm.key_id_for(public)
    private_raw = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    public_raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    paths = {
        'private_pem': directory / f'{name}-private.pem',
        'public_pem': directory / f'{name}-public.pem',
        'private_json': directory / f'{name}-private.json',
        'public_json': directory / f'{name}-public.json',
    }
    paths['private_pem'].write_bytes(private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    paths['public_pem'].write_bytes(public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ))
    paths['private_json'].write_text(json.dumps({
        'schema': rm.PRIVATE_KEY_SCHEMA,
        'algorithm': 'ed25519',
        'key_id': key_id,
        'private_key': private_raw.hex(),
        'public_key': public_raw.hex(),
    }, sort_keys=True), encoding='utf-8')
    paths['public_json'].write_text(json.dumps({
        'schema': rm.PUBLIC_KEY_SCHEMA,
        'algorithm': 'ed25519',
        'key_id': key_id,
        'public_key': public_raw.hex(),
    }, sort_keys=True), encoding='utf-8')
    return key_id, paths


class BundleSigningTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.assets = self.root / 'release assets'
        self.assets.mkdir()
        for name in release.BINARIES:
            data = name.encode('ascii')
            (self.assets / name).write_bytes(data)
            line = f'{hashlib.sha256(data).hexdigest()}  {name}\r\n'
            (self.assets / (name + '.sha256')).write_bytes(line.encode('ascii'))
        _, self.keys = write_key_files(self.root / 'keys')
        self.out = self.root / 'signed pair'

    def sign(self, *extra):
        return run_cli('sign', '--tag', 'v0.9.0', '--assets-dir', self.assets,
                       '--key', self.keys['private_pem'], '--issued-utc', ISSUED,
                       '--bundle-dir', self.out, *extra)

    def test_pair_matches_both_existing_consumers(self):
        result = self.sign()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(path.name for path in self.out.iterdir()), ['nrea-release-metadata.json', 'release.sig'])
        metadata = rm.verify_metadata_file(self.out / 'nrea-release-metadata.json', self.assets,
                                           self.keys['public_pem'], now=NOW, min_tag='v0.9.0')
        hashes = {item['name']: item['sha256'] for item in metadata['assets']}
        self.assertEqual(set(hashes), set(release.ASSETS))
        signature = self.out / 'release.sig'
        release.authenticate(metadata['tag'], hashes, self.keys['public_pem'], signature, 'v0.9.0')
        public, _ = rm.load_public_key(self.keys['public_pem'])
        public.verify(signature.read_bytes(), release.publisher_statement(self.assets, 'v0.9.0'))
        before = {path.name: path.read_bytes() for path in self.out.iterdir()}
        self.assertEqual(self.sign().returncode, 1)
        self.assertEqual({path.name: path.read_bytes() for path in self.out.iterdir()}, before)

    def test_incomplete_extra_and_inconsistent_sets_produce_no_pair(self):
        extra = self.assets / 'unapproved.txt'
        extra.write_bytes(b'extra')
        self.assertEqual(self.sign().returncode, 1)
        extra.unlink()
        sidecar = self.assets / (release.WINDOWS + '.sha256')
        sidecar.unlink()
        self.assertEqual(self.sign().returncode, 1)
        sidecar.write_bytes((self.assets / (release.MACOS + '.sha256')).read_bytes())
        self.assertIn('mismatched checksum', self.sign().stderr)
        sidecar.write_bytes(b'x' * 257)
        self.assertIn('oversized', self.sign().stderr)
        self.assertFalse(self.out.exists())

    def test_checksum_reopen_rejects_identity_change_even_for_matching_content(self):
        hashes = {item['name']: item['sha256'] for item in rm.scan_assets(self.assets)}
        with patch.object(os.path, 'samestat', return_value=False), self.assertRaisesRegex(
                ValueError, 'checksum changed before open'):
            release.verify_sidecars(self.assets, hashes)

    @unittest.skipIf(os.name == 'nt', 'requires unprivileged POSIX symlinks')
    def test_checksum_reopen_refuses_link_to_original_bytes(self):
        hashes = {item['name']: item['sha256'] for item in rm.scan_assets(self.assets)}
        sidecar = self.assets / (release.MACOS + '.sha256')
        original = sidecar.rename(self.root / 'original')
        sidecar.symlink_to(original)
        with self.assertRaisesRegex(ValueError, 'regular checksum'):
            release.verify_sidecars(self.assets, hashes)

    def test_output_policy_and_cleanup(self):
        self.assertEqual(self.sign('--out', self.root / 'metadata.json').returncode, 2)
        self.out = self.assets / 'nested'
        self.assertEqual(self.sign().returncode, 1)
        self.assertFalse(self.out.exists())
        existing = self.root / 'release.sig'
        existing.write_bytes(b'keep')
        with self.assertRaisesRegex(ValueError, 'overwrite'):
            rm.write_outputs(self.root, [('first.json', b'first', 0o644), ('release.sig', b'new', 0o644)])
        self.assertFalse((self.root / 'first.json').exists())
        self.assertEqual(existing.read_bytes(), b'keep')


class SingleValueTests(unittest.TestCase):
    def test_repeated_policy_fails_as_json_before_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            floor = Path(directory) / 'floor.json'
            options = ['--metadata', '--assets-dir', '--public-key', '--keyring', '--now',
                       '--min-tag', '--require-tag', '--revocation-list', '--revocation-public-key',
                       '--revocation-keyring', '--floor-file', '--max-validity-days']
            for option in options:
                with self.subTest(option=option), patch.object(rm, 'run_verify') as verify:
                    args = ['verify', '--json', '--update-floor', '--floor-file', str(floor),
                            '--metadata', 'approved', '--assets-dir', 'assets']
                    if option not in args:
                        args.extend([option, '1'])
                    output = io.StringIO()
                    with redirect_stdout(output):
                        status = rm.main([*args, option + '=2'])
                    verify.assert_not_called()
                    self.assertEqual(status, 1)
                    self.assertEqual(json.loads(output.getvalue()),
                                     {'valid': False, 'error': f'provide exactly one value for {option}'})
                    self.assertFalse(floor.exists())

    def test_publisher_and_key_outputs_cannot_be_redirected(self):
        cases = [(['sign', '--assets-dir', 'assets', '--key', 'key', '--tag', 'v1.0.0', '--out', 'out'],
                  ['--assets-dir', '--key', '--tag', '--out', '--issued-utc', '--expires-utc']),
                 (['sign', '--assets-dir', 'assets', '--key', 'key', '--tag', 'v1.0.0', '--bundle-dir', 'out'],
                  ['--bundle-dir']),
                 (['sign-revocations', '--revocations', 'list', '--key', 'key', '--out', 'out'],
                  ['--revocations', '--key', '--out', '--issued-utc', '--expires-utc']),
                 (['keyring', '--key', 'one', '--key', 'two', '--out', 'out'], ['--out']),
                 (['keygen', '--out-dir', 'out'], ['--out-dir'])]
        for command, options in cases:
            for option in options:
                with self.subTest(command=command[0], option=option), patch('sys.stderr', new_callable=io.StringIO) as error:
                    args = command if option in command else [*command, option, ISSUED]
                    with patch.object(rm, 'run_' + command[0].replace('-', '_')) as handler:
                        status = rm.main([*args, option, args[args.index(option) + 1]])
                    handler.assert_not_called()
                    self.assertEqual(status, 1)
                    self.assertIn(f'provide exactly one value for {option}', error.getvalue())


class ExclusiveOutputTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / 'first'
        self.other = self.root / 'replacement'
        self.other.write_bytes(b'keep')

    @unittest.skipUnless(os.name == 'posix', 'replace an open file')
    def test_failed_sync_preserves_replaced_output(self):
        def replace(descriptor):
            self.other.replace(self.path)
            raise OSError('sync failed')

        with mock.patch.object(os, 'fsync', replace), self.assertRaisesRegex(OSError, 'sync failed'):
            rm.write_exclusive(self.path, b'data')
        self.assertTrue(self.path.exists())
        self.assertEqual(self.path.read_bytes(), b'keep')

    @unittest.skipUnless(os.name == 'posix', 'replace an open file')
    def test_successful_sync_of_detached_output_does_not_report_success(self):
        with mock.patch.object(os, 'fsync', lambda descriptor: self.other.replace(self.path)):
            with self.assertRaisesRegex(ValueError, 'output changed'):
                rm.write_exclusive(self.path, b'data')
        self.assertEqual(self.path.read_bytes(), b'keep')

    def test_failed_sync_removes_own_partial_file(self):
        with mock.patch.object(os, 'fsync', side_effect=OSError('full')), self.assertRaisesRegex(OSError, 'full'):
            rm.write_exclusive(self.path, b'data')
        self.assertFalse(self.path.exists())

    def test_group_failure_preserves_replaced_file(self):
        write = rm.write_exclusive

        def interrupt(path, data, mode):
            if path.name == 'last':
                self.other.replace(self.path)
                raise KeyboardInterrupt
            return write(path, data, mode)

        with mock.patch.object(rm, 'write_exclusive', interrupt), self.assertRaises(KeyboardInterrupt):
            rm.write_outputs(self.root, [(name, b'data', 0o600) for name in ('first', 'second', 'last')])
        self.assertTrue(self.path.exists())
        self.assertEqual(self.path.read_bytes(), b'keep')
        self.assertFalse((self.root / 'second').exists())


class ReleaseJsonTests(unittest.TestCase):
    def test_both_readers_reject_non_finite_numbers_at_any_depth(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.json'
            for token in ('NaN', 'Infinity', '-Infinity', '1e309', '-2.5E+400'):
                path.write_bytes(('{"extra":[{"value":' + token + '}]}').encode('ascii'))
                for reader in (release.load_object, rm.load_json_object):
                    with self.subTest(reader=reader, token=token), self.assertRaisesRegex(ValueError, 'non-finite'):
                        reader(path)

    def test_both_readers_preserve_finite_values_and_integer_precision(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.json'
            path.write_bytes(b'{"id":9007199254740993,"value":-1.25e2}')
            for reader in (release.load_object, rm.load_json_object):
                with self.subTest(reader=reader):
                    self.assertEqual(reader(path), {'id': 9007199254740993, 'value': -125.0})

    def test_excessive_nesting_is_a_validation_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.json'
            path.write_bytes(b'{"extra":[[]]}')
            with mock.patch.object(json, 'loads', side_effect=RecursionError):
                for reader in (release.load_object, rm.load_json_object):
                    with self.subTest(reader=reader), self.assertRaisesRegex(ValueError, 'nesting is too deep'):
                        reader(path)


class PolicyInputTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / 'policy'

    def swap_after_inspection(self, replacement):
        original = Path.lstat

        def inspect(path):
            info = original(path)
            if path == self.path:
                replacement.replace(path)
            return info

        return mock.patch.object(Path, 'lstat', inspect)

    def test_replaced_key_rejected_before_parsing(self):
        self.path.write_bytes(b'first')
        replacement = self.root / 'replacement'
        replacement.write_bytes(b'other')
        with self.swap_after_inspection(replacement), self.assertRaisesRegex(ValueError, 'key file changed'):
            rm.read_key_bytes(self.path)

    def test_replaced_json_rejected_before_decoding(self):
        for label in ('keyring JSON', 'revocation list', 'metadata JSON'):
            with self.subTest(label=label):
                self.path.write_bytes(b'{"original":true}')
                replacement = self.root / 'replacement'
                replacement.write_bytes(self.path.read_bytes())
                with self.swap_after_inspection(replacement), mock.patch.object(rm, 'decode_json_object') as decode:
                    with self.assertRaisesRegex(ValueError, label + ' changed before open'):
                        rm.load_json_object(self.path, 128, label)
                    decode.assert_not_called()

    @unittest.skipIf(os.name == 'nt', 'requires replacing an open file')
    def test_replaced_after_open_rejected_by_both_policy_readers(self):
        original = os.fstat
        for reader in (rm.read_json_bytes, release.read_policy_file):
            with self.subTest(reader=reader.__name__):
                self.path.write_bytes(b'{}')
                replacement = self.root / 'replacement'
                replacement.write_bytes(b'{}')

                def rotate(descriptor):
                    info = original(descriptor)
                    if replacement.exists():
                        replacement.replace(self.path)
                    return info

                with patch.object(os, 'fstat', rotate), self.assertRaisesRegex(ValueError, 'changed during read'):
                    reader(self.path, 128, 'policy')

    def test_changed_open_key_is_not_returned(self):
        original = os.fstat
        for change in ('size', 'mtime'):
            with self.subTest(change=change):
                self.path.write_bytes(b'first')
                before = self.path.stat()

                def edit(descriptor):
                    info = original(descriptor)
                    if change == 'size':
                        self.path.write_bytes(b'extended')
                    else:
                        self.path.write_bytes(b'other')
                        os.utime(self.path, ns=(before.st_atime_ns, before.st_mtime_ns - 10_000_000_000))
                    return info

                with patch.object(os, 'fstat', edit), self.assertRaisesRegex(ValueError, 'changed during read'):
                    rm.read_key_bytes(self.path)

    def test_checked_json_preserves_exact_byte_limit(self):
        data = b'{"ok":true}\r\n'
        self.path.write_bytes(data)
        self.assertEqual(rm.read_json_bytes(str(self.path), len(data), 'JSON'), data)
        with self.assertRaisesRegex(ValueError, 'exceeds size limit'):
            rm.load_json_object(self.path, len(data) - 1)

    def test_replaced_floor_cannot_relax_policy(self):
        document = {'schema': rm.FLOOR_SCHEMA, 'repo': rm.REPO, 'tag': 'v1.0.0',
                    'issued_utc': ISSUED, 'key_id': 'a' * 16}
        self.path.write_text(json.dumps(dict(document, tag='v2.0.0')), encoding='utf-8')
        replacement = self.root / 'replacement'
        replacement.write_text(json.dumps(document), encoding='utf-8')
        with self.swap_after_inspection(replacement), self.assertRaisesRegex(ValueError, 'freshness floor changed'):
            rm.check_metadata_floor(self.path, document, require_exists=False)

    def test_key_size_boundary_and_empty_input(self):
        for size in (0, rm.MAX_KEY_FILE + 1):
            self.path.write_bytes(b'x' * size)
            with self.subTest(size=size), self.assertRaises(ValueError):
                rm.read_key_bytes(self.path)
        self.path.write_bytes(b'x' * rm.MAX_KEY_FILE)
        self.assertEqual(len(rm.read_key_bytes(self.path)), rm.MAX_KEY_FILE)


class ReleaseMetadataTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.assets = self.root / 'assets'
        self.assets.mkdir()
        for name, data in ASSET_BYTES.items():
            (self.assets / name).write_bytes(data)
        self.key_id, self.keys = write_key_files(self.root / 'keys')
        self.metadata_path = self.root / 'metadata.json'

    def sign(self, *, tag='v0.9.0', issued=ISSUED, expires=EXPIRES, key=None, out=None,
             assets=None, extra=(), expected=0):
        out = Path(out) if out is not None else self.metadata_path
        command = ['sign', '--assets-dir', assets or self.assets, '--tag', tag,
                   '--key', key or self.keys['private_pem'], '--out', out]
        if issued is not None:
            command += ['--issued-utc', issued]
        if expires is not None:
            command += ['--expires-utc', expires]
        command += list(extra)
        result = run_cli(*command)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return out, result

    def verify(self, *, metadata=None, assets=None, key=None, now=NOW, min_tag=None,
               as_json=False, extra=()):
        command = ['verify', '--metadata', metadata or self.metadata_path,
                   '--assets-dir', assets or self.assets,
                   '--public-key', key or self.keys['public_pem']]
        if now is not None:
            command += ['--now', now]
        if min_tag is not None:
            command += ['--min-tag', min_tag]
        if as_json:
            command += ['--json']
        command += list(extra)
        return run_cli(*command)

    def signed_metadata(self, **kwargs):
        out, _ = self.sign(**kwargs)
        return out, json.loads(out.read_text(encoding='utf-8'))

    def write_tampered(self, data, name='tampered.json'):
        path = self.root / name
        path.write_text(json.dumps(data, sort_keys=True, indent=2), encoding='utf-8')
        return path

    def key_entry(self, key_id, keys):
        data = json.loads(keys['public_json'].read_text(encoding='utf-8'))
        return {'key_id': key_id, 'public_key': data['public_key']}

    def write_keyring(self, entries, name='keyring.json'):
        return self.write_tampered({'schema': rm.KEYRING_SCHEMA, 'keys': entries}, name)

    def assert_verify_fails(self, *, contains=None, **kwargs):
        result = self.verify(**kwargs)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        output = result.stdout + result.stderr
        if contains is not None:
            self.assertIn(contains, output)
        return output

    def test_canonical_determinism_and_sign_verify_roundtrip(self):
        first_path, first_result = self.sign(out=self.root / 'first.json')
        second_path, _ = self.sign(out=self.root / 'second.json')
        first_bytes = first_path.read_bytes()
        self.assertEqual(first_bytes, second_path.read_bytes())
        metadata = json.loads(first_bytes)
        self.assertIn('Signed release metadata for v0.9.0', first_result.stdout)
        self.assertEqual(metadata['schema'], 'nrea-release-metadata-v1')
        self.assertEqual(metadata['repo'], 'dolev159/Nrea')
        self.assertEqual(metadata['tag'], 'v0.9.0')
        self.assertEqual(metadata['version'], '0.9.0')
        self.assertEqual(metadata['key_id'], self.key_id)
        self.assertEqual(metadata['issued_utc'], ISSUED)
        self.assertEqual(metadata['expires_utc'], EXPIRES)
        self.assertEqual([item['name'] for item in metadata['assets']], sorted(ASSET_BYTES))
        for item in metadata['assets']:
            data = ASSET_BYTES[item['name']]
            self.assertEqual(item['size'], len(data))
            self.assertEqual(item['sha256'], hashlib.sha256(data).hexdigest())

        expected_payload = {
            'schema': 'nrea-release-metadata-v1',
            'repo': 'dolev159/Nrea',
            'tag': 'v0.9.0',
            'version': '0.9.0',
            'key_id': self.key_id,
            'issued_utc': ISSUED,
            'expires_utc': EXPIRES,
            'assets': metadata['assets'],
        }
        expected_canonical = (
            b'nrea-release-metadata-v1\n'
            + json.dumps(expected_payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
        )
        self.assertEqual(rm.canonical_bytes(metadata), expected_canonical)
        reordered = {key: metadata[key] for key in reversed(list(metadata))}
        self.assertEqual(rm.canonical_bytes(reordered), expected_canonical)

        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        public = load_pem_public_key(self.keys['public_pem'].read_bytes())
        public.verify(bytes.fromhex(metadata['signature']), expected_canonical)

        result = self.verify(metadata=first_path)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Verified v0.9.0 release metadata', result.stdout)
        result = self.verify(metadata=first_path, as_json=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertIs(report['valid'], True)
        self.assertEqual(report['tag'], 'v0.9.0')
        self.assertEqual(report['key_id'], self.key_id)
        self.assertEqual(report['assets'], metadata['assets'])
        self.assertEqual(report['checked_utc'], NOW)

        json_out, _ = self.sign(key=self.keys['private_json'], out=self.root / 'json-key.json')
        self.assertEqual(json_out.read_bytes(), first_bytes)
        result = self.verify(metadata=json_out, key=self.keys['public_json'])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_tag_version_and_min_tag_floor(self):
        self.signed_metadata(tag='v1.2.3')
        metadata = json.loads(self.metadata_path.read_text(encoding='utf-8'))
        self.assertEqual((metadata['tag'], metadata['version']), ('v1.2.3', '1.2.3'))
        for floor in ['v1.2.3', 'v1.2.2', 'v0.99.99']:
            result = self.verify(min_tag=floor)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for floor in ['v1.2.4', 'v1.3.0', 'v2.0.0']:
            self.assert_verify_fails(min_tag=floor, contains='below trusted minimum')
        for floor in ['v1.2', '1.2.3', 'v01.2.3', 'v1.2.3-rc', 'v1.2.3+build', 'v1.2.3 ']:
            self.assert_verify_fails(min_tag=floor, contains='invalid minimum tag')
        for tag in ['v0.9.0-rc', 'v0.9', 'v00.9.0', 'v0.9.0+build', '0.9.0', 'v1.0.0-rc.1']:
            _, result = self.sign(tag=tag, out=self.root / f'bad-{len(tag)}.json', expected=1)
            self.assertIn('invalid release tag', result.stderr)

    def test_tampered_assets_and_metadata_fields_fail_closed(self):
        self.signed_metadata()
        original = json.loads(self.metadata_path.read_text(encoding='utf-8'))
        alpha = self.assets / 'alpha.bin'
        original_alpha = alpha.read_bytes()

        alpha.write_bytes(b'ZZZZ')
        self.assert_verify_fails(contains='sha256 mismatch')
        alpha.write_bytes(original_alpha)

        beta = self.assets / 'beta.bin'
        original_beta = beta.read_bytes()
        beta.write_bytes(original_beta + b'!')
        self.assert_verify_fails(contains='size mismatch')
        beta.write_bytes(original_beta)

        # Same-size platform swap is detected by hash.
        alpha.write_bytes(original_beta)
        beta.write_bytes(original_alpha)
        self.assert_verify_fails(contains='sha256 mismatch')
        alpha.write_bytes(original_alpha)
        beta.write_bytes(original_beta)

        missing = self.assets / 'gamma.sha256'
        original_gamma = missing.read_bytes()
        missing.unlink()
        self.assert_verify_fails(contains='missing asset: gamma.sha256')
        missing.write_bytes(original_gamma)

        extra = self.assets / 'extra.txt'
        extra.write_bytes(b'extra')
        self.assert_verify_fails(contains='extra asset: extra.txt')
        extra.unlink()

        def tampered(change):
            data = json.loads(json.dumps(original))
            change(data)
            return self.write_tampered(data)

        cases = [
            ('sha256', lambda d: d['assets'][0].__setitem__('sha256', '0' * 64), 'signature mismatch'),
            ('size', lambda d: d['assets'][0].__setitem__('size', d['assets'][0]['size'] + 1), 'signature mismatch'),
            ('tag', lambda d: d.__setitem__('tag', 'v0.9.1'), 'version does not match tag'),
            ('version', lambda d: d.__setitem__('version', '0.9.1'), 'version does not match tag'),
            ('relabel', lambda d: d.update(tag='v0.9.1', version='0.9.1'), 'signature mismatch'),
            ('repo', lambda d: d.__setitem__('repo', 'other/repo'), 'unexpected repository'),
            ('schema', lambda d: d.__setitem__('schema', 'nrea-release-metadata-v2'), 'unsupported metadata schema'),
            ('signature', lambda d: d.__setitem__('signature', ('0' if d['signature'][0] != '0' else '1') + d['signature'][1:]), 'signature mismatch'),
        ]
        for label, change, message in cases:
            with self.subTest(case=label):
                path = tampered(change)
                self.assert_verify_fails(metadata=path, contains=message)

    def test_wrong_key_and_key_id_mismatch(self):
        self.signed_metadata()
        other_key_id, other_keys = write_key_files(self.root / 'other-keys', name='other')
        self.assertNotEqual(other_key_id, self.key_id)
        self.assert_verify_fails(key=other_keys['public_pem'], contains='key_id does not match')
        self.assert_verify_fails(key=other_keys['public_json'], contains='key_id does not match')

        data = json.loads(self.metadata_path.read_text(encoding='utf-8'))
        data['key_id'] = other_key_id
        path = self.write_tampered(data, 'wrong-key-id.json')
        self.assert_verify_fails(metadata=path, key=other_keys['public_pem'], contains='signature mismatch')

        data['key_id'] = 'not-hex'
        path = self.write_tampered(data, 'bad-key-id.json')
        self.assert_verify_fails(metadata=path, contains='invalid key_id')

        # Key JSON metadata is validated too.
        public_json = json.loads(self.keys['public_json'].read_text(encoding='utf-8'))
        public_json['key_id'] = '0' * 16
        bad_public = self.write_tampered(public_json, 'bad-public-key.json')
        self.assert_verify_fails(key=bad_public, contains='public key key_id mismatch')

        public_json = json.loads(self.keys['public_json'].read_text(encoding='utf-8'))
        public_json['public_key'] = '0' * 64
        bad_public = self.write_tampered(public_json, 'bad-public-bytes.json')
        self.assert_verify_fails(key=bad_public)

        private_json = json.loads(self.keys['private_json'].read_text(encoding='utf-8'))
        private_json['key_id'] = '0' * 16
        bad_private = self.write_tampered(private_json, 'bad-private-key.json')
        self.sign(key=bad_private, out=self.root / 'bad-sign.json', expected=1)

        private_json = json.loads(self.keys['private_json'].read_text(encoding='utf-8'))
        private_json['public_key'] = '0' * 64
        bad_private = self.write_tampered(private_json, 'bad-private-public.json')
        self.sign(key=bad_private, out=self.root / 'bad-sign-2.json', expected=1)

        # A private PEM is not a public key.
        self.assert_verify_fails(key=self.keys['private_pem'])

    def test_expiry_future_issued_and_clock_window(self):
        self.signed_metadata(issued='2026-12-01T00:00:00Z', expires='2026-12-10T00:00:00Z')
        self.assertEqual(self.verify(now='2026-11-30T23:59:59Z').returncode, 1)
        self.assert_verify_fails(now='2026-11-30T23:59:59Z', contains='not yet valid')
        self.assertEqual(self.verify(now='2026-12-01T00:00:00Z').returncode, 0)
        self.assertEqual(self.verify(now='2026-12-09T23:59:59Z').returncode, 0)
        self.assert_verify_fails(now='2026-12-10T00:00:00Z', contains='expired')
        self.assert_verify_fails(now='2026-12-11T00:00:00Z', contains='expired')

        for expires in ['2026-12-01T00:00:00Z', '2026-11-30T23:59:59Z']:
            _, result = self.sign(expires=expires, out=self.root / f'bad-exp-{len(expires)}.json', expected=1)
            self.assertIn('expires_utc must be later', result.stderr)

        no_expiry = self.root / 'no-expiry.json'
        self.sign(expires=None, out=no_expiry)
        metadata = json.loads(no_expiry.read_text(encoding='utf-8'))
        self.assertNotIn('expires_utc', metadata)
        self.assertEqual(self.verify(metadata=no_expiry, now='2099-01-01T00:00:00Z').returncode, 0)

        default_path = self.root / 'default-issued.json'
        self.sign(issued=None, out=default_path)
        default = json.loads(default_path.read_text(encoding='utf-8'))
        self.assertRegex(default['issued_utc'], r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')
        self.assertEqual(self.verify(metadata=default_path, now=default['issued_utc']).returncode, 0)

        for bad_time in ['2026-12-01 00:00:00Z', '2026-13-01T00:00:00Z', '2026-02-30T00:00:00Z',
                         '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00z', '2026-12-01T00:00:00']:
            with self.subTest(bad_time=bad_time):
                self.sign(issued=bad_time, out=self.root / 'bad-issued.json', expected=1)
                self.assert_verify_fails(now=bad_time, contains='invalid now')

        data = json.loads(self.metadata_path.read_text(encoding='utf-8'))
        data['issued_utc'] = 'not-a-time'
        path = self.write_tampered(data, 'bad-issued-meta.json')
        self.assert_verify_fails(metadata=path, contains='invalid issued_utc')

    def test_malformed_duplicate_bom_and_oversized_json(self):
        self.signed_metadata()
        raw = self.metadata_path.read_bytes()
        metadata = json.loads(raw)
        bad_payloads = {
            'duplicate-top': raw.replace(b'{', b'{"schema":"nrea-release-metadata-v1",', 1),
            'duplicate-nested': raw.replace(b'"size":', b'"size":1,"size":', 1),
            'bom-utf8': b'\xef\xbb\xbf' + raw,
            'bom-utf16': b'\xff\xfe' + raw,
            'trailing-object': raw + b'{}',
            'trailing-text': raw + b'\nnot json',
            'invalid-utf8': b'{"schema":"\xff"}',
            'non-finite': b'{"schema":NaN}',
            'top-level-array': b'[]',
            'empty': b'',
            'truncated': raw[:-10],
        }
        for label, payload in bad_payloads.items():
            with self.subTest(case=label):
                path = self.root / f'malformed-{label}.json'
                path.write_bytes(payload)
                output = self.assert_verify_fails(metadata=path)
                if label.startswith('duplicate'):
                    self.assertIn('duplicate', output)
                if label.startswith('bom'):
                    self.assertIn('BOM', output)

        oversized = self.root / 'oversized.json'
        oversized.write_bytes(b' ' * (rm.MAX_METADATA + 1))
        self.assert_verify_fails(metadata=oversized, contains='exceeds size limit')

        def mutated(change):
            data = json.loads(json.dumps(metadata))
            change(data)
            return data

        structure_cases = [
            ('unknown-field', lambda d: d.__setitem__('extra', True), 'unexpected metadata field'),
            ('missing-field', lambda d: d.pop('key_id'), 'missing metadata field'),
            ('duplicate-assets', lambda d: d['assets'].insert(1, dict(d['assets'][0])), 'sorted by name'),
            ('unsorted-assets', lambda d: d['assets'].reverse(), 'sorted by name'),
            ('empty-assets', lambda d: d.__setitem__('assets', []), 'assets must be a list'),
            ('too-many-assets', lambda d: d.__setitem__('assets', [dict(d['assets'][0])] * (rm.MAX_ASSETS + 1)), 'assets must be a list'),
            ('asset-extra-field', lambda d: d['assets'][0].__setitem__('mode', 'x'), 'exactly name, size and sha256'),
            ('size-bool', lambda d: d['assets'][0].__setitem__('size', True), 'invalid asset size'),
            ('size-float', lambda d: d['assets'][0].__setitem__('size', 4.0), 'invalid asset size'),
            ('size-zero', lambda d: d['assets'][0].__setitem__('size', 0), 'invalid asset size'),
            ('size-negative', lambda d: d['assets'][0].__setitem__('size', -1), 'invalid asset size'),
            ('size-too-large', lambda d: d['assets'][0].__setitem__('size', rm.MAX_ASSET + 1), 'invalid asset size'),
            ('sha-uppercase', lambda d: d['assets'][0].__setitem__('sha256', d['assets'][0]['sha256'].upper()), 'invalid asset sha256'),
            ('sha-short', lambda d: d['assets'][0].__setitem__('sha256', '0' * 63), 'invalid asset sha256'),
            ('signature-uppercase', lambda d: d.__setitem__('signature', d['signature'].upper()), 'invalid Ed25519 signature encoding'),
            ('signature-short', lambda d: d.__setitem__('signature', d['signature'][:-2]), 'invalid Ed25519 signature encoding'),
            ('signature-bad-hex', lambda d: d.__setitem__('signature', 'g' * 128), 'invalid Ed25519 signature encoding'),
            ('assets-not-list', lambda d: d.__setitem__('assets', 'x'), 'assets must be a list'),
        ]
        for label, change, message in structure_cases:
            with self.subTest(case=label):
                data = mutated(change)
                if label == 'signature-uppercase':
                    message = 'invalid Ed25519 signature encoding'
                path = self.write_tampered(data, f'structure-{label}.json')
                self.assert_verify_fails(metadata=path, contains=message)

        # JSON mode reports failures as a machine-readable object.
        result = self.verify(metadata=self.root / 'malformed-bom-utf8.json', as_json=True)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertIs(report['valid'], False)
        self.assertIn('BOM', report['error'])

    def test_asset_name_hygiene_and_directory_entries(self):
        for name in ['a', 'nrea-linux-x86_64', 'nrea-windows-x86_64.exe.sha256', 'A_b-c.1', 'x' * 255]:
            self.assertEqual(rm.validate_asset_name(name), name)
        for name in ['', '.', '..', '../escape', '/abs', 'a/b', 'a\\b', 'C:evil', '.hidden',
                     'CON', 'con.txt', 'PRN', 'AUX.log', 'NUL', 'COM1', 'com9.sha256', 'LPT1',
                     'trailing.', 'trailing ', 'space name', 'bad\x00name', 'bad\nname', 'x' * 256, 'ümlaut']:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    rm.validate_asset_name(name)

        subdirectory = self.assets / 'nested'
        subdirectory.mkdir()
        _, result = self.sign(out=self.root / 'with-dir.json', expected=1)
        self.assertIn('unsafe asset entry', result.stderr)
        subdirectory.rmdir()

        empty_file = self.assets / 'empty.bin'
        empty_file.write_bytes(b'')
        _, result = self.sign(out=self.root / 'with-empty.json', expected=1)
        self.assertIn('invalid asset size', result.stderr)
        empty_file.unlink()

        empty_dir = self.root / 'empty-assets'
        empty_dir.mkdir()
        _, result = self.sign(assets=empty_dir, out=self.root / 'empty.json', expected=1)
        self.assertIn('contains no assets', result.stderr)

        file_not_dir = self.root / 'not-a-dir'
        file_not_dir.write_bytes(b'x')
        _, result = self.sign(assets=file_not_dir, out=self.root / 'not-dir.json', expected=1)
        self.assertIn('expected a real assets directory', result.stderr)

        try:
            link = self.assets / 'link.bin'
            os.symlink(self.assets / 'alpha.bin', link)
        except (OSError, NotImplementedError):
            pass
        else:
            try:
                _, result = self.sign(out=self.root / 'with-link.json', expected=1)
                self.assertIn('unsafe asset entry', result.stderr)
            finally:
                link.unlink()

        # The generated document contains no local absolute path.
        out, _ = self.sign(out=self.root / 'clean.json')
        text = out.read_text(encoding='utf-8')
        self.assertNotIn(str(self.root), text)
        self.assertNotIn(str(self.root).replace('\\', '\\\\'), text)

    def test_cli_exit_codes_output_hygiene_and_keygen(self):
        self.signed_metadata()
        self.assertEqual(self.verify().returncode, 0)

        missing_arg = run_cli('verify', '--metadata', self.metadata_path)
        self.assertEqual(missing_arg.returncode, 2)
        missing_out = run_cli('sign', '--assets-dir', self.assets, '--tag', 'v0.9.0',
                              '--key', self.keys['private_pem'])
        self.assertEqual(missing_out.returncode, 2)
        unknown = run_cli('unknown-command')
        self.assertEqual(unknown.returncode, 2)

        existing = self.root / 'existing.json'
        existing.write_bytes(b'keep me')
        _, result = self.sign(out=existing, expected=1)
        self.assertIn('refusing to overwrite', result.stderr)
        self.assertEqual(existing.read_bytes(), b'keep me')

        inside = self.assets / 'metadata.json'
        _, result = self.sign(out=inside, expected=1)
        self.assertIn('outside the assets directory', result.stderr)
        self.assertFalse(inside.exists())

        key_inside = self.assets / 'private-copy.pem'
        key_inside.write_bytes(self.keys['private_pem'].read_bytes())
        _, result = self.sign(key=key_inside, out=self.root / 'key-inside.json', expected=1)
        self.assertIn('private key must be outside', result.stderr)
        key_inside.unlink()

        oversized_key = self.root / 'oversized-key.pem'
        oversized_key.write_bytes(b'x' * (rm.MAX_KEY_FILE + 1))
        _, result = self.sign(key=oversized_key, out=self.root / 'oversized-key.json', expected=1)
        self.assertIn('key file exceeds size limit', result.stderr)
        self.assert_verify_fails(key=oversized_key, contains='key file exceeds size limit')

        self.assert_verify_fails(metadata=self.root / 'missing.json')
        self.assert_verify_fails(key=self.root / 'missing-key.pem')

        # Keygen writes a fresh synthetic key pair and refuses to clobber.
        key_dir = self.root / 'generated-keys'
        result = run_cli('keygen', '--out-dir', key_dir)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        summary = json.loads(result.stdout)
        self.assertRegex(summary['key_id'], r'^[0-9a-f]{16}$')
        self.assertEqual(summary['files'], ['private.json', 'private.pem', 'public.json', 'public.pem'])
        for name in summary['files']:
            self.assertTrue((key_dir / name).is_file())
        self.assertEqual(rm.load_public_key(key_dir / 'public.pem')[1], summary['key_id'])
        self.assertEqual(rm.load_public_key(key_dir / 'public.json')[1], summary['key_id'])
        generated = self.root / 'generated-metadata.json'
        self.sign(key=key_dir / 'private.pem', out=generated, expected=0)
        self.assertEqual(self.verify(metadata=generated, key=key_dir / 'public.pem').returncode, 0)

        result = run_cli('keygen', '--out-dir', key_dir)
        self.assertEqual(result.returncode, 1)
        self.assertIn('output directory must be empty', result.stderr)
        file_target = self.root / 'not-a-key-dir'
        file_target.write_bytes(b'x')
        result = run_cli('keygen', '--out-dir', file_target)
        self.assertEqual(result.returncode, 1)

        # Verification hashes assets but never executes them.
        marker = self.root / 'executed-marker'
        script_asset = self.assets / 'run.sh'
        script_asset.write_text(f'#!/bin/sh\ntouch "{marker}"\n', encoding='utf-8')
        try:
            execution_metadata = self.root / 'execution.json'
            self.sign(out=execution_metadata)
            result = self.verify(metadata=execution_metadata)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse(marker.exists())
        finally:
            script_asset.unlink()

    @unittest.skipUnless(importlib.util.find_spec('jsonschema'), 'jsonschema package required')
    def test_schema_validation(self):
        import jsonschema

        schema = json.loads(SCHEMA_PATH.read_text(encoding='utf-8'))
        jsonschema.Draft202012Validator.check_schema(schema)
        validator = jsonschema.Draft202012Validator(schema)
        self.assertEqual(schema['properties']['assets']['maxItems'], rm.MAX_ASSETS)
        self.assertEqual(schema['properties']['assets']['items']['properties']['size']['maximum'], rm.MAX_ASSET)

        with_expiry = self.root / 'schema-with-expiry.json'
        self.sign(out=with_expiry)
        metadata = json.loads(with_expiry.read_text(encoding='utf-8'))
        self.assertTrue(validator.is_valid(metadata))

        without_expiry = self.root / 'schema-without-expiry.json'
        self.sign(expires=None, out=without_expiry)
        self.assertTrue(validator.is_valid(json.loads(without_expiry.read_text(encoding='utf-8'))))

        def bad(change):
            data = json.loads(json.dumps(metadata))
            change(data)
            return data

        negative = [
            ('extra-field', lambda d: d.__setitem__('extra', True)),
            ('wrong-repo', lambda d: d.__setitem__('repo', 'other/repo')),
            ('bad-tag', lambda d: d.__setitem__('tag', 'v0.09.0')),
            ('bad-version', lambda d: d.__setitem__('version', '0.9')),
            ('short-key-id', lambda d: d.__setitem__('key_id', '0' * 15)),
            ('bad-issued', lambda d: d.__setitem__('issued_utc', '2026-12-01 00:00:00Z')),
            ('bad-expires', lambda d: d.__setitem__('expires_utc', 'soon')),
            ('uppercase-sha', lambda d: d['assets'][0].__setitem__('sha256', 'A' * 64)),
            ('zero-size', lambda d: d['assets'][0].__setitem__('size', 0)),
            ('huge-size', lambda d: d['assets'][0].__setitem__('size', rm.MAX_ASSET + 1)),
            ('reserved-name', lambda d: d['assets'][0].__setitem__('name', 'CON')),
            ('path-name', lambda d: d['assets'][0].__setitem__('name', '../escape')),
            ('trailing-dot', lambda d: d['assets'][0].__setitem__('name', 'name.')),
            ('asset-extra', lambda d: d['assets'][0].__setitem__('mode', 'x')),
            ('bad-signature', lambda d: d.__setitem__('signature', 'A' * 128)),
            ('short-signature', lambda d: d.__setitem__('signature', '0' * 127)),
            ('missing-key-id', lambda d: d.pop('key_id')),
            ('empty-assets', lambda d: d.__setitem__('assets', [])),
        ]
        for label, change in negative:
            with self.subTest(case=label):
                self.assertFalse(validator.is_valid(bad(change)), label)


class RevocationListTests(ReleaseMetadataTests):
    def write_list(self, data, name='revocations.json'):
        path = self.root / name
        path.write_text(json.dumps(data, sort_keys=True), encoding='utf-8')
        return path

    def test_revoked_key_id_and_tag_fail_closed(self):
        self.sign()
        by_key = self.write_list({'schema': rm.REVOCATION_SCHEMA, 'revoked_key_ids': [self.key_id]})
        with self.assertRaisesRegex(ValueError, 'key_id is revoked'):
            rm.verify_metadata_file(self.metadata_path, self.assets, self.keys['public_pem'], NOW, None, by_key)
        by_tag = self.write_list({'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': ['v0.9.0']})
        with self.assertRaisesRegex(ValueError, 'tag is revoked'):
            rm.verify_metadata_file(self.metadata_path, self.assets, self.keys['public_pem'], NOW, None, by_tag)
        clean = self.write_list({'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': ['v1.0.0']})
        data = rm.verify_metadata_file(self.metadata_path, self.assets, self.keys['public_pem'], NOW, None, clean)
        self.assertEqual(data['tag'], 'v0.9.0')

    def test_malformed_or_unknown_revocation_list_fails_closed(self):
        self.sign()
        for bad in [
            {'schema': 'wrong'},
            {'schema': rm.REVOCATION_SCHEMA, 'extra': []},
            {'schema': rm.REVOCATION_SCHEMA, 'revoked_key_ids': ['XYZ']},
            {'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': ['0.9.0']},
            {'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': ['v0.9.0', 'v0.9.0']},
            {'schema': rm.REVOCATION_SCHEMA, 'revoked_key_ids': 'not-array'},
        ]:
            path = self.write_list(bad)
            with self.assertRaises(ValueError):
                rm.verify_metadata_file(self.metadata_path, self.assets, self.keys['public_pem'], NOW, None, path)

    def test_policy_options_require_their_inputs(self):
        self.sign()
        floor = self.root / 'not-created.json'
        for options, message in [
            (['--update-floor'], '--update-floor requires --floor-file'),
            (['--revocation-public-key', self.keys['public_pem'], '--floor-file', floor, '--update-floor'],
             'revocation public key requires a revocation list'),
        ]:
            with self.subTest(message=message):
                result = self.verify(extra=options, as_json=True)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertEqual(json.loads(result.stdout), {'valid': False, 'error': message})
                self.assertEqual(result.stderr, '')
                self.assertFalse(floor.exists())
        with self.assertRaisesRegex(ValueError, 'requires a revocation list'):
            rm.verify_metadata_file(self.metadata_path, self.assets, self.keys['public_pem'], NOW,
                                    revocation_public_key=self.keys['public_pem'])

    def test_report_uses_one_revocation_read_and_distinct_authority(self):
        self.sign()
        authority_id, authority = write_key_files(self.root / 'policy authority')
        signed = self.signed_revocations(key=authority['private_pem'])
        unsigned = self.write_list({'schema': rm.REVOCATION_SCHEMA})
        ring = self.write_keyring([self.key_entry(authority_id, authority)])
        for document, key, keyring in [(unsigned, None, None), (signed, authority['public_pem'], None),
                                       (signed, None, ring)]:
            with self.subTest(document=document.name):
                args = ['verify', '--metadata', self.metadata_path, '--assets-dir', self.assets,
                        '--public-key', self.keys['public_pem'], '--now', NOW, '--json',
                        '--revocation-list', document]
                if key is not None:
                    args.extend(['--revocation-public-key', key])
                if keyring is not None:
                    args.extend(['--revocation-keyring', keyring])
                output = io.StringIO()
                with patch.object(rm, 'load_revocation_list', wraps=rm.load_revocation_list) as load:
                    with redirect_stdout(output):
                        self.assertEqual(rm.main(list(map(str, args))), 0)
                    load.assert_called_once_with(document, key, NOW, keyring_path=keyring)
                report = json.loads(output.getvalue())
                self.assertIs(report['revocation_checked'], True)
                self.assertIs(report['revocation_signed'], document == signed)
                self.assertEqual(report['checked_utc'], NOW)

    def test_cli_revocation_list(self):
        self.sign()
        revoked = self.write_list({'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': ['v0.9.0']})
        result = run_cli('verify', '--metadata', self.metadata_path, '--assets-dir', self.assets,
                         '--public-key', self.keys['public_pem'], '--now', NOW,
                         '--revocation-list', revoked, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)['valid'])

    def signed_revocations(self, key_ids=None, tags=None, issued=ISSUED, expires=EXPIRES,
                           name='signed-revocations.json', key=None):
        private_key = rm.load_private_key(key or self.keys['private_pem'])
        data = rm.build_signed_revocation_list(key_ids or [], tags or [], private_key, issued, expires)
        return self.write_list(data, name)

    def test_signed_revocation_roundtrip_freshness_and_tamper(self):
        self.sign()
        revoked = self.signed_revocations(tags=['v0.9.0'])
        with self.assertRaisesRegex(ValueError, 'tag is revoked'):
            rm.verify_metadata_file(self.metadata_path, self.assets, self.keys['public_pem'], NOW, None,
                                    revoked, self.keys['public_pem'])
        clean = self.signed_revocations(tags=['v1.0.0'], name='clean-signed.json')
        data = rm.verify_metadata_file(self.metadata_path, self.assets, self.keys['public_pem'], NOW, None,
                                       clean, self.keys['public_pem'])
        self.assertEqual(data['tag'], 'v0.9.0')
        loaded = rm.load_revocation_list(clean, self.keys['public_pem'], NOW)
        self.assertIs(loaded['signed'], True)
        self.assertEqual(loaded['key_id'], self.key_id)

        result = run_cli('verify', '--metadata', self.metadata_path, '--assets-dir', self.assets,
                         '--public-key', self.keys['public_pem'], '--now', NOW,
                         '--revocation-list', clean, '--revocation-public-key', self.keys['public_pem'], '--json')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertIs(report['revocation_signed'], True)
        self.assertIs(report['revocation_checked'], True)

        other_key_id, other_keys = write_key_files(self.root / 'other-keys')
        with self.assertRaisesRegex(ValueError, 'key_id does not match'):
            rm.load_revocation_list(clean, other_keys['public_pem'], NOW)
        with self.assertRaisesRegex(ValueError, 'requires a trusted revocation public key'):
            rm.load_revocation_list(clean, None, NOW)
        v1 = self.write_list({'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': ['v0.9.0']}, 'v1.json')
        with self.assertRaisesRegex(ValueError, 'unsigned revocation list v1'):
            rm.load_revocation_list(v1, self.keys['public_pem'], NOW)

        expired = self.signed_revocations(issued=ISSUED, expires='2026-12-10T00:00:00Z', name='expired.json')
        with self.assertRaisesRegex(ValueError, 'revocation list has expired'):
            rm.load_revocation_list(expired, self.keys['public_pem'], NOW)
        future = self.signed_revocations(issued='2027-01-01T00:00:00Z', expires='2027-02-01T00:00:00Z', name='future.json')
        with self.assertRaisesRegex(ValueError, 'not yet valid'):
            rm.load_revocation_list(future, self.keys['public_pem'], NOW)

        tampered = json.loads(clean.read_text(encoding='utf-8'))
        tampered['signature'] = ('0' if tampered['signature'][0] != '0' else '1') + tampered['signature'][1:]
        tampered_path = self.write_list(tampered, 'tampered-signed.json')
        with self.assertRaisesRegex(ValueError, 'signature mismatch'):
            rm.load_revocation_list(tampered_path, self.keys['public_pem'], NOW)

        unsorted = json.loads(clean.read_text(encoding='utf-8'))
        unsorted['revoked_tags'] = ['v1.0.0', 'v0.9.0']
        unsorted_path = self.write_list(unsorted, 'unsorted-signed.json')
        with self.assertRaisesRegex(ValueError, 'sorted ascending'):
            rm.load_revocation_list(unsorted_path, self.keys['public_pem'], NOW)

    def test_sign_revocations_cli(self):
        v1 = self.write_list({'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': ['v0.9.0']}, 'input-v1.json')
        signed = self.root / 'signed-cli.json'
        result = run_cli('sign-revocations', '--revocations', v1, '--key', self.keys['private_pem'],
                         '--issued-utc', ISSUED, '--expires-utc', EXPIRES, '--out', signed)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(signed.read_text(encoding='utf-8'))
        self.assertEqual(data['schema'], rm.REVOCATION_SCHEMA_V2)
        self.assertEqual(data['key_id'], self.key_id)
        self.assertEqual(data['revoked_tags'], ['v0.9.0'])
        result = run_cli('sign-revocations', '--revocations', v1, '--key', self.keys['private_pem'],
                         '--issued-utc', ISSUED, '--out', signed)
        self.assertEqual(result.returncode, 1)
        self.assertIn('refusing to overwrite', result.stderr)
        result = run_cli('sign-revocations', '--revocations', signed, '--key', self.keys['private_pem'],
                         '--issued-utc', ISSUED, '--out', self.root / 'from-v2.json')
        self.assertEqual(result.returncode, 1)
        self.assertIn('input must be an nrea-revocation-list-v1', result.stderr)

        self.sign()
        result = run_cli('verify', '--metadata', self.metadata_path, '--assets-dir', self.assets,
                         '--public-key', self.keys['public_pem'], '--now', NOW,
                         '--revocation-list', signed, '--revocation-public-key', self.keys['public_pem'], '--json')
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)['valid'])

    def test_validity_limit_checks_full_signed_interval_before_floor_write(self):
        floor = self.root / 'floor.json'
        options = ['--max-validity-days', '31', '--floor-file', floor, '--update-floor']
        for expires, reason in [(None, 'requires signed metadata with expires_utc'),
                                ('2027-01-01T00:00:01Z', 'lifetime exceeds')]:
            with self.subTest(expires=expires):
                document, _ = self.sign(expires=expires, out=self.root / f'{reason}.json')
                result = self.verify(metadata=document, as_json=True, extra=options)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                report = json.loads(result.stdout)
                self.assertIs(report['valid'], False)
                self.assertIn(reason, report['error'])
                self.assertFalse(floor.exists())
        self.sign()
        accepted = self.verify(as_json=True, extra=options)
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
        self.assertEqual(json.loads(accepted.stdout)['max_validity_days'], 31)
        original = floor.read_bytes()
        self.assert_verify_fails(now=EXPIRES, extra=options, contains='expired')
        self.assertEqual(floor.read_bytes(), original)
        self.assertNotIn('max_validity_days', json.loads(self.verify(as_json=True).stdout))

    def test_validity_limit_rejects_invalid_cli_values(self):
        for value in ('0', '-1', '1.5', '01', '1_0', '9' * 100):
            with self.subTest(value=value):
                result = self.verify(extra=['--max-validity-days', value])
                self.assertEqual(result.returncode, 2)
                self.assertIn('positive whole number', result.stderr)

    def test_require_tag_exact_match(self):
        self.sign(tag='v1.2.3')
        result = self.verify(extra=('--require-tag', 'v1.2.3'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = self.verify(extra=('--require-tag', 'v1.2.4'))
        self.assertEqual(result.returncode, 1)
        self.assertIn('does not match the required release tag', result.stdout + result.stderr)
        result = self.verify(extra=('--require-tag', '1.2.3'))
        self.assertEqual(result.returncode, 1)
        self.assertIn('invalid required tag', result.stdout + result.stderr)

    @unittest.skipUnless(importlib.util.find_spec('jsonschema'), 'jsonschema not installed')
    def test_schema_runner_validates_both_release_names_and_counts_failures(self):
        def validate(*paths):
            return subprocess.run(
                [sys.executable, str(SCRIPT.with_name('validate-schemas.py')), *map(str, paths)],
                capture_output=True, text=True, encoding='utf-8', timeout=30,
            )

        published, document = self.signed_metadata(out=self.root / 'nrea-release-metadata.json')
        local, _ = self.sign(out=self.root / 'release-metadata.json', expires=None)
        result = validate(published, local)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('checked=2 failed=0', result.stdout)

        invalid = [self.root / 'absent' / published.name]
        for label, raw in [
            ('syntax', b'{'),
            ('duplicate', b'{"repo":"duplicate",' + published.read_bytes()[1:]),
            ('schema', json.dumps(dict(document, extra='untrusted-marker')).encode()),
            ('contract', json.dumps(dict(document, version='9.9.9')).encode()),
            ('limit', b' ' * (rm.MAX_METADATA + 1)),
        ]:
            folder = self.root / label
            folder.mkdir()
            path = folder / local.name
            path.write_bytes(raw)
            invalid.append(path)
        result = validate(published, *invalid)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f'checked=1 failed={len(invalid)}', result.stdout)
        for path in invalid:
            self.assertIn(f'FAIL {path}: invalid release metadata', result.stdout)
        self.assertNotIn('untrusted-marker', result.stdout + result.stderr)
        self.assertEqual(result.stderr, '')

    def test_freshness_floor_roundtrip_and_rollback(self):
        self.sign(tag='v1.2.3', issued=ISSUED, expires=EXPIRES)
        floor = self.root / 'floor.json'
        result = self.verify(extra=('--floor-file', floor))
        self.assertEqual(result.returncode, 1)
        self.assertIn('freshness floor file is missing', result.stdout + result.stderr)
        result = self.verify(as_json=True, extra=('--floor-file', floor, '--update-floor'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertIs(report['floor_checked'], True)
        self.assertIs(report['floor_updated'], True)
        saved = json.loads(floor.read_text(encoding='utf-8'))
        self.assertEqual(saved, {'schema': rm.FLOOR_SCHEMA, 'repo': rm.REPO, 'tag': 'v1.2.3',
                                 'issued_utc': ISSUED, 'key_id': self.key_id})
        self.assertEqual(self.verify(extra=('--floor-file', floor)).returncode, 0)

        older_tag = self.root / 'older-tag.json'
        self.sign(tag='v1.2.2', issued=ISSUED, expires=EXPIRES, out=older_tag)
        result = self.verify(metadata=older_tag, extra=('--floor-file', floor))
        self.assertEqual(result.returncode, 1)
        self.assertIn('below the persisted freshness floor', result.stdout + result.stderr)

        older_issued = self.root / 'older-issued.json'
        self.sign(tag='v1.2.3', issued='2026-11-01T00:00:00Z', expires=EXPIRES, out=older_issued)
        result = self.verify(metadata=older_issued, extra=('--floor-file', floor))
        self.assertEqual(result.returncode, 1)
        self.assertIn('older than the persisted freshness floor', result.stdout + result.stderr)

        newer = self.root / 'newer.json'
        self.sign(tag='v1.3.0', issued='2026-12-10T00:00:00Z', expires=EXPIRES, out=newer)
        result = self.verify(metadata=newer, extra=('--floor-file', floor, '--update-floor'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        saved = json.loads(floor.read_text(encoding='utf-8'))
        self.assertEqual(saved['tag'], 'v1.3.0')
        self.assertEqual(saved['issued_utc'], '2026-12-10T00:00:00Z')
        result = self.verify(metadata=self.metadata_path, extra=('--floor-file', floor))
        self.assertEqual(result.returncode, 1)
        self.assertIn('below the persisted freshness floor', result.stdout + result.stderr)

        malformed = self.root / 'bad-floor.json'
        malformed.write_text(json.dumps({'schema': rm.FLOOR_SCHEMA, 'extra': True}), encoding='utf-8')
        result = self.verify(metadata=newer, extra=('--floor-file', malformed))
        self.assertEqual(result.returncode, 1)
        self.assertIn('freshness floor', result.stdout + result.stderr)


    def test_incomplete_security_options_fail_closed(self):
        self.sign()
        result = self.verify(extra=('--revocation-public-key', self.keys['public_pem']))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('revocation public key requires a revocation list', result.stdout + result.stderr)
        result = self.verify(extra=('--revocation-keyring', self.keys['public_json']))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('revocation keyring requires a revocation list', result.stdout + result.stderr)
        result = self.verify(as_json=True, extra=('--revocation-public-key', self.keys['public_pem']))
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)['valid'])
        result = self.verify(extra=('--update-floor',))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('--update-floor requires --floor-file', result.stdout + result.stderr)
        result = self.verify(as_json=True, extra=('--update-floor',))
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)['valid'])
        with self.assertRaisesRegex(ValueError, 'revocation public key requires a revocation list'):
            rm.verify_metadata_file(
                self.metadata_path, self.assets, self.keys['public_pem'], NOW, None, None, self.keys['public_pem']
            )


    def test_keyring_rotation_and_trust_fail_closed(self):
        key2_id, keys2 = write_key_files(self.root / 'keys2', name='second')
        rotated = self.root / 'rotated.json'
        self.sign(key=keys2['private_pem'], out=rotated)
        entries = sorted([self.key_entry(self.key_id, self.keys), self.key_entry(key2_id, keys2)],
                         key=lambda item: item['key_id'])
        ring = self.write_keyring(entries)
        data = rm.verify_metadata_file(rotated, self.assets, None, NOW, keyring_path=ring)
        self.assertEqual(data['key_id'], key2_id)
        result = run_cli('verify', '--metadata', rotated, '--assets-dir', self.assets,
                         '--keyring', ring, '--now', NOW, '--json')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertIs(report['valid'], True)
        self.assertEqual(report['key_id'], key2_id)

        old_ring = self.write_keyring([self.key_entry(self.key_id, self.keys)], 'old-keyring.json')
        with self.assertRaisesRegex(ValueError, 'not trusted by the keyring'):
            rm.verify_metadata_file(rotated, self.assets, None, NOW, keyring_path=old_ring)
        result = run_cli('verify', '--metadata', rotated, '--assets-dir', self.assets,
                         '--keyring', old_ring, '--now', NOW, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)['valid'])

        with self.assertRaisesRegex(ValueError, 'not both'):
            rm.verify_metadata_file(rotated, self.assets, self.keys['public_pem'], NOW, keyring_path=ring)
        with self.assertRaisesRegex(ValueError, 'public key or keyring is required'):
            rm.verify_metadata_file(rotated, self.assets, None, NOW)
        result = run_cli('verify', '--metadata', rotated, '--assets-dir', self.assets,
                         '--now', NOW, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)['valid'])

        revoked = self.root / 'revoked-key2.json'
        revoked.write_text(json.dumps({'schema': rm.REVOCATION_SCHEMA, 'revoked_key_ids': [key2_id]}),
                           encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'key_id is revoked'):
            rm.verify_metadata_file(rotated, self.assets, None, now=NOW,
                                    revocation_list=revoked, keyring_path=ring)

    def test_floor_writer_rechecks_under_lock(self):
        floor = self.root / 'floor.json'
        _, older = self.signed_metadata(tag='v1.0.0')
        newer_path, _ = self.sign(tag='v2.0.0', out=self.root / 'newer.json')
        original = os.replace
        competing = []

        def interleave(source, destination):
            competing.append(self.verify(metadata=newer_path, extra=('--floor-file', floor, '--update-floor')))
            original(source, destination)

        with unittest.mock.patch.object(os, 'replace', side_effect=interleave):
            rm.record_metadata_floor(floor, older)
        self.assertEqual(len(competing), 1)
        self.assertEqual(competing[0].returncode, 1)
        self.assertIn('writer lock', competing[0].stderr)
        retry = self.verify(metadata=newer_path, extra=('--floor-file', floor, '--update-floor'))
        self.assertEqual(retry.returncode, 0, retry.stderr)
        with self.assertRaisesRegex(ValueError, 'below the persisted'):
            rm.record_metadata_floor(floor, older)
        self.assertEqual(json.loads(floor.read_bytes())['tag'], 'v2.0.0')
        self.assertFalse(list(self.root.glob('.floor.json.*')))

    def test_floor_writer_preserves_lock_and_recovers_after_io_error(self):
        floor = self.root / 'floor.json'
        lock = self.root / '.floor.json.update-lock'
        _, data = self.signed_metadata()
        lock.mkdir()
        with self.assertRaisesRegex(ValueError, 'writer lock'):
            rm.record_metadata_floor(floor, data)
        self.assertFalse(floor.exists())
        lock.rmdir()
        with unittest.mock.patch.object(os, 'replace', side_effect=OSError('write failed')):
            with self.assertRaisesRegex(OSError, 'write failed'):
                rm.record_metadata_floor(floor, data)
        self.assertFalse(list(self.root.glob('.floor.json.*')))
        self.assertFalse(floor.exists())
        rm.record_metadata_floor(floor, data)
        self.assertEqual(rm.check_metadata_floor(floor, data)['tag'], data['tag'])

    def test_malformed_keyring_fails_closed(self):
        key2_id, keys2 = write_key_files(self.root / 'keys2', name='second')
        entries = sorted([self.key_entry(self.key_id, self.keys), self.key_entry(key2_id, keys2)],
                         key=lambda item: item['key_id'])
        cases = [
            ('extra', {'schema': rm.KEYRING_SCHEMA, 'keys': entries, 'extra': True}, 'exactly schema and keys'),
            ('schema', {'schema': 'other', 'keys': entries}, 'unsupported keyring schema'),
            ('empty', {'schema': rm.KEYRING_SCHEMA, 'keys': []}, 'non-empty array'),
            ('not-array', {'schema': rm.KEYRING_SCHEMA, 'keys': {}}, 'non-empty array'),
            ('entry-extra', {'schema': rm.KEYRING_SCHEMA, 'keys': [{**entries[0], 'x': 1}]}, 'exactly key_id and public_key'),
            ('unsorted', {'schema': rm.KEYRING_SCHEMA, 'keys': list(reversed(entries))}, 'strictly sorted'),
            ('duplicate', {'schema': rm.KEYRING_SCHEMA, 'keys': [entries[0], entries[0]]}, 'strictly sorted'),
            ('bad-key-id', {'schema': rm.KEYRING_SCHEMA, 'keys': [{**entries[0], 'key_id': '0' * 16}]}, 'key_id mismatch'),
            ('bad-encoding', {'schema': rm.KEYRING_SCHEMA, 'keys': [{**entries[0], 'public_key': 'A' * 64}]}, 'invalid keyring public_key encoding'),
            ('too-many', {'schema': rm.KEYRING_SCHEMA, 'keys': entries * 17}, 'too many keys'),
        ]
        for name, payload, pattern in cases:
            with self.subTest(case=name):
                path = self.write_tampered(payload, f'bad-keyring-{name}.json')
                with self.assertRaisesRegex(ValueError, pattern):
                    rm.load_keyring(path)

    def test_unknown_fields_do_not_enter_diagnostics(self):
        marker = 'untrusted-field\nsecond-line' + 'x' * 2048
        self.metadata_path.write_text(json.dumps({marker: 0}), encoding='utf-8')
        for structured in (False, True):
            result = self.verify(as_json=structured)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn('untrusted-field', result.stderr + result.stdout)
            if structured:
                self.assertFalse(json.loads(result.stdout)['valid'])
            else:
                self.assertEqual(len(result.stderr.splitlines()), 1)
        for schema in (rm.REVOCATION_SCHEMA, rm.REVOCATION_SCHEMA_V2):
            path = self.write_list({'schema': schema, marker: True})
            with self.assertRaisesRegex(ValueError, 'unknown field') as caught:
                rm.load_revocation_list(path)
            self.assertNotIn('untrusted-field', str(caught.exception))
        source = self.write_list({'schema': rm.REVOCATION_SCHEMA, marker: True})
        output = self.root / 'rejected.json'
        result = run_cli('sign-revocations', '--revocations', source, '--key', self.keys['private_pem'],
                         '--out', output)
        self.assertEqual(result.returncode, 1)
        self.assertIn('unknown field', result.stderr)
        self.assertNotIn('untrusted-field', result.stderr + result.stdout)
        self.assertFalse(output.exists())

    @unittest.skipUnless(importlib.util.find_spec('jsonschema'), 'jsonschema package required')
    def test_keyring_schema_validation(self):
        import jsonschema

        schema = json.loads(KEYRING_SCHEMA_PATH.read_text(encoding='utf-8'))
        jsonschema.Draft202012Validator.check_schema(schema)
        validator = jsonschema.Draft202012Validator(schema)
        key2_id, keys2 = write_key_files(self.root / 'keys2', name='second')
        entries = sorted([self.key_entry(self.key_id, self.keys), self.key_entry(key2_id, keys2)],
                         key=lambda item: item['key_id'])
        self.assertTrue(validator.is_valid({'schema': rm.KEYRING_SCHEMA, 'keys': entries}))
        for payload in [
            {'schema': rm.KEYRING_SCHEMA, 'keys': []},
            {'schema': 'other', 'keys': entries},
            {'schema': rm.KEYRING_SCHEMA, 'keys': entries, 'extra': True},
            {'schema': rm.KEYRING_SCHEMA, 'keys': [{**entries[0], 'key_id': 'XYZ'}]},
            {'schema': rm.KEYRING_SCHEMA, 'keys': [{**entries[0], 'public_key': 'A' * 64}]},
            {'schema': rm.KEYRING_SCHEMA, 'keys': [{**entries[0], 'extra': 1}]},
        ]:
            self.assertFalse(validator.is_valid(payload))


    def test_keyring_cli_builds_canonical_rotation_file(self):
        key2_id, keys2 = write_key_files(self.root / 'keys2', name='second')
        out = self.root / 'built-keyring.json'
        result = run_cli('keyring', '--key', self.keys['public_pem'],
                         '--key', keys2['public_json'], '--out', out)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(out.read_text(encoding='utf-8'))
        self.assertEqual(data['schema'], rm.KEYRING_SCHEMA)
        self.assertEqual([entry['key_id'] for entry in data['keys']], sorted([self.key_id, key2_id]))
        self.assertEqual(sorted(rm.load_keyring(out)), sorted([self.key_id, key2_id]))

        duplicate = self.root / 'duplicate-keyring.json'
        result = run_cli('keyring', '--key', self.keys['public_pem'],
                         '--key', self.keys['public_json'], '--out', duplicate)
        self.assertEqual(result.returncode, 1)
        self.assertIn('duplicate public key key_id', result.stderr)
        self.assertFalse(duplicate.exists())

        result = run_cli('keyring', '--key', self.keys['public_pem'], '--out', out)
        self.assertEqual(result.returncode, 1)
        self.assertIn('refusing to overwrite', result.stderr)

        rotated = self.root / 'rotated-built.json'
        self.sign(key=keys2['private_pem'], out=rotated)
        result = run_cli('verify', '--metadata', rotated, '--assets-dir', self.assets,
                         '--keyring', out, '--now', NOW, '--json')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIs(json.loads(result.stdout)['valid'], True)


    def test_revocation_keyring_rotation_and_fail_closed(self):
        self.sign()
        key2_id, keys2 = write_key_files(self.root / 'keys2', name='second')
        rotated_rev = self.root / 'rotated-revocations.json'
        rotated_rev.write_text(json.dumps(rm.build_signed_revocation_list(
            [], ['v1.0.0'], rm.load_private_key(keys2['private_pem']),
            issued_utc=ISSUED, expires_utc=EXPIRES), sort_keys=True), encoding='utf-8')
        entries = sorted([self.key_entry(self.key_id, self.keys), self.key_entry(key2_id, keys2)],
                         key=lambda item: item['key_id'])
        ring = self.write_keyring(entries)
        old_ring = self.write_keyring([self.key_entry(self.key_id, self.keys)], 'old-rev-keyring.json')

        data = rm.verify_metadata_file(
            self.metadata_path, self.assets, self.keys['public_pem'], NOW,
            revocation_list=rotated_rev, revocation_keyring_path=ring)
        self.assertEqual(data['tag'], 'v0.9.0')
        result = run_cli('verify', '--metadata', self.metadata_path, '--assets-dir', self.assets,
                         '--public-key', self.keys['public_pem'], '--now', NOW,
                         '--revocation-list', rotated_rev, '--revocation-keyring', ring, '--json')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertIs(report['revocation_checked'], True)
        self.assertIs(report['revocation_signed'], True)

        with self.assertRaisesRegex(ValueError, 'not trusted by the keyring'):
            rm.verify_metadata_file(
                self.metadata_path, self.assets, self.keys['public_pem'], NOW,
                revocation_list=rotated_rev, revocation_keyring_path=old_ring)
        result = run_cli('verify', '--metadata', self.metadata_path, '--assets-dir', self.assets,
                         '--public-key', self.keys['public_pem'], '--now', NOW,
                         '--revocation-list', rotated_rev, '--revocation-keyring', old_ring, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)['valid'])

        with self.assertRaisesRegex(ValueError, 'not both'):
            rm.verify_metadata_file(
                self.metadata_path, self.assets, self.keys['public_pem'], NOW,
                revocation_list=rotated_rev, revocation_public_key=self.keys['public_pem'],
                revocation_keyring_path=ring)
        with self.assertRaisesRegex(ValueError, 'requires a revocation list'):
            rm.verify_metadata_file(
                self.metadata_path, self.assets, self.keys['public_pem'], NOW,
                revocation_keyring_path=ring)
        result = run_cli('verify', '--metadata', self.metadata_path, '--assets-dir', self.assets,
                         '--public-key', self.keys['public_pem'], '--now', NOW,
                         '--revocation-keyring', ring, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertFalse(json.loads(result.stdout)['valid'])

        v1 = self.root / 'v1-revocations.json'
        v1.write_text(json.dumps({'schema': rm.REVOCATION_SCHEMA, 'revoked_tags': ['v1.0.0']}),
                      encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'unsigned revocation list v1'):
            rm.verify_metadata_file(
                self.metadata_path, self.assets, self.keys['public_pem'], NOW,
                revocation_list=v1, revocation_keyring_path=ring)


if __name__ == '__main__':
    unittest.main()
