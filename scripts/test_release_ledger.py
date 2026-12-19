"""Tests for the local signed append-only release transparency ledger."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_ledger as ledger
import release_metadata as rm


SCRIPT = Path(__file__).with_name('release_ledger.py').resolve()
ISSUED = '2026-12-01T00:00:00Z'
EXPIRES = '2027-01-01T00:00:00Z'
NOW = '2026-12-01T00:00:00Z'
LATER = '2026-12-10T00:00:00Z'


def run_cli(*args, timeout=30):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        capture_output=True, text=True, encoding='utf-8', timeout=timeout,
    )


def key_files(directory):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    private_path = directory / 'private.pem'
    public_path = directory / 'public.pem'
    private_path.write_bytes(private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    public_path.write_bytes(public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ))
    return private, private_path, public_path, rm.key_id_for(public)


class ReleaseLedgerTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.assets = self.root / 'assets'
        self.assets.mkdir()
        (self.assets / 'alpha.bin').write_bytes(b'AAAA')
        (self.assets / 'beta.bin').write_bytes(b'BBBB')
        self.private, self.private_path, self.public_path, self.key_id = key_files(self.root / 'keys')
        self.metadata_path = self.root / 'metadata.json'
        self.metadata = rm.build_metadata(
            rm.scan_assets(self.assets), 'v0.9.0', self.private, ISSUED, EXPIRES)
        self.metadata_path.write_bytes(rm.serialize_metadata(self.metadata))
        self.revocations_path = self.root / 'revocations-v2.json'
        revocations = rm.build_signed_revocation_list([], ['v1.0.0'], self.private, ISSUED, EXPIRES)
        self.revocations_path.write_text(json.dumps(revocations, sort_keys=True), encoding='utf-8')
        self.ledger_path = self.root / 'ledger.jsonl'

    def write_keyring(self, keys, name='ledger-keyring.json'):
        from cryptography.hazmat.primitives import serialization

        entries = []
        for private, _, _, key_id in keys:
            raw = private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
            entries.append({'key_id': key_id, 'public_key': raw})
        entries.sort(key=lambda item: item['key_id'])
        path = self.root / name
        path.write_text(json.dumps({
            'schema': rm.KEYRING_SCHEMA, 'keys': entries,
        }, sort_keys=True), encoding='utf-8')
        return path

    def append(self, *, metadata=None, revocations=None, recorded=NOW, create=False,
               key=None, extra=(), expected=0):
        args = ['append', '--ledger', self.ledger_path, '--metadata', metadata or self.metadata_path,
                '--key', key or self.private_path, '--recorded-utc', recorded]
        if revocations is not None:
            args += ['--revocations', revocations, '--revocations-public-key', self.public_path]
        if create:
            args.append('--create')
        args += list(extra)
        result = run_cli(*args)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def verify(self, *, ledger_path=None, public_key=None, metadata=None, revocations=None,
               latest=False, json_out=False, expected=0, expected_head=None):
        args = ['verify', '--ledger', ledger_path or self.ledger_path,
                '--public-key', public_key or self.public_path]
        if metadata is not None:
            args += ['--metadata', metadata]
        if revocations is not None:
            args += ['--revocations', revocations]
        if latest:
            args.append('--require-latest')
        if expected_head is not None:
            args.extend(['--expected-head', expected_head])
        if json_out:
            args.append('--json')
        result = run_cli(*args)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def test_verify_rejects_overridden_checkpoint_even_when_last_pin_matches(self):
        self.append(create=True)
        head = json.loads(self.ledger_path.read_bytes())['entry_hash']
        result = run_cli('verify', '--ledger', self.ledger_path, '--public-key', self.public_path,
                         '--expected-head', '0' * 64, f'--expected-head={head}', '--json')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout),
                         {'valid': False, 'error': 'supply --expected-head only once'})

    def test_duplicate_values_stop_before_reading_keys_or_ledger(self):
        commands = {
            'append': ('ledger', 'metadata', 'key', 'recorded-utc', 'revocations',
                       'revocations-public-key', 'previous-public-key', 'previous-keyring', 'expected-head'),
            'verify': ('ledger', 'metadata', 'public-key', 'keyring', 'revocations', 'expected-head'),
        }
        for command, options in commands.items():
            for option in options:
                with self.subTest(command=command, option=option), \
                        mock.patch.object(rm, 'load_private_key') as load, \
                        mock.patch.object(ledger, 'verify_ledger_file') as verify, \
                        mock.patch('sys.stderr', new_callable=io.StringIO) as errors:
                    args = [command, '--ledger', 'ledger']
                    if command == 'append':
                        args.extend(['--metadata', 'metadata', '--key', 'key'])
                    if '--' + option not in args:
                        args.extend(['--' + option, option])
                    args.append(f'--{option}={option}')
                    self.assertEqual(ledger.main(args), 1)
                    self.assertIn(f'supply --{option} only once', errors.getvalue())
                    load.assert_not_called()
                    verify.assert_not_called()

    def test_append_verify_chain_membership_and_latest(self):
        result = self.append(revocations=self.revocations_path, create=True)
        self.assertIn('Appended ledger entry 1', result.stdout)
        report = json.loads(self.verify(metadata=self.metadata_path, revocations=self.revocations_path,
                                        latest=True, json_out=True).stdout)
        self.assertIs(report['valid'], True)
        self.assertEqual(report['entries'], 1)
        self.assertEqual(report['head_sequence'], 1)
        self.assertEqual(report['ledger_signer_key_id'], self.key_id)
        self.assertIs(report['metadata_recorded'], True)
        self.assertIs(report['revocations_recorded'], True)
        self.assertIs(report['latest_match'], True)
        self.assertEqual(len(report['head_hash']), 64)

        newer = rm.build_metadata(rm.scan_assets(self.assets), 'v1.0.0', self.private, LATER, EXPIRES)
        newer_path = self.root / 'metadata-newer.json'
        newer_path.write_bytes(rm.serialize_metadata(newer))
        self.append(metadata=newer_path, recorded=LATER)
        report = json.loads(self.verify(metadata=newer_path, latest=True, json_out=True).stdout)
        self.assertEqual(report['entries'], 2)
        self.assertEqual(report['head_sequence'], 2)
        # Old metadata is still in the append-only ledger, but not at the head.
        self.verify(metadata=self.metadata_path)
        result = self.verify(metadata=self.metadata_path, latest=True, expected=1)
        self.assertIn('not the latest ledger entry', result.stdout + result.stderr)
        # Tampered revocation bytes no longer match the recorded digest.
        self.revocations_path.write_text('{}', encoding='utf-8')
        result = self.verify(metadata=self.metadata_path, revocations=self.revocations_path, expected=1)
        self.assertIn('revocation list is not recorded', result.stdout + result.stderr)

    def test_exact_checkpoint_distinguishes_signed_snapshots(self):
        self.append(create=True)
        first = json.loads(self.verify(json_out=True).stdout)['head_hash']
        saved = self.root / 'saved.jsonl'
        saved.write_bytes(self.ledger_path.read_bytes())
        self.append(recorded=LATER)
        second = json.loads(self.verify(json_out=True).stdout)['head_hash']
        self.assertNotEqual(first, second)
        self.verify(ledger_path=saved, expected_head=first)
        self.verify(expected_head=second, metadata=self.metadata_path, latest=True)
        for path, pin in [(saved, second), (self.ledger_path, first)]:
            with self.subTest(snapshot=path.name):
                result = self.verify(ledger_path=path, expected_head=pin, json_out=True, expected=1)
                self.assertEqual(json.loads(result.stdout), {
                    'valid': False, 'error': 'ledger head does not match the trusted checkpoint'})
                self.assertEqual(result.stderr, '')
        _, _, wrong_public, _ = key_files(self.root / 'wrong')
        self.verify(public_key=wrong_public, expected_head=second, expected=1)

    def test_checkpoint_and_latest_prerequisites(self):
        self.append(create=True)
        for pin in ('', 'a' * 63, 'A' * 64, 'g' * 64, 'a' * 64 + '\n'):
            with self.subTest(pin=pin):
                with self.assertRaisesRegex(ValueError, '--expected-head'):
                    ledger.verify_ledger_file(self.ledger_path, self.public_path, expected_head=pin)
        result = self.verify(latest=True, json_out=True, expected=1)
        self.assertEqual(json.loads(result.stdout)['error'], '--require-latest requires --metadata')

    def test_latest_requires_metadata_and_revocations_together(self):
        self.append(create=True, revocations=self.revocations_path)
        next_list = self.root / 'next.json'
        changed = rm.build_signed_revocation_list([], ['v1.1.0'], self.private, LATER, EXPIRES)
        next_list.write_text(json.dumps(changed), encoding='utf-8')
        self.append(recorded=LATER, revocations=next_list)
        self.verify(metadata=self.metadata_path, revocations=self.revocations_path)
        self.verify(metadata=self.metadata_path, revocations=next_list, latest=True)
        result = self.verify(metadata=self.metadata_path, revocations=self.revocations_path,
                             latest=True, expected=1)
        self.assertIn('revocation list is not recorded', result.stderr)
        self.append(recorded=LATER)
        self.verify(metadata=self.metadata_path, revocations=next_list, latest=True, expected=1)

    def test_pinned_append_extends_only_approved_head_under_lock(self):
        self.append(create=True)
        initial = self.ledger_path.read_bytes()
        first = json.loads(self.verify(json_out=True).stdout)['head_hash']
        self.append(recorded=LATER, extra=('--expected-head', first))
        extended = self.ledger_path.read_bytes()
        self.assertEqual(json.loads(extended.splitlines()[-1])['prev_hash'], first)
        second = json.loads(self.verify(json_out=True).stdout)['head_hash']
        for snapshot, wrong in [(extended, first), (initial, second)]:
            self.ledger_path.write_bytes(snapshot)
            with self.subTest(pin=wrong), mock.patch.object(ledger, 'build_entry') as sign:
                with self.assertRaisesRegex(ValueError, 'trusted checkpoint'):
                    ledger.append_entry(self.ledger_path, self.metadata_path, self.private,
                                        recorded_utc=LATER, expected_head=wrong)
                sign.assert_not_called()
                self.assertEqual(self.ledger_path.read_bytes(), snapshot)
                self.assertFalse(list(self.root.glob('.ledger.jsonl.*')))
        self.assertIn('trusted checkpoint', self.append(extra=('--expected-head', second), expected=1).stderr)

    def test_append_checkpoint_cannot_create_or_override_trust(self):
        self.append(create=True, extra=('--expected-head', 'a' * 64), expected=1)
        self.assertFalse(self.ledger_path.exists())
        self.append(create=True)
        original = self.ledger_path.read_bytes()
        head = json.loads(original)['entry_hash']
        for invalid in ('', 'A' * 64, 'a' * 63, 'g' * 64):
            self.append(extra=('--expected-head', invalid), expected=1)
        self.append(extra=('--expected-head', '0' * 64, '--expected-head', head), expected=1)
        _, rotated, _, _ = key_files(self.root / 'rotated')
        self.append(key=rotated, extra=('--expected-head', head), expected=1)
        self.assertEqual(self.ledger_path.read_bytes(), original)
        self.append(key=rotated, extra=('--expected-head', head, '--previous-public-key', self.public_path))
        self.assertEqual(json.loads(self.ledger_path.read_bytes().splitlines()[-1])['prev_hash'], head)

    def test_append_validation_errors(self):
        result = self.append(expected=1)
        self.assertIn('--create', result.stderr)
        self.append(create=True)
        result = self.append(create=True, expected=1)
        self.assertIn('already exists', result.stderr)
        result = self.append(recorded='2026-11-01T00:00:00Z', expected=1)
        self.assertIn('older than the last ledger entry', result.stderr)
        other_private, other_private_path, _, _ = key_files(self.root / 'other-keys')
        result = self.append(key=other_private_path, expected=1)
        self.assertIn('signer_key_id', result.stderr)
        # v2 revocation list needs a trusted key even when appending.
        result = run_cli('append', '--ledger', self.ledger_path, '--metadata', self.metadata_path,
                         '--revocations', self.revocations_path, '--key', self.private_path,
                         '--recorded-utc', LATER)
        self.assertEqual(result.returncode, 1)
        self.assertIn('requires a trusted revocation public key', result.stderr)

    def test_unknown_fields_do_not_enter_diagnostics(self):
        self.ledger_path.write_bytes((json.dumps({'untrusted-field\nsecond-line': 0}) + '\n').encode('utf-8'))
        for structured in (False, True):
            result = self.verify(json_out=structured, expected=1)
            self.assertNotIn('untrusted-field', result.stdout + result.stderr)
            self.assertIn('unknown field', result.stdout + result.stderr)
            if structured:
                self.assertFalse(json.loads(result.stdout)['valid'])
            else:
                self.assertEqual(len(result.stderr.splitlines()), 1)

    def test_tamper_malformed_and_wrong_key_fail_closed(self):
        self.append(create=True)
        original_bytes = self.ledger_path.read_bytes()
        original = original_bytes.decode('utf-8')
        entry = json.loads(original.strip())
        cases = []
        for label, change in [
            ('signature', lambda d: d.__setitem__('signature', ('0' if d['signature'][0] != '0' else '1') + d['signature'][1:])),
            ('hash', lambda d: d.__setitem__('entry_hash', '0' * 64)),
            ('sequence', lambda d: d.__setitem__('sequence', 2)),
            ('prev', lambda d: d.__setitem__('prev_hash', '1' * 64)),
            ('extra', lambda d: d.__setitem__('extra', True)),
            ('time', lambda d: d.__setitem__('recorded_utc', 'not-a-time')),
        ]:
            changed = json.loads(json.dumps(entry))
            change(changed)
            cases.append((label, json.dumps(changed, sort_keys=True, separators=(',', ':')) + '\n'))
        cases += [
            ('empty-line', '\n'),
            ('no-newline', original.rstrip('\n')),
            ('bom', '\ufeff' + original),
            ('padded', original.rstrip('\n') + ' \n'),
            ('not-json', 'not json\n'),
        ]
        for label, text in cases:
            with self.subTest(case=label):
                self.ledger_path.write_bytes(text.encode('utf-8'))
                self.verify(expected=1)
        self.ledger_path.write_bytes(original_bytes)
        self.verify()
        _, _, other_public, _ = key_files(self.root / 'wrong-key')
        self.verify(public_key=other_public, expected=1)
        # JSON mode reports failure as a machine-readable object.
        self.ledger_path.write_bytes(b'not json\n')
        result = self.verify(json_out=True, expected=1)
        self.assertIs(json.loads(result.stdout)['valid'], False)
        self.ledger_path.write_bytes(original_bytes)
        if hasattr(Path, 'symlink_to'):
            link = self.root / 'ledger-link.jsonl'
            try:
                link.symlink_to(self.ledger_path)
            except OSError:
                pass
            else:
                try:
                    result = self.verify(ledger_path=link, expected=1)
                    self.assertIn('regular', result.stdout + result.stderr)
                finally:
                    link.unlink()

    def test_rejection_limits_precede_full_input_decode(self):
        class BoundedBytes(bytes):
            def decode(self, *args, **kwargs):
                raise AssertionError('whole ledger decoded before checking limits')

        cases = [(b'\n' * (ledger.MAX_ENTRIES + 1), 'entry limit'),
                 (b'x' * (ledger.MAX_ENTRY + 1) + b'\n', 'ledger entry exceeds size limit'),
                 (b'\xc3\xa9' * (ledger.MAX_ENTRY // 2 + 1) + b'\n', 'ledger entry exceeds size limit')]
        for raw, message in cases:
            with self.subTest(size=len(raw)), self.assertRaisesRegex(ValueError, message):
                ledger.verify_ledger_bytes(BoundedBytes(raw), {self.key_id: self.private.public_key()})

    def test_ledger_boundaries_preserve_signed_records_and_strict_format(self):
        self.append(create=True)
        keys = {self.key_id: self.private.public_key()}
        raw = self.ledger_path.read_bytes()
        exact = b'{' + b' ' * (ledger.MAX_ENTRY - len(raw) + 1) + raw[1:]
        self.assertEqual(len(exact), ledger.MAX_ENTRY + 1)
        self.assertEqual(ledger.verify_ledger_bytes(exact, keys, max_entries=1), ledger.verify_ledger_bytes(raw, keys))
        for suffix, message in [(b'\xff\n', 'not valid UTF-8'), (b'\n', 'empty or padded'),
                                (b'x', 'end with a newline'), (b'{}\r\n', 'empty or padded')]:
            with self.subTest(suffix=suffix), self.assertRaisesRegex(ValueError, message):
                ledger.verify_ledger_bytes(raw + suffix, keys)
        with self.assertRaisesRegex(ValueError, 'entry limit'):
            ledger.verify_ledger_bytes(raw, keys, max_entries=0)

    def test_metadata_membership_mismatch_and_revocation_requires_metadata(self):
        self.append(create=True)
        other = rm.build_metadata(rm.scan_assets(self.assets), 'v0.9.0', self.private, LATER, EXPIRES)
        other_path = self.root / 'other-metadata.json'
        other_path.write_bytes(rm.serialize_metadata(other))
        result = self.verify(metadata=other_path, expected=1)
        self.assertIn('not recorded in the ledger', result.stdout + result.stderr)
        result = self.verify(revocations=self.revocations_path, expected=1)
        self.assertIn('requires metadata', result.stdout + result.stderr)


    def test_incomplete_option_combinations_fail_closed(self):
        self.append(create=True)
        result = self.verify(latest=True, expected=1)
        self.assertIn('--require-latest requires --metadata', result.stdout + result.stderr)
        result = self.verify(latest=True, json_out=True, expected=1)
        self.assertIs(json.loads(result.stdout)['valid'], False)
        result = run_cli('append', '--ledger', self.ledger_path, '--metadata', self.metadata_path,
                         '--revocations-public-key', self.public_path, '--key', self.private_path,
                         '--recorded-utc', LATER)
        self.assertEqual(result.returncode, 1)
        self.assertIn('revocation public key requires a revocation list', result.stderr)
        with self.assertRaisesRegex(ValueError, 'revocation public key requires a revocation list'):
            ledger.append_entry(self.ledger_path, self.metadata_path, self.private,
                                revocations_public_key=self.public_path, recorded_utc=LATER)
        with self.assertRaisesRegex(ValueError, '--require-latest requires --metadata'):
            ledger.verify_ledger_file(self.ledger_path, self.public_path, require_latest=True)


    def test_concurrent_writer_cannot_publish_from_same_head(self):
        original = ledger.build_entry
        for create in (True, False):
            competing = []

            def interleave(**kwargs):
                args = ['append', '--ledger', self.ledger_path, '--metadata', self.metadata_path,
                        '--key', self.private_path, '--recorded-utc', LATER]
                if create:
                    args.append('--create')
                competing.append(run_cli(*args))
                return original(**kwargs)

            with self.subTest(create=create), mock.patch.object(ledger, 'build_entry', side_effect=interleave):
                entry = ledger.append_entry(self.ledger_path, self.metadata_path, self.private,
                                            recorded_utc=NOW, create=create)
                self.assertEqual(len(competing), 1)
                self.assertEqual(competing[0].returncode, 1)
                self.assertIn('writer lock', competing[0].stderr)
                report = json.loads(self.verify(json_out=True).stdout)
                self.assertEqual(report['head_hash'], entry['entry_hash'])
                self.assertEqual(report['entries'], 1 if create else 2)
        self.append(recorded=LATER)
        self.assertEqual(json.loads(self.verify(json_out=True).stdout)['entries'], 3)

    def test_existing_lock_is_never_removed_by_contender(self):
        lock = self.root / '.ledger.jsonl.append-lock'
        lock.mkdir()
        self.assertIn('writer lock', self.append(create=True, expected=1).stderr)
        self.assertTrue(lock.is_dir())
        self.assertFalse(self.ledger_path.exists())

    def test_failed_publish_releases_writer_lock_and_preserves_chain(self):
        self.append(create=True)
        original = self.ledger_path.read_bytes()
        with mock.patch.object(ledger.os, 'replace', side_effect=OSError('publish failed')):
            with self.assertRaisesRegex(OSError, 'publish failed'):
                ledger.append_entry(self.ledger_path, self.metadata_path, self.private, recorded_utc=LATER)
        self.assertEqual(original, self.ledger_path.read_bytes())
        self.assertFalse(list(self.root.glob('.ledger.jsonl.*')))
        self.append(recorded=LATER)

    def test_interrupted_sync_cleans_staging_and_permits_retry(self):
        for create in (True, False):
            original = None if create else self.ledger_path.read_bytes()
            with self.subTest(create=create), mock.patch.object(ledger.os, 'fsync', side_effect=KeyboardInterrupt):
                with mock.patch.object(ledger.os, 'replace') as publish, self.assertRaises(KeyboardInterrupt):
                    ledger.append_entry(self.ledger_path, self.metadata_path, self.private,
                                        recorded_utc=NOW, create=create)
                publish.assert_not_called()
                self.assertFalse(list(self.root.glob('.ledger.jsonl.*')))
                if create:
                    self.assertFalse(self.ledger_path.exists())
                else:
                    self.assertEqual(self.ledger_path.read_bytes(), original)
            self.append(create=create)
            self.assertEqual(json.loads(self.verify(json_out=True).stdout)['entries'], 1 if create else 2)

    def test_append_size_overflow_preserves_verified_head(self):
        self.append(create=True)
        original = self.ledger_path.read_bytes()
        with mock.patch.object(ledger, 'MAX_LEDGER', len(original)), self.assertRaisesRegex(
                ValueError, 'would exceed size limit'):
            ledger.append_entry(self.ledger_path, self.metadata_path, self.private, recorded_utc=LATER)
        self.assertEqual(self.ledger_path.read_bytes(), original)
        self.assertFalse(list(self.root.glob('.ledger.jsonl.*')))
        self.verify(metadata=self.metadata_path, latest=True)

    def test_keyring_verify_and_signer_rotation(self):
        self.append(create=True)
        old_key = (self.private, self.private_path, self.public_path, self.key_id)
        new_private, new_private_path, new_public_path, new_key_id = key_files(self.root / 'new-keys')
        new_key = (new_private, new_private_path, new_public_path, new_key_id)
        old_ring = self.write_keyring([old_key], 'old-keyring.json')
        result = run_cli('verify', '--ledger', self.ledger_path, '--keyring', old_ring, '--json')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertIs(report['valid'], True)
        self.assertEqual(report['entries'], 1)
        self.assertEqual(report['ledger_signer_key_id'], self.key_id)
        self.assertEqual(report['ledger_signer_key_ids'], [self.key_id])
        previous_head = report['head_hash']

        # A new signer key cannot append until previous chain trust is supplied.
        result = run_cli('append', '--ledger', self.ledger_path, '--metadata', self.metadata_path,
                         '--key', new_private_path, '--recorded-utc', LATER)
        self.assertEqual(result.returncode, 1)
        self.assertIn('signer_key_id', result.stderr)
        result = run_cli('append', '--ledger', self.ledger_path, '--metadata', self.metadata_path,
                         '--key', new_private_path, '--recorded-utc', LATER,
                         '--previous-keyring', old_ring)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        both_ring = self.write_keyring([old_key, new_key], 'both-keyring.json')
        result = run_cli('verify', '--ledger', self.ledger_path, '--keyring', both_ring,
                         '--metadata', self.metadata_path, '--require-latest', '--json')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['entries'], 2)
        self.assertEqual(report['head_sequence'], 2)
        self.assertEqual(report['ledger_signer_key_id'], new_key_id)
        self.assertEqual(report['ledger_signer_key_ids'], sorted([self.key_id, new_key_id]))
        self.assertIs(report['metadata_recorded'], True)
        self.assertIs(report['latest_match'], True)

        for checkpoint, expected in [(previous_head, 1), (report['head_hash'], 0)]:
            pinned = run_cli('verify', '--ledger', self.ledger_path, '--keyring', both_ring,
                             '--metadata', self.metadata_path, '--require-latest', '--json',
                             '--expected-head', checkpoint)
            self.assertEqual(pinned.returncode, expected, pinned.stdout + pinned.stderr)
            self.assertIs(json.loads(pinned.stdout)['valid'], expected == 0)

        for name, ring in [('old-only', old_ring),
                           ('new-only', self.write_keyring([new_key], 'new-keyring.json'))]:
            with self.subTest(ring=name):
                result = run_cli('verify', '--ledger', self.ledger_path, '--keyring', ring, '--json')
                self.assertEqual(result.returncode, 1)
                self.assertIn('signer_key_id', result.stdout)
                self.assertIs(json.loads(result.stdout)['valid'], False)

    def test_replaced_input_rejected_before_verifying_or_signing(self):
        self.append(create=True, revocations=self.revocations_path)
        original = self.ledger_path.read_bytes()
        inspect = Path.lstat
        for target in (self.ledger_path, self.metadata_path, self.revocations_path):
            for operation in ('verify', 'append'):
                replacement = self.root / 'replacement'
                replacement.write_bytes(target.read_bytes())

                def swap(path):
                    info = inspect(path)
                    if path == target and replacement.exists():
                        replacement.replace(target)
                    return info

                with self.subTest(file=target.name, operation=operation), mock.patch.object(Path, 'lstat', swap):
                    with self.assertRaisesRegex(ValueError, 'changed before open'):
                        if operation == 'verify':
                            ledger.verify_ledger_file(self.ledger_path, self.public_path,
                                                      metadata=self.metadata_path, revocations=self.revocations_path)
                        else:
                            ledger.append_entry(self.ledger_path, self.metadata_path, self.private, recorded_utc=LATER,
                                                revocations=self.revocations_path, revocations_public_key=self.public_path)
                    self.assertFalse(replacement.exists())
                    self.assertEqual(self.ledger_path.read_bytes(), original)
                    self.assertFalse((self.root / '.ledger.jsonl.append-lock').exists())

    def replace_after_read(self, target, first, later):
        original = rm.read_checked_input
        responses = iter([first, later])

        def opened(path, *args, **kwargs):
            if path == target:
                return next(responses)
            return original(path, *args, **kwargs)

        return mock.patch.object(rm, 'read_checked_input', opened)

    def test_append_rejects_malformed_metadata_even_if_replaced(self):
        with self.replace_after_read(self.metadata_path, b'{}', self.metadata_path.read_bytes()):
            with self.assertRaises(ValueError):
                ledger.append_entry(self.ledger_path, self.metadata_path, self.private, create=True, recorded_utc=NOW)
        self.assertFalse(self.ledger_path.exists())

    def test_append_rejects_bad_revocation_signature_even_if_replaced(self):
        self.append(create=True)
        original = self.ledger_path.read_bytes()
        good = self.revocations_path.read_bytes()
        invalid = json.loads(good)
        invalid['signature'] = '0' * 128
        with self.replace_after_read(self.revocations_path, json.dumps(invalid).encode(), good):
            with self.assertRaisesRegex(ValueError, 'signature mismatch'):
                ledger.append_entry(self.ledger_path, self.metadata_path, self.private, recorded_utc=LATER,
                                    revocations=self.revocations_path, revocations_public_key=self.public_path)
        self.assertEqual(self.ledger_path.read_bytes(), original)

    def test_artifact_size_limits_precede_parsing_and_recording(self):
        for path, limit in [(self.metadata_path, rm.MAX_METADATA), (self.revocations_path, rm.MAX_REVOCATION)]:
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(original.ljust(limit + 1, b' '))
                with self.assertRaisesRegex(ValueError, 'exceeds size limit'):
                    ledger.append_entry(self.ledger_path, self.metadata_path, self.private, recorded_utc=NOW,
                                        revocations=self.revocations_path, revocations_public_key=self.public_path,
                                        create=True)
                self.assertFalse(self.ledger_path.exists())
                path.write_bytes(original)

    def test_membership_checks_fields_from_the_recorded_bytes(self):
        self.append(create=True)
        with self.replace_after_read(self.metadata_path, self.metadata_path.read_bytes(), b'{}'):
            report = ledger.verify_ledger_file(self.ledger_path, self.public_path, metadata=self.metadata_path)
        self.assertIs(report['metadata_recorded'], True)

    def test_previous_trust_options_fail_closed(self):
        missing = self.root / 'missing-ledger.jsonl'
        result = run_cli('append', '--ledger', missing, '--metadata', self.metadata_path,
                         '--key', self.private_path, '--recorded-utc', NOW, '--create',
                         '--previous-public-key', self.public_path)
        self.assertEqual(result.returncode, 1)
        self.assertIn('requires an existing ledger', result.stderr)
        self.append(create=True)
        ring = self.write_keyring([(self.private, self.private_path, self.public_path, self.key_id)])
        result = run_cli('append', '--ledger', self.ledger_path, '--metadata', self.metadata_path,
                         '--key', self.private_path, '--recorded-utc', LATER,
                         '--previous-public-key', self.public_path, '--previous-keyring', ring)
        self.assertEqual(result.returncode, 1)
        self.assertIn('not both', result.stderr)
        result = run_cli('verify', '--ledger', self.ledger_path, '--public-key', self.public_path,
                         '--keyring', ring, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertIn('not both', result.stdout)
        self.assertIs(json.loads(result.stdout)['valid'], False)
        result = run_cli('verify', '--ledger', self.ledger_path, '--json')
        self.assertEqual(result.returncode, 1)
        self.assertIn('public key or keyring is required', result.stdout)
        self.assertIs(json.loads(result.stdout)['valid'], False)

        new_private, new_private_path, new_public_path, new_key_id = key_files(self.root / 'new2')
        result = run_cli('append', '--ledger', self.ledger_path, '--metadata', self.metadata_path,
                         '--key', new_private_path, '--recorded-utc', LATER,
                         '--previous-public-key', self.public_path)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
