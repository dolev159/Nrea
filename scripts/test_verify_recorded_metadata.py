import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import verify_recorded_metadata as recorded


class RecordedInput(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = directory / 'input'
        self.original = b'{"test":true}\r\n'
        self.source.write_bytes(self.original)
        self.destination = directory / 'staged'

    def stage(self):
        return recorded.stage(self.source, self.destination, 'ledger', None, 'keyring', True)

    def test_source_change_does_not_change_verified_copy(self):
        def verify(ledger, public, *, keyring_path, metadata, require_latest, expected_head):
            self.assertIsNone(expected_head)
            self.assertEqual((ledger, public, keyring_path, require_latest), ('ledger', None, 'keyring', True))
            self.source.write_bytes(b'changed')
            self.assertEqual(metadata.read_bytes(), self.original)
            return {'valid': True}

        with mock.patch.object(recorded.release_ledger, 'verify_ledger_file', side_effect=verify):
            self.assertTrue(self.stage()['valid'])
        self.assertEqual(self.destination.read_bytes(), self.original)

    def test_unstable_input_stops_before_ledger_or_output(self):
        read = recorded.release_metadata.read_checked_input

        def change_after_read(path, before, limit, label):
            raw = read(path, before, limit, label)
            if change == 'replace':
                replacement = path.with_name('replacement')
                replacement.write_bytes(raw)
                os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
                replacement.replace(path)
            elif change == 'rewrite':
                path.write_bytes(b'x' * len(raw))
                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns - 2_000_000_000))
            elif change == 'grow':
                path.write_bytes(raw + b' ')
                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            else:
                return raw[:-1]
            return raw

        for change in ('replace', 'rewrite', 'grow', 'short read'):
            self.source.write_bytes(self.original)
            with self.subTest(change=change), mock.patch.object(recorded.release_ledger, 'verify_ledger_file') as verify:
                with mock.patch.object(recorded.release_metadata, 'read_checked_input', side_effect=change_after_read):
                    with self.assertRaisesRegex(ValueError, 'metadata changed during staging'):
                        self.stage()
                verify.assert_not_called()
                self.assertFalse(self.destination.exists())

    def test_duplicate_checkpoint_cannot_replace_an_approval(self):
        args = ['--metadata', str(self.source), '--out', str(self.destination), '--ledger', 'log',
                '--keyring', 'keys', '--expected-head', 'a' * 64, '--expected-head', 'b' * 64]
        with self.assertRaises(SystemExit) as error:
            recorded.main(args)
        self.assertEqual(error.exception.code, 2)
        self.assertFalse(self.destination.exists())

    def test_duplicate_paths_cannot_redirect_checkpoint_review(self):
        for trust in ('--keyring', '--public-key'):
            args = ['--metadata', str(self.source), '--out', str(self.destination), '--ledger', 'log',
                    trust, 'trusted', '--expected-head', 'a' * 64]
            for option in ('--metadata', '--out', '--ledger', trust):
                with self.subTest(option=option), mock.patch.object(recorded, 'stage') as stage:
                    with contextlib.redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit) as error:
                        recorded.main([*args, f'{option}=replacement'])
                    self.assertEqual(error.exception.code, 2)
                    self.assertIn(f'supply {option} only once', errors.getvalue())
                    stage.assert_not_called()

    def test_failed_membership_writes_nothing(self):
        with mock.patch.object(recorded.release_ledger, 'verify_ledger_file', side_effect=ValueError('missing')):
            with self.assertRaisesRegex(ValueError, 'missing'):
                self.stage()
        self.assertFalse(self.destination.exists())

    def test_no_overwrite(self):
        self.destination.write_bytes(b'keep')
        with mock.patch.object(recorded.release_ledger, 'verify_ledger_file'), self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(self.destination.read_bytes(), b'keep')

    def test_size_limits_before_ledger_work(self):
        for raw in (b'', b'x' * (recorded.release_metadata.MAX_METADATA + 1)):
            self.source.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, 'invalid metadata size'):
                self.stage()
            self.assertFalse(self.destination.exists())


if __name__ == '__main__':
    unittest.main()
