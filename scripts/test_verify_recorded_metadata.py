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
        def verify(ledger, public, *, keyring_path, metadata, require_latest):
            self.assertEqual((ledger, public, keyring_path, require_latest), ('ledger', None, 'keyring', True))
            self.source.write_bytes(b'changed')
            self.assertEqual(metadata.read_bytes(), self.original)
            return {'valid': True}

        with mock.patch.object(recorded.release_ledger, 'verify_ledger_file', side_effect=verify):
            self.assertTrue(self.stage()['valid'])
        self.assertEqual(self.destination.read_bytes(), self.original)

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
