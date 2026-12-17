import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_hermes as gate


CONTROL = 'PUBLIC_CANARY'
FORBID = 'PRIVATE_CANARY'


def envelope(body=CONTROL.encode()):
    data = bytearray(128) + body
    struct.pack_into('<8sI', data, 0, gate.MAGIC, 98)
    struct.pack_into('<I', data, 32, len(data) + 20)
    return data + hashlib.sha1(data, usedforsecurity=False).digest()


class HermesTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / 'index.android.bundle'
        self.bundle.write_bytes(envelope())

    def check(self):
        return gate.check(self.root, CONTROL, [FORBID])

    def test_cli_codes_and_redaction(self):
        for data, status, code in [(envelope(), 'pass', 0), (envelope((CONTROL + FORBID).encode()), 'findings', 1),
                                   (b'plain source', 'incomplete', 2)]:
            self.bundle.write_bytes(data)
            result = subprocess.run([sys.executable, gate.__file__, self.root, '--control', CONTROL,
                                     '--forbid', FORBID], capture_output=True, text=True, timeout=10)
            self.assertEqual((result.returncode, json.loads(result.stdout)['status']), (code, status))
            self.assertEqual(result.stderr, '')
            for value in (str(self.root), self.bundle.name, CONTROL, FORBID):
                self.assertNotIn(value, result.stdout)

    def test_positive_control_required_for_each_bundle(self):
        for filename in ['main.jsbundle', 'extra.hbc', 'another.bin']:
            path = self.root / filename
            path.write_bytes(envelope(FORBID.encode()))
            with self.assertRaisesRegex(gate.Incomplete, 'missing_control'):
                self.check()
            path.unlink()
        self.bundle.unlink()
        (self.root / 'misleading.txt').write_text(CONTROL)
        with self.assertRaisesRegex(gate.Incomplete, 'no_bundle'):
            self.check()

    def test_non_bundle_and_utf16_markers(self):
        self.bundle.write_bytes(envelope((CONTROL + FORBID).encode('utf-16le')))
        nested = self.root / 'assets'
        nested.mkdir()
        (nested / 'notes').write_text(FORBID * 2)
        report = self.check()
        self.assertEqual(report['hits'], [{'bundle_files': 1, 'other_files': 1}])
        self.assertEqual(report['status'], 'findings')

    def test_map_alone_fails(self):
        (self.root / 'unrelated.MAP').write_text('{}')
        self.assertEqual(self.check()['status'], 'findings')
        self.assertEqual(self.check()['map_files'], 1)

    def test_corrupt_version_length_and_checksum(self):
        for offset, reason in [(0, 'not_hermes'), (8, 'unsupported'), (32, 'length'), (-1, 'footer')]:
            data = envelope()
            data[offset] ^= 1
            self.bundle.write_bytes(data)
            with self.assertRaisesRegex(gate.Incomplete, reason):
                self.check()

    def test_caps_never_pass_partial_data(self):
        (self.root / 'more').mkdir()
        for limit in ('MAX_ENTRIES', 'MAX_FILE', 'MAX_TOTAL', 'MAX_DEPTH'):
            with patch.object(gate, limit, 0), self.assertRaises(gate.Incomplete):
                self.check()

    def test_invalid_canaries(self):
        for markers in ([], [CONTROL], ['abc'], [CONTROL + '_X'], [FORBID] * 2, ['\n' * 12]):
            with self.assertRaises(gate.Incomplete):
                gate.check(self.root, CONTROL, markers)

    def test_link_in_tree(self):
        try:
            (self.root / 'alias').symlink_to(self.bundle)
        except OSError:
            self.skipTest('symlinks unavailable')
        with self.assertRaisesRegex(gate.Incomplete, 'linked_input'):
            self.check()


if __name__ == '__main__':
    unittest.main()
