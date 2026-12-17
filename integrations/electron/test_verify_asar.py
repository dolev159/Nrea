import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import verify_asar as gate


FIXTURE = Path(__file__).resolve().parents[2] / 'fixtures/electron-demo/resources/app.asar'


def frame(raw, data=b''):
    aligned = len(raw) + (-len(raw) % 4)
    return struct.pack('<4I', 4, aligned + 8, aligned + 4, len(raw)) + raw.ljust(aligned, b'\0') + data


def entry(data, offset=0):
    blocks = [hashlib.sha256(data[start:start + gate.BLOCK]).hexdigest()
              for start in range(0, max(len(data), 1), gate.BLOCK)]
    return {'size': len(data), 'offset': str(offset), 'integrity': {
        'algorithm': 'SHA256', 'hash': hashlib.sha256(data).hexdigest(),
        'blockSize': gate.BLOCK, 'blocks': blocks}}


class AsarTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.archive = Path(folder.name) / 'private-name.asar'

    def build(self, files, data=b'x'):
        raw = json.dumps({'files': files}).encode()
        self.archive.write_bytes(frame(raw, data))
        return hashlib.sha256(raw).hexdigest()

    def test_real_fixture(self):
        report = gate.verify(FIXTURE)
        self.assertEqual(report['status'], 'self_consistent')
        self.assertEqual((report['files'], report['blocks'], report['payload_bytes']), (9, 9, 4692))

    def test_pin_distinguishes_consistent_replacement(self):
        pin = self.build({'file': entry(b'x')})
        self.assertEqual(gate.verify(self.archive, pin)['status'], 'pin_matched')
        self.build({'file': entry(b'y')}, b'y')
        self.assertEqual(gate.verify(self.archive)['status'], 'self_consistent')
        for wrong in (pin, '', 'Z' * 64):
            with self.assertRaisesRegex(gate.Rejected, 'header_pin'):
                gate.verify(self.archive, wrong)

    def test_nested_empty_and_out_of_order_multiblock(self):
        data = b'1' * gate.BLOCK + b'2'
        self.build({'tail': entry(b'x', len(data)), 'other': {'files': {
            'δ': entry(data), 'empty': entry(b'')}}}, data + b'x')
        self.assertEqual(gate.verify(self.archive)['blocks'], 4)
        with self.archive.open('r+b') as stream:
            stream.seek(-2, 2)
            stream.write(b'3')
        with self.assertRaisesRegex(gate.Rejected, 'block_hash'):
            gate.verify(self.archive)

    def test_hashes_checked_independently(self):
        for key, value, reason in [('hash', '0' * 64, 'file_hash'), ('blocks', [], 'block_count'),
                                   ('blocks', ['0' * 64], 'block_hash'), ('blockSize', 1, 'unsupported'),
                                   ('algorithm', 'none', 'unsupported')]:
            node = entry(b'x')
            node['integrity'][key] = value
            self.build({'file': node})
            with self.assertRaisesRegex(gate.Rejected, reason):
                gate.verify(self.archive)

    def test_incomplete_or_ambiguous_inventory(self):
        node = entry(b'x')
        for files in [{}, {'overlap': node, 'copy': node}, {'gap': entry(b'x', 1)},
                      {'alias': dict(node, offset='00')}, {'flag': dict(node, size=True)},
                      {'out': dict(node, unpacked=True)}, {'link': {'link': 'other'}},
                      {'nohash': {'size': 1, 'offset': '0'}}, {'a': node, 'A': node},
                      {'..': node}, {'a/b': node}, {'a\\b': node}, {'a:b': node}]:
            self.build(files)
            with self.assertRaises(gate.Rejected):
                gate.verify(self.archive)
        for data in (b'', b'xx'):
            self.build({'file': node}, data)
            with self.assertRaises(gate.Rejected):
                gate.verify(self.archive)

    def test_limits(self):
        self.build({'dir': {'files': {'file': entry(b'x')}}})
        for name in ('MAX_PAYLOAD', 'MAX_DEPTH', 'MAX_ENTRIES', 'MAX_HEADER'):
            with patch.object(gate, name, 0), self.assertRaises(gate.Rejected):
                gate.verify(self.archive)

    def test_cli_rejects_bad_frames_without_disclosing_names(self):
        for data in (b'', bytes(16), frame(b'{"files":{},"files":{}}'), frame(b'\xff'),
                     frame(b'{"private-entry":0}'), frame(b'{}')[:-1] + b'x'):
            self.archive.write_bytes(data)
            result = subprocess.run([sys.executable, gate.__file__, self.archive],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)['status'], 'rejected')
            self.assertNotIn('private', result.stdout)
            self.assertEqual(result.stderr, '')

    def test_symlink(self):
        try:
            self.archive.symlink_to(FIXTURE)
        except OSError:
            self.skipTest('symlinks unavailable')
        with self.assertRaisesRegex(gate.Rejected, 'not_regular'):
            gate.verify(self.archive)


if __name__ == '__main__':
    unittest.main()
