"""Offline source pin checks; no source distribution or build dependencies required."""
from contextlib import redirect_stderr
import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import intel_build_input as gate


class SourceInput(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / 'private-input'
        self.output = self.root / gate.NAME
        self.raw = b'inert input'
        self.source.write_bytes(self.raw)
        self.enterContext(patch.object(gate, 'SIZE', len(self.raw)))
        self.enterContext(patch.object(gate, 'SHA256', hashlib.sha256(self.raw).hexdigest()))

    def reject(self):
        with redirect_stderr(io.StringIO()) as error:
            self.assertEqual(gate.main([str(self.source), '--out-dir', str(self.root)]), 1)
        self.assertNotIn(self.source.name, error.getvalue())
        self.assertFalse(self.output.exists())

    def test_exact_copy_and_no_overwrite(self):
        result = gate.stage(self.source, self.root)
        self.assertFalse(result['wheel_built'])
        self.assertEqual(self.output.read_bytes(), self.raw)
        self.output.write_bytes(b'preserve')
        with self.assertRaises(ValueError):
            gate.stage(self.source, self.root)
        self.assertEqual(self.output.read_bytes(), b'preserve')

    def test_corrupt_short_long(self):
        for raw in (self.raw.upper(), self.raw[:-1], self.raw + b'!'):
            with self.subTest(length=len(raw)):
                self.source.write_bytes(raw)
                self.reject()

    def test_wrong_or_ambiguous_baseline(self):
        baseline = gate.BASELINE.read_bytes()
        temporary = self.root / 'desktop.txt'
        for value in (b'cryptography==0', baseline * 2, b'', baseline.replace(gate.VERSION.encode(), b'0'),
                      baseline + b'--no-index\n', baseline.replace(b'--hash=', b'--other='),
                      baseline.replace(b"'win32'", b"'darwin'"), baseline + b'x' * 8193):
            temporary.write_bytes(value)
            with self.subTest(length=len(value)), patch.object(gate, 'BASELINE', temporary):
                self.reject()
                self.assertFalse(self.output.exists())

    def test_path_replaced_before_open(self):
        replacement = self.root / 'other'
        replacement.write_bytes(self.raw)
        with patch.object(os, 'fstat', return_value=replacement.stat()):
            self.reject()

    @unittest.skipIf(os.name == 'nt', 'creating symlinks can require additional privileges')
    def test_source_link(self):
        target = self.source.rename(self.root / 'target')
        self.source.symlink_to(target)
        self.reject()


if __name__ == '__main__':
    unittest.main()
