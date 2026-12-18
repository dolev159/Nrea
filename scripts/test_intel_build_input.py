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
        for value in ('cryptography==0', gate.BASELINE.read_text() * 2, ''):
            with patch.object(Path, 'read_text', return_value=value):
                self.reject()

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
