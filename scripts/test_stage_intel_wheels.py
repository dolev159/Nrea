"""Use only inert wheel fixtures and temporary test pins."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import stage_intel_wheels as staging
import test_intel_wheel_lock


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class IntelStage(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.wheel = root / 'cryptography-51.0.1-cp311-abi3-macosx_13_0_x86_64.whl'
        test_intel_wheel_lock.IntelWheelLock.make_wheel(self)
        self.second = root / 'other' / self.wheel.name
        self.second.parent.mkdir()
        self.second.write_bytes(self.wheel.read_bytes())
        for field in ('CFFI', 'PARSER'):
            name = getattr(staging, field)
            (root / name).write_bytes(name.encode())
            prefix = getattr(staging.locks, field).split(':')[0]
            self.enterContext(patch.object(staging.locks, field, prefix + ':' + digest(name.encode())))
        self.lock = root / 'reviewed.txt'
        self.lock.write_bytes(staging.locks.candidate(self.wheel, self.digest))
        self.output = root / 'out'

    def invoke(self, success=False, wheel_pin=None, lock_pin=None):
        args = [str(self.wheel), str(self.second), '--approved-wheel-sha256', wheel_pin or self.digest,
                '--lock', str(self.lock), '--approved-lock-sha256', lock_pin or digest(self.lock.read_bytes()),
                '--out', str(self.output)]
        with redirect_stdout(io.StringIO()) as result, redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(staging.main(args), 0 if success else 1)
        self.assertNotIn(str(self.wheel.parent), errors.getvalue())
        if success:
            names = sorted([self.wheel.name, staging.CFFI, staging.PARSER])
            self.assertEqual(json.loads(result.getvalue()), {'staged': names, 'installed': False,
                                                           'receipt_created': False})
        else:
            self.assertFalse(result.getvalue())

    def test_exact_set_without_index_or_overwrite(self):
        (self.wheel.parent / 'index.html').touch()
        self.invoke(True)
        self.invoke()
        self.assertEqual({item.name: item.read_bytes() for item in self.output.iterdir()},
                         {name: (self.wheel.parent / name).read_bytes()
                          for name in (self.wheel.name, staging.CFFI, staging.PARSER)})

    def test_independent_rebuild_and_separate_approvals(self):
        self.invoke(lock_pin=self.digest)
        self.invoke(wheel_pin=digest(self.lock.read_bytes()))
        self.second.write_bytes(b'changed')
        self.invoke()
        self.second = self.wheel
        self.invoke()
        self.assertFalse(self.output.exists())

    def test_even_pinned_lock_cannot_expand_or_replace_reviewed_hashes(self):
        original = self.lock.read_bytes()
        for change in (original.replace(self.digest.encode(), b'a' * 64),
                       original.rstrip() + b' --hash=sha256:' + b'a' * 64 + b'\n'):
            self.lock.write_bytes(change)
            self.invoke()
        self.assertFalse(self.output.exists())

    def test_companion_drift_and_missing_wheel(self):
        companion = self.wheel.parent / staging.CFFI
        companion.write_bytes(b'changed')
        self.invoke()
        companion.unlink()
        self.invoke()
        self.assertFalse(self.output.exists())

    def test_failed_write_removes_only_staged_wheels(self):
        write = staging.metadata.write_exclusive

        def interrupt(path, data, mode):
            if path.name == staging.PARSER:
                raise OSError('disk full')
            return write(path, data, mode)

        with patch.object(staging.metadata, 'write_exclusive', side_effect=interrupt):
            self.invoke()
        self.assertFalse(self.output.exists())
        self.invoke(True)

    def test_interrupt_preserves_unrelated_entries(self):
        write = staging.metadata.write_exclusive

        def interrupt(path, data, mode):
            if path.name == staging.CFFI:
                (self.output / 'unrelated').write_bytes(b'keep')
                raise KeyboardInterrupt
            return write(path, data, mode)

        with patch.object(staging.metadata, 'write_exclusive', side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.invoke()
        self.assertEqual(list(self.output.iterdir()), [self.output / 'unrelated'])
        self.assertEqual((self.output / 'unrelated').read_bytes(), b'keep')

    def test_rehash_before_copy(self):
        original = staging.check_intel_pins.check

        def replace(*args):
            original(*args)
            self.wheel.write_bytes(b'replaced')

        with patch.object(staging.check_intel_pins, 'check', side_effect=replace):
            self.invoke()
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
