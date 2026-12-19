from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import stage_windows_wheels as staging


class WindowsWheels(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = root / 'incoming'
        self.source.mkdir()
        self.output = root / 'offline'
        self.pins = root / 'pins'
        baseline = staging.BASELINE.read_text()
        staging.validate_pins()
        for name, digest in list(staging.WINDOWS.items()):
            raw = name.encode('ascii')
            (self.source / name).write_bytes(raw)
            replacement = hashlib.sha256(raw).hexdigest()
            self.enterContext(patch.dict(staging.WINDOWS, {name: replacement}))
            baseline = baseline.replace(digest, replacement)
        self.pins.write_text(baseline)
        self.enterContext(patch.object(staging, 'BASELINE', self.pins))

    def invoke(self, success=False):
        with redirect_stderr(io.StringIO()) as errors, redirect_stdout(io.StringIO()) as result:
            code = staging.main([str(self.source), '--out', str(self.output)])
        self.assertEqual(code, 0 if success else 1)
        self.assertNotIn(str(self.source), errors.getvalue())
        if success:
            self.assertEqual(json.loads(result.getvalue()), {'staged': sorted(staging.WINDOWS), 'installed': False,
                                                            'receipt_created': False})
        else:
            self.assertFalse(result.getvalue())

    def test_projects_exact_set_and_refuses_existing_output(self):
        (self.source / 'untrusted.html').touch()
        self.invoke(True)
        self.invoke()
        self.assertEqual({path.name: path.read_bytes() for path in self.output.iterdir()},
                         {name: name.encode() for name in staging.WINDOWS})

    def test_each_input_required_and_checked_before_output(self):
        for name in staging.WINDOWS:
            path = self.source / name
            path.unlink()
            self.invoke()
            path.write_bytes(b'x' * len(name))
            self.invoke()
            self.assertFalse(self.output.exists())
            path.write_bytes(name.encode())

    def test_size_and_open_identity(self):
        with patch.object(staging, 'MAX_BYTES', 1):
            self.invoke()
        with patch('os.path.samestat', return_value=False):
            self.invoke()
        self.assertFalse(self.output.exists())

    def test_each_pin_belongs_to_its_own_package(self):
        original = self.pins.read_text()
        first, *others = staging.WINDOWS.values()
        for digest in others:
            with self.subTest(digest=digest[:6]):
                swapped = original.replace(first, 'TEMP').replace(digest, first).replace('TEMP', digest)
                self.pins.write_text(swapped)
                with patch.object(staging, 'snapshot') as snapshot:
                    self.invoke()
                    snapshot.assert_not_called()
                self.assertFalse(self.output.exists())

    def test_source_changes_after_snapshot_do_not_change_transferred_bytes(self):
        write = staging.metadata.write_exclusive

        def change_source(path, data, mode):
            (self.source / path.name).write_bytes(b'changed')
            write(path, data, mode=mode)

        with patch.object(staging.metadata, 'write_exclusive', side_effect=change_source):
            self.invoke(True)
        for name, digest in staging.WINDOWS.items():
            self.assertEqual((self.source / name).read_bytes(), b'changed')
            self.assertEqual(hashlib.sha256((self.output / name).read_bytes()).hexdigest(), digest)

    def test_failed_write_removes_only_this_attempt_and_allows_retry(self):
        write = staging.metadata.write_exclusive
        for failed_name in staging.WINDOWS:
            def fail(path, data, mode):
                if path.name == failed_name:
                    raise OSError('write failed')
                write(path, data, mode)

            with self.subTest(failed_name=failed_name), patch.object(staging.metadata, 'write_exclusive', fail):
                self.invoke()
                self.assertFalse(self.output.exists())
        self.invoke(True)

    def test_interruption_preserves_unrelated_entries(self):
        write = staging.metadata.write_exclusive
        other = self.output / 'unrelated'

        def interrupt(path, data, mode):
            if path.name == list(staging.WINDOWS)[-1]:
                other.write_bytes(b'keep')
                raise KeyboardInterrupt
            write(path, data, mode)

        with patch.object(staging.metadata, 'write_exclusive', interrupt), self.assertRaises(KeyboardInterrupt):
            staging.stage(self.source, self.output)
        self.assertEqual(list(self.output.iterdir()), [other])
        self.assertEqual(other.read_bytes(), b'keep')

    def test_replacement_is_not_removed_during_cleanup(self):
        write = staging.metadata.write_exclusive
        first = self.output / next(iter(staging.WINDOWS))
        replacement = self.source / 'replacement'
        replacement.write_bytes(b'keep')

        def replace(path, data, mode):
            if first.exists():
                replacement.replace(first)
                raise OSError('interrupted')
            write(path, data, mode)

        with patch.object(staging.metadata, 'write_exclusive', replace):
            self.invoke()
        self.assertEqual(first.read_bytes(), b'keep')

    def test_pin_drift(self):
        original = self.pins.read_text()
        for changed in (original.replace('win32\'', 'other\''), original.replace('51.0.1', '51.0.2'),
                        original + 'extra==1\n', original.replace('--hash=', '')):
            self.pins.write_text(changed)
            self.invoke()
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
