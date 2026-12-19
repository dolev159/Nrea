"""Policy tests only: inert hashes, no wheels installed or executed."""
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import check_intel_pins as pins


class IntelPinTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.candidate = root / 'candidate.txt'
        self.output = root / 'approved.txt'
        self.baseline = pins.requirements(pins.DESKTOP.read_bytes(), baseline=True)
        self.lines = [f'{name}=={version} --hash=sha256:' + '1' * 64 for name, version in self.baseline.items()]

    def invoke(self, raw, *, approved=None, success=False):
        self.candidate.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest() if approved is None else approved
        with redirect_stdout(io.StringIO()) as output:
            status = pins.main([str(self.candidate), '--approved-sha256', digest, '--out', str(self.output)])
        self.assertEqual(status, 0 if success else 1)
        result = json.loads(output.getvalue())
        self.assertIs(result['policy_checked'], success)
        return result

    def test_baseline_size_checked_before_reading(self):
        for raw in (b'', b'x' * (pins.MAX_LOCK + 1)):
            self.candidate.write_bytes(raw)
            with mock.patch.object(pins.metadata, 'read_checked_input') as read:
                with self.assertRaisesRegex(ValueError, 'invalid desktop requirements size'):
                    pins.desktop_versions(self.candidate)
                read.assert_not_called()

    def test_exact_snapshot_not_an_install_claim(self):
        raw = ('\r\n'.join(self.lines) + '\r\n').encode()
        result = self.invoke(raw, success=True)
        self.assertEqual(result['versions'], self.baseline)
        self.assertFalse(result['wheels_checked'])
        self.assertFalse(result['native_install_tested'])
        self.assertEqual(self.output.read_bytes(), raw)
        self.invoke(b'\n'.join(raw.splitlines()))
        self.assertEqual(self.output.read_bytes(), raw)

    def test_missing_extra_and_non_pin_syntax_rejected(self):
        for lines in [self.lines[:-1], self.lines * 2, self.lines + ['--no-index'], self.lines + ['-r nested.txt'],
                      self.lines + ['other==1 --hash=sha256:' + '2' * 64],
                      [self.lines[0].split(' ')[0], *self.lines[1:]],
                      [self.lines[0] + " ; sys_platform == 'darwin'", *self.lines[1:]]]:
            with self.subTest(lines=len(lines)):
                self.invoke('\n'.join(lines).encode())
                self.assertFalse(self.output.exists())

    def test_even_digest_approved_version_drift_fails(self):
        for name, version in self.baseline.items():
            with self.subTest(package=name):
                changed = '\n'.join(self.lines).replace(name + '==' + version, name + '==0')
                result = self.invoke(changed.encode())
                self.assertIn('differ', result['error'])
                self.assertFalse(self.output.exists())

    def test_digest_binds_raw_bytes_and_rejects_invalid_inputs(self):
        raw = '\n'.join(self.lines).encode()
        for digest in ('', '0' * 64, hashlib.sha256(raw + b'\n').hexdigest()):
            self.invoke(raw, approved=digest)
        for data in (b'', b'\xff', b' ' * (pins.MAX_LOCK + 1), pins.DESKTOP.read_bytes()):
            self.invoke(data)
        self.assertFalse(self.output.exists())

    def test_checked_bytes_survive_candidate_replacement(self):
        raw = '\n'.join(self.lines).encode()
        write = pins.metadata.write_exclusive

        def replace(path, content, mode):
            self.candidate.write_bytes(b'changed')
            write(path, content, mode)

        with mock.patch.object(pins.metadata, 'write_exclusive', side_effect=replace):
            self.invoke(raw, success=True)
        self.assertEqual(self.output.read_bytes(), raw)


if __name__ == '__main__':
    unittest.main()
