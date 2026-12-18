"""Inert ZIP fixtures only. No code from a wheel is imported or run."""
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile

import intel_wheel_lock as locks


class IntelWheelLock(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.wheel = root / 'cryptography-51.0.1-cp311-abi3-macosx_13_0_x86_64.whl'
        self.output = root / 'requirements.txt'
        self.make_wheel()

    def make_wheel(self, header='cffaedfe07000001', extra=False):
        with zipfile.ZipFile(self.wheel, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('cryptography/hazmat/bindings/_rust.abi3.so', bytes.fromhex(header))
            if extra:
                archive.writestr('other.so', b'')
        self.digest = hashlib.sha256(self.wheel.read_bytes()).hexdigest()

    def run_cli(self, success=False):
        with redirect_stdout(io.StringIO()) as output:
            result = locks.main([str(self.wheel), '--approved-sha256', self.digest, '--out', str(self.output)])
        self.assertEqual(result, 0 if success else 1)
        data = json.loads(output.getvalue())
        self.assertIs(data['candidate'], success)
        return data

    def test_candidate_only_and_no_overwrite(self):
        result = self.run_cli(True)
        raw = self.output.read_bytes()
        self.assertEqual(raw.decode().splitlines(), [locks.CFFI, f'{locks.CRYPTO} --hash=sha256:{self.digest}', locks.PARSER])
        self.assertEqual(result['lock_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertFalse(result['resolved'])
        self.assertFalse(result['native_install_tested'])
        self.run_cli()
        self.assertEqual(self.output.read_bytes(), raw)

    def test_arm_truncated_or_extra_extension(self):
        for header in ('cffaedfe0c000001', 'cffaedfe', ''):
            self.make_wheel(header)
            self.run_cli()
        self.make_wheel(extra=True)
        self.run_cli()
        self.assertFalse(self.output.exists())

    def test_version_architecture_and_interpreter(self):
        for old, new in [('51.0.1', '48.0.1'), ('x86_64', 'arm64'), ('cp311', 'cp314'), ('13_0', '16_0')]:
            with self.assertRaisesRegex(ValueError, 'require a reviewed'):
                locks.candidate(self.wheel.with_name(self.wheel.name.replace(old, new)), self.digest)

    def test_hash_checked_before_zip_parser_and_bounded(self):
        with mock.patch.object(zipfile, 'ZipFile') as parser:
            with mock.patch.object(locks, 'MAX_WHEEL', 4):
                self.run_cli()
            self.wheel.write_bytes(b'changed')
            self.run_cli()
            parser.assert_not_called()
        self.digest = hashlib.sha256(b'changed').hexdigest()
        self.run_cli()
        self.assertFalse(self.output.exists())

    def test_baseline_drift_needs_new_review(self):
        with mock.patch.object(Path, 'read_text', return_value='cryptography==52.0.0'):
            self.run_cli()
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
