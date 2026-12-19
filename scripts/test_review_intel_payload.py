"""Inert Intel wheel review fixtures, never installed or executed."""
import base64
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import review_intel_payload as review


BUILD = struct.pack('<6I', 0x32, 24, 1, 13 << 16, 0, 0)
LEGACY = struct.pack('<4I', 0x24, 16, 0x0a0f00, 0)


def extension(commands=BUILD, count=1, subtype=3):
    return bytes.fromhex('cffaedfe07000001') + struct.pack('<6I', subtype, 8, count, len(commands), 0, 0) + commands


def build_wheel(path, commands=BUILD, *, stale=False, extra=None):
    dist = 'cryptography-51.0.1.dist-info/'
    files = {review.EXTENSION: extension(commands), dist + 'METADATA': b'Name: cryptography\nVersion: 51.0.1\n',
             dist + 'WHEEL': b'Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: cp311-abi3-macosx_13_0_x86_64\n',
             'cryptography/module.py': b'inert'}
    if extra:
        files[extra] = b'other'
    rows = []
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, raw in files.items():
            archive.writestr(name, b'other' if stale and name.endswith('.py') else raw)
            digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
            rows.append(f'{name},sha256={digest},{len(raw)}\n')
        archive.writestr(dist + 'RECORD', ''.join(rows) + dist + 'RECORD,,\n')
    return hashlib.sha256(path.read_bytes()).hexdigest()


class IntelReview(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = root / 'cryptography-51.0.1-cp311-abi3-macosx_13_0_x86_64.whl'

    def invoke(self, digest, success=False):
        with redirect_stdout(io.StringIO()) as output:
            code = review.main([str(self.path), '--expected-sha256', digest])
        self.assertEqual(code, 0 if success else 1)
        result = json.loads(output.getvalue())
        self.assertIs(result['payload_checked'], success)
        self.assertFalse(result['approved'])
        self.assertNotIn(str(self.path), output.getvalue())
        return result

    def test_deployment_and_inventory_do_not_grant_approval(self):
        for command, version in [(BUILD, '13.0.0'), (LEGACY, '10.15.0')]:
            result = self.invoke(build_wheel(self.path, command), True)
            self.assertEqual(result['minimum_macos'], version)
            self.assertEqual(result['files_verified'], 4)

    def test_pin_before_parser(self):
        build_wheel(self.path)
        with patch.object(zipfile, 'ZipFile') as parser:
            self.invoke('0' * 64)
            parser.assert_not_called()

    def test_non_extension_record_and_extra_libraries(self):
        self.invoke(build_wheel(self.path, stale=True))
        for name in ('other.SO', 'provider.dylib'):
            self.invoke(build_wheel(self.path, extra=name))

    def test_incompatible_minimum_platform_and_tool_count(self):
        for platform, version, tools in [(1, 0x0d0001, 0), (2, 0x0d0000, 0), (1, 0x0d0000, 1)]:
            self.invoke(build_wheel(self.path, struct.pack('<6I', 0x32, 24, platform, version, 0, tools)))

    def test_command_boundaries_duplicates_and_cpu(self):
        for data in (extension(BUILD + LEGACY, 2), extension(LEGACY, 2), extension(BUILD + LEGACY),
                     extension(BUILD, subtype=8), extension(BUILD[:-1]), extension(bytes(8)),
                     extension(struct.pack('<II', 0x25, 8) + LEGACY, 2), extension(struct.pack('<II', 1, 8))):
            with self.assertRaises(ValueError):
                review.deployment(data)

    def test_bad_archive_and_unreviewed_names(self):
        self.path.write_bytes(b'not zip')
        self.invoke(hashlib.sha256(self.path.read_bytes()).hexdigest())
        for name in ('arm64', '13_00_x86_64', '13_1_x86_64'):
            self.path = self.path.with_name(f'cryptography-51.0.1-cp311-abi3-macosx_{name}.whl')
            self.invoke(build_wheel(self.path))


if __name__ == '__main__':
    unittest.main()
