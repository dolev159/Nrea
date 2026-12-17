import gzip
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_pack as gate


BASE = {'name': 'nrea-fixture', 'version': '1.0.0'}
POLICY = {**BASE, 'files': ['package.json', 'lib/index.js']}


def packed(entries):
    stream = io.BytesIO()
    with tarfile.open(mode='w', fileobj=stream, format=tarfile.USTAR_FORMAT) as archive:
        for name, content in entries:
            member = tarfile.TarInfo(name)
            if content is None:
                member.type = tarfile.SYMTYPE
                member.linkname = 'other'
                archive.addfile(member)
            else:
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
    return gzip.compress(stream.getvalue())


class PackTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.pack = Path(temp.name) / 'release.tgz'
        self.policy = Path(temp.name) / 'review.json'
        self.policy.write_text(json.dumps(POLICY))
        self.entries = [('package/package.json', json.dumps(BASE).encode()), ('package/lib/index.js', b'abc')]
        self.pack.write_bytes(packed(self.entries))

    def check(self):
        return gate.check(self.pack, self.policy)

    def test_pin_detects_same_inventory_and_size(self):
        report = self.check()
        self.assertFalse(report['pin_matched'])
        self.policy.write_text(json.dumps({**POLICY, 'integrity': report['integrity']}))
        self.assertTrue(self.check()['pin_matched'])
        self.pack.write_bytes(packed([self.entries[0], ('package/lib/index.js', b'def')]))
        with self.assertRaisesRegex(gate.Invalid, 'pin_mismatch'):
            self.check()

    def test_inventory_and_lifecycle(self):
        manifest = dict(BASE, version='2.0.0', private=True,
                        scripts={key: 'ignored' for key in ('preinstall', 'install', 'postinstall')})
        self.pack.write_bytes(packed([('package/package.json', json.dumps(manifest).encode()),
                                      ('package/index.js.map', b'{}'), ('package/binding.gyp', b'')]))
        report = self.check()
        self.assertEqual(report['status'], 'findings')
        self.assertEqual(report['findings'], {'private_package': True, 'install_hooks': 3,
                         'binding_gyp': True, 'map_files': 1, 'unexpected_files': 2,
                         'missing_files': 1, 'identity_mismatch': True})

    def test_paths_and_links(self):
        for name in ['package/lib/index.js', 'package/LIB/index.js', 'package/lib', 'other',
                     'package/a/../b', 'package/a\\b', 'package//file', 'package/name:stream']:
            self.pack.write_bytes(packed(self.entries + [(name, b'')]))
            with self.assertRaises(gate.Invalid):
                self.check()
        self.pack.write_bytes(packed(self.entries + [('package/link', None)]))
        with self.assertRaisesRegex(gate.Invalid, 'unsupported_member'):
            self.check()

    def test_strict_metadata(self):
        for raw in [b'{"name":"a","name":"b","version":"1"}', b'{"version":NaN}',
                    b'{"name":"a","version":"1","scripts":[]}', b'{}', b'\xff']:
            self.pack.write_bytes(packed([('package/package.json', raw)]))
            with self.assertRaises(ValueError):
                self.check()
        self.pack.write_bytes(packed(self.entries[1:]))
        with self.assertRaisesRegex(gate.Invalid, 'missing_package_json'):
            self.check()

    def test_policy_typos_and_duplicates(self):
        for changes in [{'integrty': 'typo'}, {'files': ['package.json'] * 2}, {'integrity': None}]:
            self.policy.write_text(json.dumps({**POLICY, **changes}))
            with self.assertRaises(gate.Invalid):
                self.check()

    def test_boundaries(self):
        original = self.pack.read_bytes()
        raw = gzip.decompress(original)
        for damaged in [original[:-1], original + original, gzip.compress(raw + b'x' * 512),
                        gzip.compress(raw[:2048]), gzip.compress(raw[:1023] + b'x' + raw[1024:])]:
            self.pack.write_bytes(damaged)
            with self.assertRaises(gate.Invalid):
                self.check()

    def test_size_and_count_limits(self):
        for key in ('MAX_PACK', 'MAX_TAR', 'MAX_FILES', 'MAX_JSON'):
            with patch.object(gate, key, 1), self.assertRaises(gate.Invalid):
                self.check()

    def test_cli_codes_and_redaction(self):
        for data, code in [(packed(self.entries), 0), (packed(self.entries + [('package/private', b'')]), 1),
                           (b'not gzip', 2), (gzip.compress(b'x' * 1536), 2)]:
            self.pack.write_bytes(data)
            result = subprocess.run([sys.executable, gate.__file__, self.pack, self.policy],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, code)
            self.assertIn('status', json.loads(result.stdout))
            self.assertEqual(result.stderr, '')
            for value in [str(self.pack), 'package/private', BASE['name']]:
                self.assertNotIn(value, result.stdout)


if __name__ == '__main__':
    unittest.main()
