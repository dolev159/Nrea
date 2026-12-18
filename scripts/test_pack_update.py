"""Verify complete and partially applied updates using the first-party Godot packs."""

import hashlib
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


ROOT = Path(__file__).resolve().parents[1]
VERIFIERS = {
    'node': ['node', ROOT / 'integrations/javascript/verify-manifest.mjs'],
    'python': [sys.executable, ROOT / 'integrations/python-verifier/verify_manifest.py'],
}


def inventory(data, private, public):
    record = {'path': 'game.pck', 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
    manifest = {
        'schema_version': '1.0', 'algorithm': 'sha256', 'file_count': 1,
        'total_bytes': len(data), 'files': [record],
    }
    canonical = (json.dumps(manifest, indent=2) + '\n').encode()
    envelope = {
        'schema_version': '1.0', 'algorithm': 'ed25519', 'public_key': public,
        'manifest_sha256': hashlib.sha256(canonical).hexdigest(),
        'signature': private.sign(canonical).hex(),
    }
    return canonical, json.dumps(envelope).encode()


class PackUpdate(unittest.TestCase):
    def test_update_states(self):
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes_raw().hex()
        packs = [(ROOT / 'fixtures/godot-demo' / folder / 'game.pck').read_bytes()
                 for folder in ('release', 'format4')]
        self.assertNotEqual(*packs)
        snapshots = [inventory(pack, private, public) for pack in packs]
        with TemporaryDirectory() as directory:
            release = Path(directory) / 'staged'
            release.mkdir()
            pin = Path(directory) / 'public.txt'
            pin.write_text(public, encoding='ascii')
            for payload, manifest, envelope in product(range(2), repeat=3):
                (release / 'game.pck').write_bytes(packs[payload])
                (release / 'nrea-manifest.json').write_bytes(snapshots[manifest][0])
                (release / 'nrea-manifest.sig.json').write_bytes(snapshots[envelope][1])
                intact = payload == manifest
                signed = manifest == envelope
                for name, command in VERIFIERS.items():
                    with self.subTest(verifier=name, state=(payload, manifest, envelope)):
                        result = subprocess.run(
                            [*command, release, '--public-key', pin, '--require-signature', '--json'],
                            capture_output=True, timeout=20,
                        )
                        self.assertEqual(result.returncode, 0 if intact and signed else 1)
                        report = json.loads(result.stdout)
                        self.assertTrue(report['manifest_ok'])
                        self.assertEqual(report['files_verified'], int(intact))
                        self.assertEqual(report['files_modified'], int(not intact))
                        self.assertIs(report['signature_ok'], signed)
                        self.assertIs(report['signature_trusted'] is True, signed)
                        self.assertIs(report['ok'], intact and signed)


if __name__ == '__main__':
    unittest.main()
