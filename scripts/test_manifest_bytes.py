"""Compare SDK output directly with the Rust filesystem inventory snapshots."""

import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'integrations/python-verifier'))
from verify_manifest import canonical_manifest_bytes


class ManifestBytes(unittest.TestCase):
    def test_shared_snapshots(self):
        for name in ('empty', 'nested'):
            expected = (ROOT / 'fixtures/manifest-contract' / f'{name}.json').read_bytes()
            manifest = json.loads(expected)
            for order in ('forward', 'reverse'):
                with self.subTest(name=name, order=order):
                    self.assertEqual(canonical_manifest_bytes(manifest['files']), expected)
                    result = subprocess.run(
                        ['node', '--input-type=module', '-e', '''
                            import { readFileSync } from 'node:fs';
                            import { canonicalManifestBytes } from './integrations/javascript/verify-manifest.mjs';
                            process.stdout.write(canonicalManifestBytes(JSON.parse(readFileSync(0, 'utf8'))));
                        '''],
                        cwd=ROOT, input=json.dumps(manifest).encode(), stdout=subprocess.PIPE,
                        check=True, timeout=20,
                    )
                    self.assertEqual(result.stdout, expected)
                manifest['files'].reverse()


if __name__ == '__main__':
    unittest.main()
