"""Replay a single independently signed manifest through Java and .NET."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from test_toolchains import require_tools


INTEGRATIONS = Path(__file__).resolve().parents[1] / 'integrations'


def signed_fixture(root):
    data = b'offline release\n'
    (root / 'app.txt').write_bytes(data)
    manifest = {
        'schema_version': '1.0', 'algorithm': 'sha256', 'file_count': 1, 'total_bytes': len(data),
        'files': [{'path': 'app.txt', 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}],
    }
    canonical = (json.dumps(manifest, indent=2) + '\n').encode()
    (root / 'nrea-manifest.json').write_bytes(canonical)
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return public, {
        'algorithm': 'ed25519', 'public_key': public,
        'manifest_sha256': hashlib.sha256(canonical).hexdigest(), 'signature': key.sign(canonical).hex(),
    }


class ManagedEnvelopes(unittest.TestCase):
    def test_schema_version(self):
        require_tools('JDK and .NET SDK', 'java', 'javac', 'dotnet')
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            root = work / 'release'
            root.mkdir()
            public, envelope = signed_fixture(root)
            subprocess.run(['javac', '-proc:none', '-encoding', 'UTF-8', '-d', work,
                            INTEGRATIONS / 'java/NreaManifestVerifier.java'], check=True, timeout=60)
            env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1',
                       DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='true')
            output = work / 'out'
            subprocess.run(['dotnet', 'build', INTEGRATIONS / 'dotnet/NreaVerifierDemo', '-c', 'Release',
                            '--disable-build-servers', '-p:NuGetAudit=false', '--source', work,
                            '--artifacts-path', work / 'build', '--output', output],
                           env=env, check=True, timeout=120)
            commands = {
                'java': ['java', '-cp', work, 'NreaManifestVerifier', root, '--public-key-hex', public,
                         '--require-signature', '--json'],
                'dotnet': ['dotnet', output / 'NreaVerifierDemo.dll', root, '--json'],
            }
            for version in ('1.0', '', '1.1', '2.0', 1, None):
                candidate = dict(envelope, schema_version=version)
                (root / 'nrea-manifest.sig.json').write_text(json.dumps(candidate), encoding='utf-8')
                valid = version == '1.0'
                for name, command in commands.items():
                    with self.subTest(runtime=name, version=version):
                        result = subprocess.run(command, env=env, capture_output=True, timeout=20)
                        self.assertEqual(result.returncode, int(not valid))
                        report = json.loads(result.stdout)
                        if name == 'java':
                            self.assertIs(report['signature_trusted'], valid)
                            self.assertIs(report['signature_ok'], valid)
                            self.assertIs(report['ok'], valid)
                            issues = report['issues']
                        else:
                            self.assertIsNone(report['SignatureTrusted'])
                            self.assertIs(report['SignatureVerified'], None if valid else False)
                            self.assertIs(report['Ok'], valid)
                            issues = report['Issues']
                        if not valid:
                            self.assertTrue(any(issue.get('kind', issue.get('Kind')) == 'signature_invalid'
                                                and 'schema_version' in issue.get('detail', issue.get('Detail'))
                                                for issue in issues))


if __name__ == '__main__':
    unittest.main()
