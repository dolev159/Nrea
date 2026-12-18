"""Replay the first-party archive inventory without building or executing an app."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'fixtures'
INTEGRATIONS = ROOT / 'integrations'
ARCHIVES = (
    'android-demo/release/nrea-android-demo.apk',
    'electron-demo/resources/app.asar',
    'godot-demo/release/game.pck',
    'ios-demo/release/nrea-ios-demo.ipa',
    'java-demo/release/app.jar',
    'unreal-demo/release/Game/Content/Paks/Game-Windows.pak',
)


def run_json(command, expected=0):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=20)
    if result.returncode != expected:
        raise AssertionError(f'{Path(command[0]).name}: expected exit {expected}, got {result.returncode}')
    return json.loads(result.stdout)


class ArchiveContract(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.root = self.work / 'release'
        self.canonical = (FIXTURES / 'archive-contract/nrea-manifest.json').read_bytes()
        self.manifest = json.loads(self.canonical)
        records = self.manifest['files']
        self.assertEqual([record['path'] for record in records], list(ARCHIVES))
        self.assertEqual(self.manifest['file_count'], len(ARCHIVES))
        total = 0
        for record, name in zip(records, ARCHIVES, strict=True):
            source = FIXTURES / name
            self.assertFalse(source.is_symlink())
            self.assertTrue(source.is_file())
            with source.open('rb') as stream:
                data = stream.read(8193)
            self.assertLessEqual(len(data), 8192)
            self.assertEqual(record['size'], len(data))
            self.assertEqual(record['sha256'], hashlib.sha256(data).hexdigest(), name)
            total += len(data)
            self.assertLessEqual(total, 32 * 1024)
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        self.assertEqual(total, self.manifest['total_bytes'])

    def test_publisher_rollover(self):
        keys = [Ed25519PrivateKey.generate() for _ in range(2)]
        publishers = [key.public_key().public_bytes_raw().hex() for key in keys]
        self.assertNotEqual(*publishers)
        signatures = [key.sign(self.canonical).hex() for key in keys]
        self.manifest['files'].reverse()
        (self.root / 'nrea-manifest.json').write_text(json.dumps(self.manifest), encoding='utf-8')
        pin = self.work / 'publisher.json'
        for embedded, public in enumerate(publishers):
            for signer, signature in enumerate(signatures):
                envelope = {
                    'schema_version': '1.0', 'algorithm': 'ed25519', 'public_key': public,
                    'manifest_sha256': hashlib.sha256(self.canonical).hexdigest(), 'signature': signature,
                }
                (self.root / 'nrea-manifest.sig.json').write_text(json.dumps(envelope), encoding='utf-8')
                for trusted, expected in enumerate(publishers):
                    pin.write_text(json.dumps({'public_key': expected}), encoding='ascii')
                    valid = embedded == signer == trusted
                    for runtime, verifier in [('node', 'javascript/verify-manifest.mjs'),
                                              (sys.executable, 'python-verifier/verify_manifest.py')]:
                        with self.subTest(verifier=verifier, embedded=embedded, signer=signer, trusted=trusted):
                            report = run_json([runtime, INTEGRATIONS / verifier, self.root, '--json',
                                               '--public-key', pin, '--require-signature'], int(not valid))
                            self.assertIs(report['manifest_ok'], True)
                            self.assertEqual(report['files_verified'], len(ARCHIVES))
                            self.assertIs(report['signature_ok'], valid)
                            self.assertIs(report['signature_trusted'], valid)
                            self.assertIs(report['ok'], valid)
                            self.assertEqual([issue['kind'] for issue in report['issues']],
                                             [] if valid else ['signature_invalid'])

    def test_zip_inventories(self):
        expected = {'.apk': (14, 5030), '.ipa': (12, 3376), '.jar': (7, 12176)}
        for name in ARCHIVES:
            path = self.root / name
            if path.suffix not in expected:
                continue
            with self.subTest(name=name), ZipFile(path) as archive:
                files = [item for item in archive.infolist() if not item.is_dir()]
                self.assertEqual((len(files), sum(item.file_size for item in files)), expected[path.suffix])
                self.assertIsNone(archive.testzip())
                if path.suffix == '.jar':
                    self.assertEqual(sum(item.filename.endswith('.class') for item in files), 3)

    def test_packed_inventories(self):
        report = run_json([sys.executable, INTEGRATIONS / 'electron/verify_asar.py', self.root / ARCHIVES[1]])
        self.assertEqual(report['status'], 'self_consistent')
        self.assertEqual((report['files'], report['blocks'], report['payload_bytes']), (9, 9, 4692))
        pak = run_json(['node', '--input-type=module', '-e', '''
            import { readPakIndex } from './integrations/unreal/scan-unreal.mjs';
            const info = readPakIndex(process.argv[1]);
            console.log(JSON.stringify([info.version, info.entries_total, info.entries_truncated]));
        ''', self.root / ARCHIVES[-1]])
        self.assertEqual(pak, [8, 8, False])

    def test_fixed_signature_envelope(self):
        envelope = json.loads((FIXTURES / 'archive-contract/nrea-manifest.sig.json').read_bytes())
        pin = self.work / 'pin.txt'
        pin.write_text(envelope['public_key'], encoding='ascii')
        self.manifest['files'].reverse()
        (self.root / 'nrea-manifest.json').write_text(json.dumps(self.manifest), encoding='utf-8')
        signature = self.root / 'nrea-manifest.sig.json'
        for version in ('1.0', '', '1.1', '2.0', None, 1):
            valid = version == '1.0'
            signature.write_text(json.dumps(dict(envelope, schema_version=version)), encoding='utf-8')
            for runtime, verifier in [('node', 'javascript/verify-manifest.mjs'),
                                      (sys.executable, 'python-verifier/verify_manifest.py')]:
                with self.subTest(version=version, verifier=verifier):
                    report = run_json([runtime, INTEGRATIONS / verifier, self.root, '--require-signature',
                                       '--public-key', pin, '--json'], int(not valid))
                    self.assertIs(report['ok'], valid)
                    self.assertIs(report['signature_ok'], valid)
                    self.assertIs(report['signature_trusted'], valid)
                    if not valid:
                        self.assertTrue(any(issue['kind'] == 'signature_invalid' and
                                            'schema_version' in issue['detail'] for issue in report['issues']))

    def test_signed_packaging(self):
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes_raw().hex()
        pin = self.work / 'pin.txt'
        pin.write_text(public, encoding='ascii')
        envelope = {
            'schema_version': '1.0', 'algorithm': 'ed25519', 'public_key': public,
            'manifest_sha256': hashlib.sha256(self.canonical).hexdigest(),
            'signature': private.sign(self.canonical).hex(),
        }
        (self.root / 'nrea-manifest.sig.json').write_text(json.dumps(envelope), encoding='utf-8')
        manifest = self.root / 'nrea-manifest.json'
        for case in ('original', 'reordered', 'swapped'):
            if case == 'original':
                manifest.write_bytes(self.canonical)
            elif case == 'reordered':
                self.manifest['files'].reverse()
                manifest.write_bytes(json.dumps(self.manifest, separators=(',', ':')).encode())
            else:
                first = self.root / ARCHIVES[0]
                second = self.root / ARCHIVES[3]
                original = first.read_bytes()
                first.write_bytes(second.read_bytes())
                second.write_bytes(original)
            swapped = case == 'swapped'
            for runtime, verifier in [('node', 'javascript/verify-manifest.mjs'),
                                      (sys.executable, 'python-verifier/verify_manifest.py')]:
                with self.subTest(case=case, verifier=verifier):
                    report = run_json([runtime, INTEGRATIONS / verifier, self.root, '--require-signature',
                                       '--public-key', pin, '--json'], int(swapped))
                    self.assertIs(report['ok'], not swapped)
                    self.assertIs(report['signature_trusted'], True)
                    self.assertEqual(report['files_expected'], 6)
                    self.assertEqual(report['files_verified'], 4 if swapped else 6)
                    self.assertEqual(report['files_modified'], 2 if swapped else 0)
                    modified = sorted(issue['path'] for issue in report['issues'] if issue['kind'] == 'modified')
                    self.assertEqual(modified, [ARCHIVES[0], ARCHIVES[3]] if swapped else [])

    def test_repacked_jar_requires_a_new_inventory(self):
        name = 'java-demo/release/app.jar'
        jar = self.root / name
        with ZipFile(jar) as source:
            files = [(item.filename, source.read(item)) for item in source.infolist() if not item.is_dir()]
        self.assertEqual(len(files), 7)
        (self.root / 'nrea-manifest.json').write_bytes(self.canonical)
        for method in (ZIP_STORED, ZIP_DEFLATED):
            for reverse in (False, True):
                with self.subTest(method=method, reverse=reverse):
                    with ZipFile(jar, 'w') as output:
                        for path, data in (files[::-1] if reverse else files):
                            output.writestr(ZipInfo(path), data, compress_type=method)
                    with ZipFile(jar) as repacked:
                        self.assertEqual(len(repacked.infolist()), len(files))
                        self.assertEqual({path: repacked.read(path) for path in repacked.namelist()}, dict(files))
                    for runtime, verifier in [('node', 'javascript/verify-manifest.mjs'),
                                              (sys.executable, 'python-verifier/verify_manifest.py')]:
                        report = run_json([runtime, INTEGRATIONS / verifier, self.root, '--json'], 1)
                        self.assertIs(report['ok'], False)
                        self.assertEqual(report['files_verified'], len(ARCHIVES) - 1)
                        self.assertEqual(report['files_modified'], 1)
                        self.assertEqual([issue['path'] for issue in report['issues']
                                          if issue['kind'] == 'modified'], [name])


if __name__ == '__main__':
    unittest.main()
