"""Exercise JDK signature verification with independently signed, temporary fixture JARs."""
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import warnings
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7


HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parents[1] / 'fixtures/java-demo/release/app.jar'


def digest(data):
    return base64.b64encode(hashlib.sha256(data).digest())


def section(name, data):
    return b'Name: ' + name.encode() + b'\r\nSHA-256-Digest: ' + digest(data) + b'\r\n\r\n'


def sign(payload, expired=False, exclude=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'NREA temporary fixture')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .serial_number(x509.random_serial_number()).public_key(key.public_key())
            .not_valid_before(now - datetime.timedelta(days=2))
            .not_valid_after(now + datetime.timedelta(days=-1 if expired else 1))
            .sign(key, hashes.SHA256()))
    sections = {path: section(path, data) for path, data in payload.items()}
    main = b'Manifest-Version: 1.0\r\n\r\n'
    manifest = main + b''.join(sections.values())
    signature = b'Signature-Version: 1.0\r\n'
    if exclude is None:
        signature += b'SHA-256-Digest-Manifest: ' + digest(manifest) + b'\r\n'
    signature += b'SHA-256-Digest-Manifest-Main-Attributes: ' + digest(main) + b'\r\n\r\n'
    signature += b''.join(section(path, data) for path, data in sections.items() if path != exclude)
    block = (pkcs7.PKCS7SignatureBuilder().set_data(signature).add_signer(cert, key, hashes.SHA256())
             .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary,
                                               pkcs7.PKCS7Options.DetachedSignature]))
    return cert.fingerprint(hashes.SHA256()).hex(), {
        'META-INF/MANIFEST.MF': manifest, 'META-INF/DEMO.SF': signature,
        'META-INF/DEMO.RSA': block, **payload,
    }


class JarPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.root = Path(directory.name)
        cls.jar = cls.root / 'fixture.jar'
        compiler = ['javac', '-Xlint:all', '-Werror']
        if os.environ.get('NREA_ECJ_JAR'):
            compiler = ['java', '-jar', os.environ['NREA_ECJ_JAR'], '-21', '-failOnWarning']
        subprocess.run([*compiler, '-proc:none', '-d', str(cls.root), str(HERE / 'NreaJarPolicy.java')],
                       check=True, timeout=60)
        with zipfile.ZipFile(FIXTURE) as source:
            cls.payload = {name: source.read(name) for name in source.namelist() if name.endswith('.class')}
        cls.payload.update({'META-INF/services/demo.Service': b'demo.Main\n', 'empty': b''})
        cls.pin, cls.signed = sign(cls.payload)

    def run_policy(self, files, pin=None, duplicate=False, status=1):
        with zipfile.ZipFile(self.jar, 'w', zipfile.ZIP_DEFLATED) as archive:
            for name, data in files.items():
                archive.writestr(name, data)
            if duplicate:
                with warnings.catch_warnings():
                    warnings.filterwarnings('ignore', message='Duplicate name:')
                    archive.writestr('empty', b'')
        result = subprocess.run(['java', '-cp', str(self.root), 'NreaJarPolicy', str(self.jar),
                                 self.pin if pin is None else pin], capture_output=True,
                                text=True, timeout=20)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        if status == 2:
            self.assertIn('Usage:', result.stderr)
            self.assertEqual(result.stdout, '')
            return
        self.assertEqual(result.stderr, '')
        report = json.loads(result.stdout)
        self.assertEqual(report['ok'], status == 0)
        if status:
            self.assertEqual(set(report), {'ok', 'reason'})
        return report

    def test_signed_jar_keeps_fixture_behavior(self):
        report = self.run_policy(self.signed, self.pin.upper(), status=0)
        self.assertEqual(report['signed_payload_entries'], len(self.payload))
        for jar in (FIXTURE, self.jar):
            result = subprocess.run(['java', '-cp', str(jar), 'demo.Main', '--self-test'],
                                    check=True, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.stdout.strip(), 'PASS 17/17 checks')

    def test_pin_required(self):
        self.run_policy(self.signed, 'invalid', status=2)
        self.assertEqual(self.run_policy(self.signed, '00' * 32)['reason'], 'signer_pin')

    def test_expired_signer(self):
        pin, files = sign(self.payload, expired=True)
        self.assertEqual(self.run_policy(files, pin)['reason'], 'signature_or_certificate')

    def test_unsigned_and_ambiguous_envelopes(self):
        for files in (self.payload, {**self.signed, 'META-INF/EXTRA.SF': b''},
                      {**self.signed, 'META-INF/EXTRA.RSA': b''}):
            self.assertEqual(self.run_policy(files)['reason'], 'signature_layout')

    def test_manifest_membership_does_not_imply_signature_coverage(self):
        pin, files = sign(self.payload, exclude='META-INF/services/demo.Service')
        self.assertEqual(self.run_policy(files, pin)['reason'], 'signer_count')

    def test_empty_archive_is_not_a_signed_release(self):
        pin, files = sign({})
        self.assertEqual(self.run_policy(files, pin)['reason'], 'empty_payload')

    def test_payload_changes(self):
        for name in self.payload:
            with self.subTest(entry=name):
                report = self.run_policy({**self.signed, name: self.payload[name] + b'x'})
                self.assertEqual(report['reason'], 'signature_or_certificate')

    def test_extra_and_deleted_files(self):
        for name in ('extra', 'META-INF/services/extra', 'META-INF/versions/21/demo/Main.class'):
            self.assertEqual(self.run_policy({**self.signed, name: b'x'})['reason'], 'inventory_mismatch')
        missing = self.signed.copy()
        del missing['empty']
        self.assertEqual(self.run_policy(missing)['reason'], 'inventory_mismatch')

    def test_signature_and_manifest_changes(self):
        for name in ('META-INF/DEMO.RSA', 'META-INF/DEMO.SF', 'META-INF/MANIFEST.MF'):
            self.run_policy({**self.signed, name: b'changed'})

    def test_entry_constraints(self):
        self.assertEqual(self.run_policy(self.signed, duplicate=True)['reason'], 'duplicate_entry')
        for name in ('../file', 'nested//file', 'dir\\file', '/file', 'x/./file'):
            self.assertEqual(self.run_policy({**self.signed, name: b''})['reason'], 'entry_name')
        self.assertEqual(self.run_policy({**self.signed, 'dir/': b'x'})['reason'], 'size_limit')
        files = {**self.signed, 'META-INF/DEMO.SF': bytes(1024 * 1024 + 1)}
        self.assertEqual(self.run_policy(files)['reason'], 'size_limit')
        self.assertEqual(self.run_policy({str(index): b'' for index in range(10001)})['reason'],
                         'entry_limit')


if __name__ == '__main__':
    unittest.main()
