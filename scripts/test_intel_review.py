"""Test detached approvals with disposable keys and inert wheel fixtures."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import intel_review as review
from test_review_intel_payload import build_wheel, LEGACY


class IntelReview(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.wheel = root / 'cryptography-51.0.1-cp311-abi3-macosx_13_0_x86_64.whl'
        self.digest = build_wheel(self.wheel)
        self.other = root / 'second' / self.wheel.name
        self.other.parent.mkdir()
        self.other.write_bytes(self.wheel.read_bytes())
        self.lock = root / 'candidate.txt'
        self.lock.write_bytes(review.intel_wheel_lock.candidate(self.wheel, self.digest))
        self.request = root / 'request.json'
        self.signature = root / 'review.sig'
        self.public = root / 'reviewer.pem'
        self.key = Ed25519PrivateKey.generate()
        self.public.write_bytes(self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        self.args = [str(self.wheel), str(self.other), '--lock', str(self.lock), '--commit', 'a' * 40]
        self.prepare = ['--request', str(self.request)]
        self.verify = ['--signature', str(self.signature), '--reviewer-key', str(self.public)]
        self.assertEqual(self.invoke(self.prepare), {'signature_verified': False})
        self.signature.write_bytes(self.key.sign(self.request.read_bytes()))

    def invoke(self, options, expected=0):
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            self.assertEqual(review.main(self.args + options), expected)
        if expected:
            self.assertEqual(output.getvalue(), '')
        else:
            return json.loads(output.getvalue())

    def test_recompute_not_trust_request(self):
        raw = self.request.read_bytes()
        self.invoke(self.prepare, 1)
        self.assertEqual(self.request.read_bytes(), raw)
        self.request.unlink()
        result = self.invoke(self.verify)
        self.assertTrue(result['signature_verified'])
        self.assertEqual(result['wheel_sha256'], self.digest)
        self.assertEqual(result['lock_sha256'], hashlib.sha256(self.lock.read_bytes()).hexdigest())

    def test_matching_rebuilds_and_lock_are_not_a_payload_review(self):
        for options in ({'stale': True}, {'extra': 'another.dylib'}, {'commands': LEGACY + LEGACY}):
            with self.subTest(options=options):
                digest = build_wheel(self.wheel, **options)
                self.other.write_bytes(self.wheel.read_bytes())
                self.lock.write_bytes(review.intel_wheel_lock.candidate(self.wheel, digest))
                self.request.unlink(missing_ok=True)
                self.invoke(self.prepare, 1)
                self.assertFalse(self.request.exists())
                with patch.object(review, 'verify') as verify:
                    self.invoke(self.verify, 1)
                    verify.assert_not_called()

    def test_wrong_signer_truncated_or_appended_signature(self):
        signed = self.signature.read_bytes()
        for raw in (signed[:-1], signed + b'!', Ed25519PrivateKey.generate().sign(self.request.read_bytes())):
            self.signature.write_bytes(raw)
            self.invoke(self.verify, 1)

    def test_source_pin_and_commit_are_bound(self):
        with patch.object(review.intel_build_input, 'SHA256', 'b' * 64):
            self.invoke(self.verify, 1)
        for commit in ('b' * 40, 'main', 'a' * 7):
            self.args[-1] = commit
            self.invoke(self.verify, 1)

    def test_lock_drift_even_with_same_versions(self):
        self.lock.write_bytes(self.lock.read_bytes().replace(self.digest.encode(), b'0' * 64))
        self.invoke(self.verify, 1)

    def test_changed_or_aliased_second_build(self):
        self.other.write_bytes(b'changed')
        self.invoke(self.verify, 1)
        self.args[1] = self.args[0]
        self.invoke(self.verify, 1)

    def test_no_partial_verification_options(self):
        for options in (self.verify[:2], self.prepare + self.verify[2:], self.prepare + self.verify):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                review.main(self.args + options)


if __name__ == '__main__':
    unittest.main()
