"""Independent signed fixture for the Node, Python and optional Java manifest verifier CLIs."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_toolchains import require_tools


INTEGRATIONS = Path(__file__).resolve().parents[1] / "integrations"
VERIFIERS = {
    "node": ["node", INTEGRATIONS / "javascript" / "verify-manifest.mjs"],
    "python": [sys.executable, INTEGRATIONS / "python-verifier" / "verify_manifest.py"],
}


class SignedCounts(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "artifact"
            root.mkdir()
            verifiers = VERIFIERS.copy()
            if os.environ.get("NREA_TEST_JAVA") == "1":
                require_tools("JDK", "java", "javac")
                source = INTEGRATIONS / "java" / "NreaManifestVerifier.java"
                subprocess.run(["javac", "-d", work, source], check=True, timeout=60)
                verifiers["java"] = ["java", "-cp", work, "NreaManifestVerifier"]
            records = []
            for name, data in [("\ue000.bin", b"\x00\xff"), ("\U0001f680.txt", b"")]:
                (root / name).write_bytes(data)
                records.append({"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            manifest = {
                "schema_version": "1.0",
                "algorithm": "sha256",
                "file_count": len(records),
                "total_bytes": sum(entry["size"] for entry in records),
                "files": records,
            }
            canonical = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode()
            private = Ed25519PrivateKey.generate()
            public = private.public_key().public_bytes_raw().hex()
            pin = Path(work) / "public.txt"
            pin.write_text(public, encoding="ascii")
            signature = root / "nrea-manifest.sig.json"
            envelope = {
                "schema_version": "1.0",
                "algorithm": "ed25519",
                "public_key": public,
                "manifest_sha256": hashlib.sha256(canonical).hexdigest(),
                "signature": private.sign(canonical).hex(),
            }
            def encodings(value):
                compact = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                escaped = json.dumps(value, sort_keys=True).replace("/", "\\/")
                pretty = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)
                return [text.encode("utf-8") for text in (compact, escaped, pretty.replace("\n", "\r\n") + "\r\n")]

            signatures = encodings({**envelope, "extension": "optional/🚀"})
            for reverse in (False, True):
                ordered = records[::-1] if reverse else records
                variants = encodings({**manifest, "files": ordered, "extension": "optional/🚀"})
                for layout, wire in enumerate(variants):
                    (root / "nrea-manifest.json").write_bytes(wire)
                    for encoding, encoded in enumerate(signatures):
                        signature.write_bytes(encoded)
                        for name, command in verifiers.items():
                            with self.subTest(verifier=name, reverse=reverse, layout=layout, envelope=encoding):
                                result = subprocess.run(
                                    [*command, root, "--public-key", pin, "--require-signature", "--json"],
                                    capture_output=True, timeout=20,
                                )
                                self.assertEqual(result.returncode, 0, result.stderr)
                                report = json.loads(result.stdout)
                                self.assertIs(report["ok"], True)
                                self.assertIs(report["signature_trusted"], True)
                                self.assertEqual(report["files_verified"], len(records))

            for signed in (True, False):
                options = []
                if signed:
                    signature.write_text(json.dumps(envelope), encoding="utf-8")
                    options = ["--public-key", pin, "--require-signature"]
                else:
                    signature.unlink()
                (root / "nrea-manifest.json").write_bytes(canonical)
                for name, command in VERIFIERS.items():
                    for required in (False, True):
                        with self.subTest(verifier=name, signed=signed, required=required, pin=False):
                            flags = ["--require-signature"] if required else []
                            result = subprocess.run(
                                [*command, root, *flags, "--json"], capture_output=True, timeout=20
                            )
                            self.assertEqual(result.returncode, int(required), result.stderr)
                            report = json.loads(result.stdout)
                            self.assertIs(report["ok"], not required)
                            self.assertIs(report["signature_ok"], True if signed else None)
                            self.assertIsNone(report["signature_trusted"])
                            self.assertEqual(report["files_verified"], len(records))
                            if required:
                                kind = "signature_untrusted" if signed else "unsigned"
                                self.assertEqual([issue["kind"] for issue in report["issues"]], [kind])
                                if signed:
                                    self.assertIn("--public-key", report["issues"][0]["detail"])
                            else:
                                self.assertEqual(report["issues"], [])

                for field in (None, "file_count", "total_bytes"):
                    candidate = {**manifest, "files": records[::-1], "unknown": True}
                    if field:
                        candidate[field] += 1
                    (root / "nrea-manifest.json").write_text(json.dumps(candidate), encoding="utf-8")
                    for name, command in verifiers.items():
                        with self.subTest(verifier=name, signed=signed, field=field):
                            result = subprocess.run(
                                [*command, root, *options, "--json"], capture_output=True, timeout=20
                            )
                            self.assertEqual(result.returncode, 1 if field else 0)
                            report = json.loads(result.stdout)
                            self.assertIs(report["ok"], field is None)
                            self.assertIs(report["manifest_ok"], field is None)
                            if field:
                                self.assertTrue(any(
                                    issue["kind"] == "manifest_invalid" and field in issue["detail"]
                                    for issue in report["issues"]
                                ))
                                self.assertEqual(report["files_verified"], 0)
                                self.assertIsNot(report["signature_trusted"], True)
                            else:
                                self.assertEqual(report["files_verified"], len(records))
                                if signed:
                                    self.assertIs(report["signature_trusted"], True)


if __name__ == "__main__":
    unittest.main()
