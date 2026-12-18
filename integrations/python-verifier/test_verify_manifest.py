#!/usr/bin/env python3
"""Tests for integrations/python-verifier/verify_manifest.py.

Use the real nrea CLI when built, otherwise sign temporary fixtures independently.
Only the explicit Rust interoperability checks require a built binary.
Run: python -m unittest integrations/python-verifier/test_verify_manifest.py
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify_manifest as vm  # noqa: E402

REPO_ROOT = HERE.parent.parent
EXE_NAME = "nrea.exe" if os.name == "nt" else "nrea"
ENV_BIN = os.environ.get("NREA_BIN", "").strip()
NREA_BIN = Path(ENV_BIN) if ENV_BIN else REPO_ROOT / "target" / "release" / EXE_NAME
HAS_NREA = NREA_BIN.is_file()
SCRIPT = HERE / "verify_manifest.py"


def run_nrea(*args: str) -> subprocess.CompletedProcess:
    res = subprocess.run(
        [str(NREA_BIN), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if res.returncode != 0:
        raise AssertionError(f"nrea {args[0]} failed ({res.returncode}): {res.stderr or res.stdout}")
    return res


def sign_python_fixture(source: Path, public_file: Path) -> tuple[str, str]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    records = []
    for path in sorted(source.rglob("*"), key=lambda item: item.relative_to(source).as_posix()):
        if path.is_file():
            data = path.read_bytes()
            records.append({
                "path": path.relative_to(source).as_posix(),
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            })
    manifest = {
        "schema_version": "1.0",
        "algorithm": "sha256",
        "file_count": len(records),
        "total_bytes": sum(record["size"] for record in records),
        "files": records,
    }
    canonical = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode()
    signing = Ed25519PrivateKey.generate()
    public = signing.public_key().public_bytes_raw().hex()
    envelope = {
        "schema_version": "1.0",
        "algorithm": "ed25519",
        "public_key": public,
        "manifest_sha256": hashlib.sha256(canonical).hexdigest(),
        "signature": signing.sign(canonical).hex(),
    }
    (source / "nrea-manifest.json").write_bytes(canonical)
    (source / "nrea-manifest.sig.json").write_bytes(json.dumps(envelope).encode())
    public_file.write_bytes(json.dumps({"public_key": public}).encode())
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    return public, other


class VerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if ENV_BIN and not HAS_NREA:
            raise FileNotFoundError("NREA_BIN must point to a built nrea executable")
        workspace = tempfile.TemporaryDirectory(prefix="nrea-py-verify-")
        cls.addClassCleanup(workspace.cleanup)
        cls.tmp = Path(workspace.name).resolve()
        src = cls.tmp / "src"
        (src / "nested").mkdir(parents=True)
        (src / "app.txt").write_text("hello nrea\n", encoding="utf-8")
        (src / "a-z.txt").write_text("z\n", encoding="utf-8")
        (src / "a-\u00e9.txt").write_text("e\n", encoding="utf-8")
        (src / "unicode-\u00e9.txt").write_text("unicode\n", encoding="utf-8")
        (src / "nested" / "data.bin").write_bytes(bytes([0, 1, 2, 3, 250, 251]))

        key_file = cls.tmp / "signing-key.json"
        cls.public_key_file = cls.tmp / "public-key.json"
        if not HAS_NREA:
            cls.fixture = src
            cls.public_key_hex, cls.other_public_key_hex = sign_python_fixture(src, cls.public_key_file)
            return
        run_nrea("keygen", "--out", str(key_file), "--public-out", str(cls.public_key_file))
        cls.public_key_hex = json.loads(cls.public_key_file.read_text(encoding="utf-8"))["public_key"]

        other_key = cls.tmp / "other-key.json"
        other_pub = cls.tmp / "other-public-key.json"
        run_nrea("keygen", "--out", str(other_key), "--public-out", str(other_pub))
        cls.other_public_key_hex = json.loads(other_pub.read_text(encoding="utf-8"))["public_key"]

        cls.fixture = cls.tmp / "artifact"
        run_nrea("protect", str(src), "--output", str(cls.fixture), "--sign-key", str(key_file))

    def copy_fixture(self, name: str) -> Path:
        dest = self.tmp / name
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(self.fixture, dest)
        return dest

    def run_cli(self, *args: str, env=None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )

    def test_valid_signed_artifact_trusted(self):
        report = vm.verify_artifact(self.fixture, public_key=self.public_key_hex, require_signature=True)
        self.assertTrue(report["ok"], report)
        self.assertTrue(report["manifest_present"])
        self.assertTrue(report["manifest_ok"])
        self.assertTrue(report["signature_present"])
        self.assertIs(report["signature_ok"], True)
        self.assertIs(report["signature_trusted"], True)
        self.assertEqual(report["files_expected"], 5)
        self.assertEqual(report["files_verified"], 5)
        self.assertEqual(report["files_missing"], 0)
        self.assertEqual(report["files_modified"], 0)
        self.assertEqual(report["files_unexpected"], 0)
        self.assertEqual(report["issues"], [])

        via_file = vm.verify_artifact(self.fixture, public_key=str(self.public_key_file), require_signature=True)
        self.assertTrue(via_file["ok"])
        self.assertIs(via_file["signature_trusted"], True)

    def test_readme_publisher_check(self):
        readme = (HERE / "README.md").read_text(encoding="utf-8")
        example = readme.split("## Programmatic use", 1)[1].split("```python\n", 1)[1].split("```", 1)[0]
        for key, expected in [(self.public_key_hex, 0), (self.other_public_key_hex, 1), (None, 2)]:
            with self.subTest(expected=expected):
                args = [sys.executable, "-c", example, str(self.fixture)]
                if key is not None:
                    args.append(key)
                result = subprocess.run(args, cwd=HERE, capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                if key is None:
                    self.assertIn("PUBLIC_KEY", result.stderr)
                elif expected:
                    self.assertIn("signature_invalid", result.stderr)

    def test_canonical_manifest_bytes_match_written_manifest(self):
        manifest_bytes = (self.fixture / "nrea-manifest.json").read_bytes()
        parsed = json.loads(manifest_bytes.decode("utf-8"))
        self.assertEqual(vm.canonical_manifest_bytes(parsed["files"]), manifest_bytes)

    def test_valid_without_trusted_key_is_untrusted(self):
        report = vm.verify_artifact(self.fixture)
        self.assertTrue(report["ok"])
        self.assertIs(report["signature_ok"], True)
        self.assertIsNone(report["signature_trusted"])
        self.assertTrue(any("no trusted" in n for n in report["notes"]))

    def test_modified_file_detected(self):
        d = self.copy_fixture("modified")
        (d / "app.txt").write_text("tampered nrea\n", encoding="utf-8")
        report = vm.verify_artifact(d, public_key=self.public_key_hex)
        self.assertFalse(report["ok"])
        self.assertEqual(report["files_modified"], 1)
        self.assertEqual(report["files_verified"], 4)
        self.assertTrue(any(i["kind"] == "modified" and i["path"] == "app.txt" for i in report["issues"]))

    def test_missing_file_detected(self):
        d = self.copy_fixture("missing")
        (d / "nested" / "data.bin").unlink()
        report = vm.verify_artifact(d, public_key=self.public_key_hex)
        self.assertFalse(report["ok"])
        self.assertEqual(report["files_missing"], 1)
        self.assertTrue(any(i["kind"] == "missing" and i["path"] == "nested/data.bin" for i in report["issues"]))

    def test_unexpected_file_detected_and_metadata_ignored(self):
        d = self.copy_fixture("unexpected")
        (d / "extra.dll").write_text("not listed", encoding="utf-8")
        (d / "nrea-extra-metadata.json").write_text("{}", encoding="utf-8")
        report = vm.verify_artifact(d, public_key=self.public_key_hex)
        self.assertFalse(report["ok"])
        self.assertEqual(report["files_unexpected"], 1)
        self.assertTrue(any(i["kind"] == "unexpected" and i["path"] == "extra.dll" for i in report["issues"]))
        self.assertFalse(any(i["path"].startswith("nrea-") for i in report["issues"]))

    def test_wrong_trusted_key_fails(self):
        report = vm.verify_artifact(
            self.fixture, public_key=self.other_public_key_hex, require_signature=True
        )
        self.assertFalse(report["ok"])
        self.assertIs(report["signature_trusted"], False)
        self.assertTrue(any(i["kind"] == "signature_invalid" for i in report["issues"]))

    def test_tampered_signature_fails(self):
        d = self.copy_fixture("tampered-sig")
        sig_path = d / "nrea-manifest.sig.json"
        env = json.loads(sig_path.read_text(encoding="utf-8"))
        env["signature"] = ("1" if env["signature"][0] == "0" else "0") + env["signature"][1:]
        sig_path.write_text(json.dumps(env, indent=2) + "\n", encoding="utf-8")
        report = vm.verify_artifact(d, public_key=self.public_key_hex, require_signature=True)
        self.assertFalse(report["ok"])
        self.assertIs(report["signature_ok"], False)
        self.assertTrue(any(i["kind"] == "signature_invalid" for i in report["issues"]))

    def reformatted_fixture(self):
        d = self.copy_fixture("reformatted-manifest")
        manifest_path = d / "nrea-manifest.json"
        raw = manifest_path.read_text(encoding="utf-8")
        compact = raw.replace("\n", "").replace("  ", "")
        self.assertNotEqual(compact, raw)
        manifest_path.write_text(compact, encoding="utf-8")
        return d

    def test_reformatted_manifest_still_verifies_over_canonical_bytes(self):
        d = self.reformatted_fixture()
        report = vm.verify_artifact(d, public_key=self.public_key_hex, require_signature=True)
        self.assertTrue(report["ok"], report)
        self.assertIs(report["signature_trusted"], True)

    @unittest.skipUnless(HAS_NREA, "Rust interoperability requires a built nrea CLI")
    def test_rust_verifies_reformatted_manifest(self):
        d = self.reformatted_fixture()
        nrea_res = subprocess.run(
            [
                str(NREA_BIN),
                "verify",
                str(d),
                "--public-key",
                str(self.public_key_file),
                "--require-signature",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(nrea_res.returncode, 0, nrea_res.stdout + nrea_res.stderr)

    def mismatched_fixtures(self):
        for name, mutate in (
            ("file-count", lambda m: m.__setitem__("file_count", m["file_count"] + 1)),
            ("total-bytes", lambda m: m.__setitem__("total_bytes", m["total_bytes"] + 1)),
        ):
            d = self.copy_fixture(f"mismatched-{name}")
            manifest_path = d / "nrea-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            mutate(manifest)
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            yield name, d

    def test_mismatched_counts_and_totals_rejected(self):
        for name, d in self.mismatched_fixtures():
            report = vm.verify_artifact(d)
            self.assertFalse(report["ok"], name)
            self.assertFalse(report["manifest_ok"], name)
            self.assertTrue(any(i["kind"] == "manifest_invalid" for i in report["issues"]), name)

    @unittest.skipUnless(HAS_NREA, "Rust interoperability requires a built nrea CLI")
    def test_rust_rejects_mismatched_counts_and_totals(self):
        for name, d in self.mismatched_fixtures():
            nrea_res = subprocess.run(
                [
                    str(NREA_BIN),
                    "verify",
                    str(d),
                    "--public-key",
                    str(self.public_key_file),
                    "--require-signature",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertNotEqual(nrea_res.returncode, 0, name)
            self.assertIn("manifest_invalid", nrea_res.stdout + nrea_res.stderr, name)

    def test_altered_manifest_fails_signature(self):
        d = self.copy_fixture("altered-manifest")
        manifest_path = d / "nrea-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for rec in manifest["files"]:
            if rec["path"] == "app.txt":
                rec["size"] += 1
                manifest["total_bytes"] += 1
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        report = vm.verify_artifact(d, public_key=self.public_key_hex, require_signature=True)
        self.assertFalse(report["ok"])
        self.assertTrue(report["manifest_ok"])
        self.assertIs(report["signature_ok"], False)

    def test_unsigned_artifact(self):
        d = self.copy_fixture("unsigned")
        (d / "nrea-manifest.sig.json").unlink()
        required = vm.verify_artifact(d, require_signature=True)
        self.assertFalse(required["ok"])
        self.assertFalse(required["signature_present"])
        self.assertTrue(any(i["kind"] == "unsigned" for i in required["issues"]))
        optional = vm.verify_artifact(d)
        self.assertTrue(optional["ok"])
        self.assertIsNone(optional["signature_ok"])

    def test_unsafe_manifest_paths_rejected(self):
        for index, bad in enumerate(
            ["../outside.txt", "/abs.txt", "C:/win.txt", "a\\b.txt", "a/../b.txt", "con.txt", "a\u0085b.txt"]
        ):
            d = self.copy_fixture(f"traversal-{index}")
            manifest_path = d / "nrea-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["files"].insert(0, {"path": bad, "size": 1, "sha256": "0" * 64})
            manifest["file_count"] += 1
            manifest["total_bytes"] += 1
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            report = vm.verify_artifact(d)
            self.assertFalse(report["ok"], bad)
            self.assertFalse(report["manifest_ok"], bad)
            self.assertTrue(
                any(
                    i["kind"] == "manifest_invalid" and "unsafe or invalid path" in i["detail"]
                    for i in report["issues"]
                ),
                f"{bad}: {report['issues']}",
            )
        self.assertFalse(vm.is_safe_manifest_path("a\u0085b.txt"))

    def test_malformed_inputs_fail(self):
        d = self.copy_fixture("malformed-sig")
        (d / "nrea-manifest.sig.json").write_text("{not json", encoding="utf-8")
        report = vm.verify_artifact(d, public_key=self.public_key_hex, require_signature=True)
        self.assertFalse(report["ok"])
        self.assertIs(report["signature_ok"], False)

        d2 = self.copy_fixture("malformed-manifest")
        (d2 / "nrea-manifest.json").write_text("{not json", encoding="utf-8")
        report2 = vm.verify_artifact(d2)
        self.assertFalse(report2["ok"])
        self.assertFalse(report2["manifest_ok"])
        self.assertTrue(any(i["kind"] == "manifest_invalid" for i in report2["issues"]))

        d3 = self.copy_fixture("bad-alg")
        sig_path = d3 / "nrea-manifest.sig.json"
        env = json.loads(sig_path.read_text(encoding="utf-8"))
        env["algorithm"] = "rsa"
        sig_path.write_text(json.dumps(env, indent=2) + "\n", encoding="utf-8")
        report3 = vm.verify_artifact(d3, public_key=self.public_key_hex, require_signature=True)
        self.assertFalse(report3["ok"])
        self.assertIs(report3["signature_ok"], False)

        bad_key = vm.verify_artifact(self.fixture, public_key="not-a-key", require_signature=True)
        self.assertFalse(bad_key["ok"])
        self.assertIs(bad_key["signature_trusted"], False)

    def test_detached_manifest_and_signature_overrides(self):
        d = self.copy_fixture("detached")
        ext_manifest = self.tmp / "detached-manifest.json"
        ext_sig = self.tmp / "detached-sig.json"
        shutil.move(str(d / "nrea-manifest.json"), str(ext_manifest))
        shutil.move(str(d / "nrea-manifest.sig.json"), str(ext_sig))
        report = vm.verify_artifact(
            d,
            public_key=self.public_key_hex,
            require_signature=True,
            manifest_path=ext_manifest,
            signature_path=ext_sig,
        )
        self.assertTrue(report["ok"], report)
        self.assertIs(report["signature_trusted"], True)

    def test_missing_cryptography_dependency_is_clear_error(self):
        with mock.patch.dict(
            sys.modules, {"cryptography.hazmat.primitives.asymmetric.ed25519": None}
        ):
            with self.assertRaises(vm.VerifierDependencyError) as ctx:
                vm.verify_artifact(self.fixture, public_key=self.public_key_hex, require_signature=True)
            self.assertIn("cryptography", str(ctx.exception))

        # CLI must exit 2 with a clear message when cryptography is unavailable.
        shadow = self.tmp / "shadow-crypto"
        pkg = shadow / "cryptography"
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / "__init__.py").write_text(
            'raise ImportError("simulated missing cryptography")\n', encoding="utf-8"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(shadow) + os.pathsep + env.get("PYTHONPATH", "")
        res = self.run_cli(
            str(self.fixture), "--public-key-hex", self.public_key_hex, "--require-signature", env=env
        )
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("cryptography", res.stderr)

    def test_cli_exit_codes_and_json(self):
        ok = self.run_cli(
            str(self.fixture), "--public-key-hex", self.public_key_hex, "--require-signature", "--json"
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        parsed = json.loads(ok.stdout)
        self.assertTrue(parsed["ok"])
        self.assertIs(parsed["signature_trusted"], True)

        bad_dir = self.copy_fixture("cli-bad")
        (bad_dir / "app.txt").write_text("changed", encoding="utf-8")
        bad = self.run_cli(str(bad_dir), "--json")
        self.assertEqual(bad.returncode, 1)
        self.assertFalse(json.loads(bad.stdout)["ok"])

        usage = self.run_cli("--bogus")
        self.assertEqual(usage.returncode, 2)

        missing_dir = self.run_cli(str(self.tmp / "does-not-exist"))
        self.assertEqual(missing_dir.returncode, 2)

        bad_hex = self.run_cli(str(self.fixture), "--public-key-hex", "abc")
        self.assertEqual(bad_hex.returncode, 2)


if __name__ == "__main__":
    unittest.main()
