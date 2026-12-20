#!/usr/bin/env python3
"""Lifecycle tests for the POSIX (and optional PowerShell) NREA installers."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = ROOT / "scripts" / "install.sh"
INSTALL_PS1 = ROOT / "scripts" / "install.ps1"
POSIX = platform.system() in ("Linux", "Darwin") and platform.machine() in (
    "x86_64",
    "amd64",
    "aarch64",
    "arm64",
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_cli(path: Path, version: str, extra: str = "") -> None:
    path.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        f"{extra}"
        'if [ "${1:-}" = "--version" ]; then\n'
        f'  echo "nrea {version}"\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def write_checksum(binary: Path, checksum: Path | None = None) -> Path:
    target = checksum or Path(str(binary) + ".sha256")
    target.write_text(f"{digest(binary)}  {binary.name}\n", encoding="ascii")
    return target


@unittest.skipUnless(POSIX, "POSIX installer lifecycle tests require Linux or macOS")
class PosixInstallerLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.bindir = self.root / "bin"
        self.bindir.mkdir()
        self.dest = self.bindir / "nrea"

    def run_install(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["sh", str(INSTALL_SH), "--install-dir", str(self.bindir), *args],
            capture_output=True,
            text=True,
            timeout=20,
            env=dict(os.environ, TMPDIR=str(self.root)),
        )

    def test_fresh_install(self) -> None:
        source = self.root / "nrea-fresh"
        write_cli(source, "1.3.1")
        checksum = write_checksum(source)
        result = self.run_install("--local-binary", str(source), "--local-checksum", str(checksum), "--version", "v1.3.1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.dest.is_file())
        self.assertEqual(self.dest.read_bytes(), source.read_bytes())
        self.assertIn("SHA-256 checksum verified", result.stdout)
        self.assertIn("does not prove publisher authenticity", result.stdout)
        self.assertIn("Installed:", result.stdout)

    def test_upgrade_replaces_previous_binary(self) -> None:
        first = self.root / "nrea-v1"
        second = self.root / "nrea-v2"
        write_cli(first, "1.3.0")
        write_cli(second, "1.3.1")
        write_checksum(first)
        write_checksum(second)
        initial = self.run_install("--local-binary", str(first), "--version", "v1.3.0")
        self.assertEqual(initial.returncode, 0, initial.stderr)
        upgraded = self.run_install("--local-binary", str(second), "--version", "v1.3.1")
        self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
        self.assertEqual(self.dest.read_bytes(), second.read_bytes())
        version = subprocess.check_output([str(self.dest), "--version"], text=True).strip()
        self.assertEqual(version, "nrea 1.3.1")

    def test_reinstall_same_version(self) -> None:
        source = self.root / "nrea-same"
        write_cli(source, "1.3.1")
        write_checksum(source)
        first = self.run_install("--local-binary", str(source), "--version", "v1.3.1")
        self.assertEqual(first.returncode, 0, first.stderr)
        second = self.run_install("--local-binary", str(source), "--version", "v1.3.1")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self.dest.read_bytes(), source.read_bytes())

    def test_offline_install_from_archive_and_checksum(self) -> None:
        archive_dir = self.root / "offline"
        archive_dir.mkdir()
        machine = platform.machine()
        asset = "nrea-linux-x86_64" if machine in ("x86_64", "amd64") else "nrea-linux-aarch64"
        if platform.system() == "Darwin":
            asset = "nrea-macos-x86_64" if machine in ("x86_64", "amd64") else "nrea-macos-aarch64"
        binary = archive_dir / asset
        write_cli(binary, "1.3.1")
        checksum = archive_dir / (asset + ".sha256")
        write_checksum(binary, checksum)
        result = self.run_install(
            "--offline",
            "--archive",
            str(archive_dir),
            "--checksum",
            str(checksum),
            "--version",
            "v1.3.1",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.dest.read_bytes(), binary.read_bytes())

    def test_offline_refuses_missing_checksum(self) -> None:
        source = self.root / "nrea-offline"
        write_cli(source, "1.3.1")
        result = self.run_install("--offline", "--local-binary", str(source), "--version", "v1.3.1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum", result.stderr.lower())
        self.assertFalse(self.dest.exists())

    def test_failed_install_preserves_previous_binary(self) -> None:
        good = self.root / "nrea-good"
        bad = self.root / "nrea-bad"
        write_cli(good, "1.3.1")
        write_checksum(good)
        installed = self.run_install("--local-binary", str(good), "--version", "v1.3.1")
        self.assertEqual(installed.returncode, 0, installed.stderr)
        previous = self.dest.read_bytes()
        write_cli(bad, "1.3.1", extra="exit 9\n")
        write_checksum(bad)
        failed = self.run_install("--local-binary", str(bad), "--version", "v1.3.1")
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(self.dest.read_bytes(), previous)
        self.assertNotIn("Installed:", failed.stdout)

    def test_checksum_mismatch_preserves_previous_binary(self) -> None:
        good = self.root / "nrea-good"
        bad = self.root / "nrea-bad"
        write_cli(good, "1.3.1")
        write_cli(bad, "1.3.1")
        write_checksum(good)
        installed = self.run_install("--local-binary", str(good), "--version", "v1.3.1")
        self.assertEqual(installed.returncode, 0, installed.stderr)
        previous = self.dest.read_bytes()
        bad_sum = self.root / "bad.sha256"
        bad_sum.write_text(("0" * 64) + "  nrea\n", encoding="ascii")
        failed = self.run_install("--local-binary", str(bad), "--local-checksum", str(bad_sum), "--version", "v1.3.1")
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("mismatch", failed.stderr.lower())
        self.assertEqual(self.dest.read_bytes(), previous)

    def test_requested_version_mismatch_is_rejected(self) -> None:
        source = self.root / "nrea-wrong"
        write_cli(source, "1.2.0")
        write_checksum(source)
        result = self.run_install("--local-binary", str(source), "--version", "v1.3.1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("version mismatch", result.stderr)
        self.assertFalse(self.dest.exists())

    def test_invalid_requested_version_is_rejected(self) -> None:
        result = self.run_install("--version", "latest")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exact requested version", result.stderr)

    def test_signed_metadata_accepts_trusted_key_and_rejects_tampering(self) -> None:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        except ImportError:
            self.skipTest("cryptography is required for signed metadata tests")
        sys_path_scripts = str(ROOT / "scripts")
        if sys_path_scripts not in __import__("sys").path:
            __import__("sys").path.insert(0, sys_path_scripts)
        import release_metadata

        source = self.root / "nrea-signed"
        write_cli(source, "1.3.1")
        checksum = write_checksum(source)
        machine = platform.machine()
        asset = "nrea-linux-x86_64" if machine in ("x86_64", "amd64") else "nrea-linux-aarch64"
        if platform.system() == "Darwin":
            asset = "nrea-macos-x86_64" if machine in ("x86_64", "amd64") else "nrea-macos-aarch64"
        private = Ed25519PrivateKey.generate()
        public_pem = self.root / "trusted.pub.pem"
        public_pem.write_bytes(
            private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        )
        digest_hex = digest(source)
        metadata = release_metadata.build_metadata(
            [{"name": asset, "size": source.stat().st_size, "sha256": digest_hex}],
            "v1.3.1",
            private,
            issued_utc="2026-12-20T00:00:00Z",
        )
        metadata_path = self.root / "nrea-release-metadata.json"
        metadata_path.write_bytes(release_metadata.serialize_metadata(metadata))
        ok = self.run_install(
            "--local-binary",
            str(source),
            "--local-checksum",
            str(checksum),
            "--version",
            "v1.3.1",
            "--metadata",
            str(metadata_path),
            "--metadata-public-key",
            str(public_pem),
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("Signed release metadata verified", ok.stdout)
        previous = self.dest.read_bytes()
        tampered = json.loads(metadata_path.read_text(encoding="utf-8"))
        tampered["signature"] = "0" * 128
        metadata_path.write_text(json.dumps(tampered), encoding="utf-8")
        bad = self.run_install(
            "--local-binary",
            str(source),
            "--local-checksum",
            str(checksum),
            "--version",
            "v1.3.1",
            "--metadata",
            str(metadata_path),
            "--metadata-public-key",
            str(public_pem),
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(self.dest.read_bytes(), previous)

    def test_metadata_without_trust_root_is_rejected(self) -> None:
        source = self.root / "nrea-meta"
        write_cli(source, "1.3.1")
        write_checksum(source)
        metadata = self.root / "meta.json"
        metadata.write_text("{}", encoding="utf-8")
        result = self.run_install(
            "--local-binary",
            str(source),
            "--version",
            "v1.3.1",
            "--metadata",
            str(metadata),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("trust root", result.stderr)


@unittest.skipUnless(shutil.which("pwsh") or shutil.which("powershell"), "PowerShell is not installed")
class WindowsInstallerLifecycle(unittest.TestCase):
    def test_powershell_installer_exposes_offline_and_rollback_controls(self) -> None:
        text = INSTALL_PS1.read_text(encoding="utf-8")
        self.assertIn("Previous installation was left unchanged", text)
        self.assertIn("Previous working binary restored", text)
        self.assertIn("-Offline", text)
        self.assertIn("does not prove publisher authenticity", text)
        self.assertIn("Detected platform: windows/x86_64", text)
        self.assertIn("supported: Windows x86_64", text)
        self.assertIn("Get-ReleaseSha256", text)
        root = (ROOT / "install.ps1").read_text(encoding="utf-8")
        self.assertIn('[string]$Version = "v2.1.0"', root)
        self.assertIn("MetadataPublicKey", root)


if __name__ == "__main__":
    unittest.main()
