#!/usr/bin/env python3
"""Negative and positive tests for scripts/check-version-consistency.py."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts" / "check-version-consistency.py"
VERSION = "1.3.1"
TAG = "v1.3.1"
# Ambient GitHub Actions tag-push variables must not leak into fixture checks.
GIT_REF_ENV = (
    "GITHUB_REF",
    "GITHUB_REF_NAME",
    "GITHUB_REF_TYPE",
    "GITHUB_SHA",
    "NREA_RELEASE_TAG",
)
TAG_PUSH_V2_ENV = {
    "GITHUB_REF": "refs/tags/v2.0.0",
    "GITHUB_REF_TYPE": "tag",
    "GITHUB_REF_NAME": "v2.0.0",
}


def isolated_environ(overrides: dict[str, str] | None = None) -> dict[str, str]:
    """Copy the process environment without ambient CI git-ref variables."""
    merged = os.environ.copy()
    for key in GIT_REF_ENV:
        merged.pop(key, None)
    if overrides:
        merged.update(overrides)
    return merged


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def fake_cli(path: Path, version: str, doctor_version: str | None = None) -> None:
    doctor_version = version if doctor_version is None else doctor_version
    path.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        'if [ "$1" = "--version" ]; then\n'
        f'  echo "nrea {version}"\n'
        "  exit 0\n"
        "fi\n"
        'if [ "$1" = "doctor" ]; then\n'
        '  out=""\n'
        '  while [ "$#" -gt 0 ]; do\n'
        '    if [ "$1" = "--json" ]; then out="$2"; shift 2; continue; fi\n'
        "    shift\n"
        "  done\n"
        f'  printf \'{{"tool":{{"name":"nrea","version":"{doctor_version}"}}}}\\n\' > "$out"\n'
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


class VersionConsistencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.seed()

    def seed(self) -> None:
        write(
            self.root / "Cargo.toml",
            '[workspace]\nmembers = ["crates/nrea-cli"]\n\n[workspace.package]\nversion = "1.3.1"\n',
        )
        write(
            self.root / "crates/nrea-cli/Cargo.toml",
            '[package]\nname = "nrea-cli"\nversion.workspace = true\n\n'
            '[dependencies]\nnrea-core = { path = "../nrea-core", version = "1.3.1" }\n',
        )
        write(
            self.root / "Cargo.lock",
            '[[package]]\nname = "nrea-cli"\nversion = "1.3.1"\n\n'
            '[[package]]\nname = "nrea-core"\nversion = "1.3.1"\n',
        )
        write(self.root / "scripts/install.sh", 'DEFAULT_VERSION="v1.3.1"\n# default: v1.3.1\n')
        write(self.root / "scripts/install.ps1", '[string]$Version = "v1.3.1"\n')
        write(self.root / "install.ps1", '[string]$Version = "v1.3.1"\n')
        write(self.root / "install.sh", 'exec sh "$ROOT/scripts/install.sh" "$@"\n')
        write(self.root / "scripts/verify-release.sh", 'VERSION="v1.3.1"\n# default: v1.3.1;\n')
        write(self.root / "scripts/verify-release.ps1", '[string]$Version = "v1.3.1"\n')
        write(self.root / "CHANGELOG.md", "# Changelog\n\n## [Unreleased]\n\n## [1.3.1] - 2026-12-20\n")
        write(
            self.root / "README.md",
            "[![Release](https://img.shields.io/github/v/release/dolev159/Nrea)](https://github.com/dolev159/Nrea/releases)\n"
            "The latest release, [`v1.3.1`](https://github.com/dolev159/Nrea/releases/tag/v1.3.1), is current.\n"
            "The one-line installers and the release verifier default to `v1.3.1`, and `nrea --version` prints `nrea 1.3.1`.\n",
        )

    def run_checker(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        command = [sys.executable, str(CHECKER), "--root", str(self.root), *args]
        # Isolate ambient GITHUB_REF* by default so tag-push CI cannot make
        # synthetic v1.3.1 / v2.0.0-rc.1 fixtures fail against the live tag.
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=15,
            env=isolated_environ(env),
        )

    def assert_rejected(self, result: subprocess.CompletedProcess[str], needle: str) -> None:
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        combined = result.stdout + result.stderr
        self.assertIn("FAILED", combined)
        self.assertIn(needle, combined)

    def test_consistent_tree_passes(self) -> None:
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASSED", result.stdout)

    def test_real_repository_passes(self) -> None:
        result = subprocess.run(
            [sys.executable, str(CHECKER), "--root", str(ROOT)],
            capture_output=True,
            text=True,
            timeout=20,
            env=isolated_environ(),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_tag_mismatch_is_rejected(self) -> None:
        result = self.run_checker("--release", "--tag", "v1.3.0")
        self.assert_rejected(result, "Git tag")
        self.assertIn("v1.3.0", result.stderr)
        self.assertIn("v1.3.1", result.stderr)

    def test_missing_release_tag_is_rejected(self) -> None:
        result = self.run_checker("--release", env={"GITHUB_REF": "", "GITHUB_REF_NAME": "", "NREA_RELEASE_TAG": ""})
        self.assert_rejected(result, "release context requires a Git tag")

    def test_pull_request_merge_ref_is_not_treated_as_a_release_tag(self) -> None:
        result = self.run_checker(
            env={
                "GITHUB_REF": "refs/pull/251/merge",
                "GITHUB_REF_NAME": "251/merge",
                "NREA_RELEASE_TAG": "",
            }
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_github_tag_ref_is_enforced(self) -> None:
        result = self.run_checker(
            env={
                "GITHUB_REF": "refs/tags/v1.3.0",
                "GITHUB_REF_NAME": "v1.3.0",
                "NREA_RELEASE_TAG": "",
            }
        )
        self.assert_rejected(result, "Git tag")

    def seed_version(self, version: str) -> None:
        tag = "v" + version
        write(
            self.root / "Cargo.toml",
            f'[workspace]\nmembers = ["crates/nrea-cli"]\n\n[workspace.package]\nversion = "{version}"\n',
        )
        write(
            self.root / "crates/nrea-cli/Cargo.toml",
            '[package]\nname = "nrea-cli"\nversion.workspace = true\n\n'
            f'[dependencies]\nnrea-core = {{ path = "../nrea-core", version = "{version}" }}\n',
        )
        write(
            self.root / "Cargo.lock",
            f'[[package]]\nname = "nrea-cli"\nversion = "{version}"\n\n'
            f'[[package]]\nname = "nrea-core"\nversion = "{version}"\n',
        )
        write(self.root / "scripts/install.sh", f'DEFAULT_VERSION="{tag}"\n# default: {tag}\n')
        write(self.root / "scripts/install.ps1", f'[string]$Version = "{tag}"\n')
        write(self.root / "install.ps1", f'[string]$Version = "{tag}"\n')
        write(self.root / "scripts/verify-release.sh", f'VERSION="{tag}"\n# default: {tag};\n')
        write(self.root / "scripts/verify-release.ps1", f'[string]$Version = "{tag}"\n')
        write(self.root / "CHANGELOG.md", f"# Changelog\n\n## [Unreleased]\n\n## [{version}] - 2026-12-20\n")
        write(
            self.root / "README.md",
            "[![Release](https://img.shields.io/github/v/release/dolev159/Nrea)](https://github.com/dolev159/Nrea/releases)\n"
            f"The latest release, [`{tag}`](https://github.com/dolev159/Nrea/releases/tag/{tag}), is current.\n"
            f"The one-line installers and the release verifier default to `{tag}`, and `nrea --version` prints `nrea {version}`.\n",
        )

    def test_fixture_invocations_isolate_ambient_v2_tag_env(self) -> None:
        previous = {key: os.environ.get(key) for key in TAG_PUSH_V2_ENV}
        os.environ.update(TAG_PUSH_V2_ENV)
        try:
            consistent = self.run_checker()
            self.assertEqual(consistent.returncode, 0, consistent.stdout + consistent.stderr)
            self.seed_prerelease()
            prerelease = self.run_checker()
            self.assertEqual(prerelease.returncode, 0, prerelease.stdout + prerelease.stderr)
            self.assertIn("PASSED (v2.0.0-rc.1)", prerelease.stdout)
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_simulated_v2_tag_env_accepts_matching_tree(self) -> None:
        self.seed_version("2.0.0")
        result = self.run_checker(env=TAG_PUSH_V2_ENV)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASSED (v2.0.0)", result.stdout)

    def test_simulated_v2_tag_env_rejects_mismatched_fixture(self) -> None:
        result = self.run_checker(env=TAG_PUSH_V2_ENV)
        self.assert_rejected(result, "Git tag")
        self.assertIn("v2.0.0", result.stderr)
        self.assertIn("v1.3.1", result.stderr)
        self.seed_prerelease()
        prerelease = self.run_checker(env=TAG_PUSH_V2_ENV)
        self.assert_rejected(prerelease, "Git tag")
        self.assertIn("v2.0.0", prerelease.stderr)
        self.assertIn("v2.0.0-rc.1", prerelease.stderr)

    def test_cargo_toml_mismatch_is_rejected(self) -> None:
        write(
            self.root / "Cargo.toml",
            '[workspace]\nmembers = ["crates/nrea-cli"]\n\n[workspace.package]\nversion = "1.2.0"\n',
        )
        result = self.run_checker()
        self.assert_rejected(result, "1.2.0")

    def test_member_dependency_mismatch_is_rejected(self) -> None:
        write(
            self.root / "crates/nrea-cli/Cargo.toml",
            '[package]\nname = "nrea-cli"\nversion.workspace = true\n\n'
            '[dependencies]\nnrea-core = { path = "../nrea-core", version = "1.2.0" }\n',
        )
        result = self.run_checker()
        self.assert_rejected(result, "nrea-core")

    def test_lockfile_mismatch_is_rejected(self) -> None:
        write(self.root / "Cargo.lock", '[[package]]\nname = "nrea-cli"\nversion = "1.2.0"\n')
        result = self.run_checker()
        self.assert_rejected(result, "Cargo.lock")

    def test_cli_output_mismatch_is_rejected(self) -> None:
        binary = self.root / "nrea"
        fake_cli(binary, "1.2.0")
        result = self.run_checker("--binary", str(binary))
        self.assert_rejected(result, "nrea --version")

    def test_doctor_version_mismatch_is_rejected(self) -> None:
        binary = self.root / "nrea"
        fake_cli(binary, "1.3.1", doctor_version="1.2.0")
        result = self.run_checker("--binary", str(binary))
        self.assert_rejected(result, "doctor --json")

    def test_matching_cli_and_doctor_pass(self) -> None:
        binary = self.root / "nrea"
        fake_cli(binary, "1.3.1")
        result = self.run_checker("--binary", str(binary), "--tag", TAG)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_installer_default_mismatch_is_rejected(self) -> None:
        write(self.root / "scripts/install.sh", 'DEFAULT_VERSION="v1.3.0"\n')
        result = self.run_checker()
        self.assert_rejected(result, "scripts/install.sh")

    def test_windows_installer_default_mismatch_is_rejected(self) -> None:
        write(self.root / "install.ps1", '[string]$Version = "v1.2.0"\n')
        result = self.run_checker()
        self.assert_rejected(result, "install.ps1")

    def test_verifier_default_mismatch_is_rejected(self) -> None:
        write(self.root / "scripts/verify-release.sh", 'VERSION="v1.2.0"\n')
        result = self.run_checker()
        self.assert_rejected(result, "scripts/verify-release.sh")

    def test_powershell_verifier_default_mismatch_is_rejected(self) -> None:
        write(self.root / "scripts/verify-release.ps1", '[string]$Version = "v1.3.0"\n')
        result = self.run_checker()
        self.assert_rejected(result, "scripts/verify-release.ps1")

    def test_changelog_mismatch_is_rejected(self) -> None:
        write(self.root / "CHANGELOG.md", "# Changelog\n\n## [Unreleased]\n\n## [1.3.0] - 2026-12-20\n")
        result = self.run_checker()
        self.assert_rejected(result, "CHANGELOG.md")

    def test_readme_mismatch_is_rejected(self) -> None:
        write(
            self.root / "README.md",
            "[![Release](https://img.shields.io/github/v/release/dolev159/Nrea)](https://github.com/dolev159/Nrea/releases)\n"
            "The latest release, [`v1.3.0`](https://github.com/dolev159/Nrea/releases/tag/v1.3.0), is current.\n"
            "`nrea --version` prints `nrea 1.3.0`.\n",
        )
        result = self.run_checker()
        self.assert_rejected(result, "README.md")

    def test_release_metadata_mismatch_is_rejected(self) -> None:
        write(
            self.root / "nrea-release-metadata.json",
            json.dumps({"tag": "v1.2.0", "version": "1.2.0"}),
        )
        result = self.run_checker()
        self.assert_rejected(result, "nrea-release-metadata.json")

    def seed_prerelease(self) -> None:
        write(
            self.root / "Cargo.toml",
            '[workspace]\nmembers = ["crates/nrea-cli"]\n\n[workspace.package]\nversion = "2.0.0-rc.1"\n',
        )
        write(
            self.root / "crates/nrea-cli/Cargo.toml",
            '[package]\nname = "nrea-cli"\nversion.workspace = true\n\n'
            '[dependencies]\nnrea-core = { path = "../nrea-core", version = "2.0.0-rc.1" }\n',
        )
        write(
            self.root / "Cargo.lock",
            '[[package]]\nname = "nrea-cli"\nversion = "2.0.0-rc.1"\n\n'
            '[[package]]\nname = "nrea-core"\nversion = "2.0.0-rc.1"\n',
        )
        write(self.root / "scripts/install.sh", 'DEFAULT_VERSION="v2.0.0-rc.1"\n# default: v2.0.0-rc.1\n')
        write(self.root / "scripts/install.ps1", '[string]$Version = "v2.0.0-rc.1"\n')
        write(self.root / "install.ps1", '[string]$Version = "v2.0.0-rc.1"\n')
        write(self.root / "scripts/verify-release.sh", 'VERSION="v2.0.0-rc.1"\n# default: v2.0.0-rc.1;\n')
        write(self.root / "scripts/verify-release.ps1", '[string]$Version = "v2.0.0-rc.1"\n')
        write(self.root / "CHANGELOG.md", "# Changelog\n\n## [Unreleased]\n\n## [2.0.0-rc.1] - 2026-12-20\n")
        write(
            self.root / "README.md",
            "[![Release](https://img.shields.io/github/v/release/dolev159/Nrea)](https://github.com/dolev159/Nrea/releases)\n"
            "The latest stable release is [`v1.3.1`](https://github.com/dolev159/Nrea/releases/tag/v1.3.1).\n"
            "The current prerelease candidate is [`v2.0.0-rc.1`](https://github.com/dolev159/Nrea/releases/tag/v2.0.0-rc.1).\n"
            "The one-line installers and the release verifier default to `v2.0.0-rc.1`, and `nrea --version` prints `nrea 2.0.0-rc.1`.\n",
        )

    def test_prerelease_tree_passes(self) -> None:
        self.seed_prerelease()
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASSED (v2.0.0-rc.1)", result.stdout)

    def test_prerelease_release_tag_passes(self) -> None:
        self.seed_prerelease()
        result = self.run_checker("--release", "--tag", "v2.0.0-rc.1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_stable_tag_is_rejected_for_prerelease_workspace(self) -> None:
        self.seed_prerelease()
        result = self.run_checker("--release", "--tag", "v1.3.1")
        self.assert_rejected(result, "Git tag")


if __name__ == "__main__":
    unittest.main()
