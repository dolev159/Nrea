#!/usr/bin/env python3
"""Fail closed when NREA version sources disagree.

Compares the workspace version with crate manifests, Cargo.lock, installer and
release-verifier defaults, CHANGELOG, README references, an optional Git tag,
and optional CLI `--version` / `doctor --json` output.

Usage (from the repository root):
    python3 scripts/check-version-consistency.py
    python3 scripts/check-version-consistency.py --tag v2.0.0-rc.1 --binary ./target/release/nrea
    python3 scripts/check-version-consistency.py --release --tag "$GITHUB_REF_NAME"
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None


VERSION_CORE = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
PRERELEASE = r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
STABLE_TAG = re.compile(rf"^v{VERSION_CORE}$")
RELEASE_TAG = re.compile(rf"^v{VERSION_CORE}{PRERELEASE}$")
VERSION_NUM = re.compile(rf"^{VERSION_CORE}{PRERELEASE}$")
CHANGELOG_RELEASE = re.compile(rf"^## \[({VERSION_CORE}{PRERELEASE})\]")
README_LATEST = re.compile(
    rf"latest release,\s*\[`v({VERSION_CORE})`\]",
    re.IGNORECASE,
)
README_STABLE = re.compile(
    rf"latest stable release(?: is)?,?\s*\[`v({VERSION_CORE})`\]",
    re.IGNORECASE,
)
README_PRERELEASE = re.compile(
    rf"(?:current )?prerelease(?: candidate)?(?: is)?,?\s*\[`v({VERSION_CORE}{PRERELEASE})`\]",
    re.IGNORECASE,
)
README_CLI = re.compile(rf"`nrea --version` prints `nrea ({VERSION_CORE}{PRERELEASE})`")
README_DEFAULT = re.compile(rf"default to `v({VERSION_CORE}{PRERELEASE})`")
LOCK_PACKAGE = re.compile(r'^name = "([^"]+)"\nversion = "([^"]+)"', re.MULTILINE)
SHELL_DEFAULT = re.compile(r'^DEFAULT_VERSION="(v[^"]+)"\s*$', re.MULTILINE)
SHELL_VERSION = re.compile(r'^VERSION="(v[^"]+)"\s*$', re.MULTILINE)
PS_VERSION = re.compile(r'\[string\]\$Version\s*=\s*"(v[^"]+)"')
HELP_DEFAULT = re.compile(rf"default:\s*(v{VERSION_CORE}{PRERELEASE})")


class Checker:
    def __init__(self, root: Path):
        self.root = root
        self.errors: list[str] = []
        self.notes: list[str] = []

    def fail(self, message: str) -> None:
        self.errors.append(message)

    def read(self, relative: str) -> str | None:
        path = self.root / relative
        if not path.is_file():
            self.fail(f"missing required file: {relative}")
            return None
        return path.read_text(encoding="utf-8")

    def expect(self, source: str, actual: str | None, expected: str) -> None:
        if actual is None:
            self.fail(f"{source}: version not found (expected {expected})")
            return
        if actual != expected:
            self.fail(f"version mismatch: {source} has {actual!r}, expected {expected!r}")


def load_toml(path: Path) -> dict:
    if tomllib is None:
        raise RuntimeError("Python 3.11+ is required (tomllib)")
    with path.open("rb") as handle:
        return tomllib.load(handle)


def normalize_tag(value: str) -> str:
    text = value.strip()
    if text.startswith("refs/tags/"):
        text = text[len("refs/tags/") :]
    if VERSION_NUM.fullmatch(text):
        text = "v" + text
    return text


def workspace_version(checker: Checker) -> str | None:
    cargo = checker.root / "Cargo.toml"
    if not cargo.is_file():
        checker.fail("missing required file: Cargo.toml")
        return None
    try:
        data = load_toml(cargo)
    except Exception as exc:  # noqa: BLE001 - fail closed on parse errors
        checker.fail(f"Cargo.toml could not be parsed: {exc}")
        return None
    version = (
        data.get("workspace", {}).get("package", {}).get("version")
        or data.get("package", {}).get("version")
    )
    if not isinstance(version, str) or not VERSION_NUM.fullmatch(version):
        checker.fail(
            f"Cargo.toml workspace version is missing or not MAJOR.MINOR.PATCH[-PRERELEASE]: {version!r}"
        )
        return None
    members = data.get("workspace", {}).get("members") or []
    if not members:
        checker.fail("Cargo.toml workspace.members is empty")
    checker.notes.append(f"workspace Cargo.toml version {version}")
    return version


def check_members(checker: Checker, version: str) -> None:
    cargo = load_toml(checker.root / "Cargo.toml")
    members = cargo.get("workspace", {}).get("members") or []
    seen = set()
    for member in members:
        manifest = checker.root / member / "Cargo.toml"
        if not manifest.is_file():
            checker.fail(f"missing member manifest: {member}/Cargo.toml")
            continue
        try:
            data = load_toml(manifest)
        except Exception as exc:  # noqa: BLE001
            checker.fail(f"{member}/Cargo.toml could not be parsed: {exc}")
            continue
        package = data.get("package") or {}
        name = package.get("name") or member
        seen.add(name)
        pkg_version = package.get("version")
        if isinstance(pkg_version, dict) and pkg_version.get("workspace") is True:
            pass
        elif pkg_version == version:
            pass
        else:
            checker.fail(
                f"version mismatch: {member}/Cargo.toml package version {pkg_version!r}, expected {version!r} or version.workspace = true"
            )
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            deps = data.get(section) or {}
            if not isinstance(deps, dict):
                continue
            for dep_name, spec in deps.items():
                if not str(dep_name).startswith("nrea-"):
                    continue
                dep_version = None
                if isinstance(spec, str):
                    dep_version = spec
                elif isinstance(spec, dict):
                    dep_version = spec.get("version")
                if dep_version is None:
                    continue
                if dep_version != version:
                    checker.fail(
                        f"version mismatch: {member}/Cargo.toml {section}.{dep_name} version {dep_version!r}, expected {version!r}"
                    )
    crates_dir = checker.root / "crates"
    if crates_dir.is_dir():
        for manifest in sorted(crates_dir.glob("*/Cargo.toml")):
            data = load_toml(manifest)
            name = (data.get("package") or {}).get("name")
            if name and name not in seen and name.startswith("nrea-"):
                checker.fail(f"crate {name} is present under crates/ but missing from workspace.members")


def check_lockfile(checker: Checker, version: str) -> None:
    text = checker.read("Cargo.lock")
    if text is None:
        return
    found = {}
    for name, pkg_version in LOCK_PACKAGE.findall(text):
        if name.startswith("nrea-"):
            found[name] = pkg_version
    if not found:
        checker.fail("Cargo.lock contains no nrea-* packages")
        return
    for name, pkg_version in sorted(found.items()):
        checker.expect(f"Cargo.lock package {name}", pkg_version, version)


def first_match(pattern: re.Pattern[str], text: str) -> str | None:
    match = pattern.search(text)
    return match.group(1) if match else None


def check_installers_and_verifiers(checker: Checker, tag: str) -> None:
    checks = (
        ("scripts/install.sh", SHELL_DEFAULT, "DEFAULT_VERSION"),
        ("scripts/verify-release.sh", SHELL_VERSION, "VERSION"),
        ("scripts/install.ps1", PS_VERSION, "$Version"),
        ("install.ps1", PS_VERSION, "$Version"),
        ("scripts/verify-release.ps1", PS_VERSION, "$Version"),
    )
    for relative, pattern, label in checks:
        text = checker.read(relative)
        if text is None:
            continue
        checker.expect(f"{relative} {label}", first_match(pattern, text), tag)
        help_tag = first_match(HELP_DEFAULT, text)
        if help_tag is not None:
            checker.expect(f"{relative} help default", help_tag, tag)

    root_install = checker.read("install.sh")
    if root_install is not None:
        hardcoded = re.findall(rf"v{VERSION_CORE}{PRERELEASE}", root_install)
        unexpected = [item for item in hardcoded if item != tag]
        if unexpected:
            checker.fail(
                f"version mismatch: install.sh hard-codes {unexpected[0]!r}, expected delegation to scripts/install.sh default {tag!r}"
            )
        if "scripts/install.sh" not in root_install:
            checker.fail("install.sh must delegate to scripts/install.sh")


def check_changelog(checker: Checker, version: str) -> None:
    text = checker.read("CHANGELOG.md")
    if text is None:
        return
    released = None
    for line in text.splitlines():
        match = CHANGELOG_RELEASE.match(line)
        if match:
            released = match.group(1)
            break
    checker.expect("CHANGELOG.md top released entry", released, version)


def is_prerelease(version: str) -> bool:
    return "-" in version


def check_readme(checker: Checker, version: str, tag: str) -> None:
    text = checker.read("README.md")
    if text is None:
        return
    if is_prerelease(version):
        stable = first_match(README_STABLE, text)
        if stable is None:
            checker.fail("README.md does not name the latest stable release")
        prerelease = first_match(README_PRERELEASE, text)
        checker.expect("README.md current prerelease reference", prerelease, version)
    else:
        latest = first_match(README_LATEST, text)
        checker.expect("README.md latest release reference", latest, version)
    cli = first_match(README_CLI, text)
    checker.expect("README.md nrea --version reference", cli, version)
    default = first_match(README_DEFAULT, text)
    if default is not None:
        checker.expect("README.md installer/verifier default reference", default, version)
    if tag not in text:
        checker.fail(f"README.md does not mention current release tag {tag}")
    if f"nrea {version}" not in text:
        checker.fail(f"README.md does not mention CLI version string 'nrea {version}'")
    if "github/v/release/dolev159/Nrea" not in text and "img.shields.io/github/v/release" not in text:
        checker.fail("README.md is missing the GitHub release version badge")


def check_release_metadata_file(checker: Checker, tag: str, version: str) -> None:
    candidates = (
        checker.root / "nrea-release-metadata.json",
        checker.root / "release-assets" / "nrea-release-metadata.json",
    )
    for path in candidates:
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            checker.fail(f"{path.relative_to(checker.root)} is not valid JSON: {exc}")
            continue
        checker.expect(f"{path.relative_to(checker.root)} tag", data.get("tag"), tag)
        checker.expect(f"{path.relative_to(checker.root)} version", data.get("version"), version)


def check_tag(checker: Checker, tag: str | None, expected_tag: str, required: bool) -> None:
    if not tag:
        if required:
            checker.fail(
                "release context requires a Git tag (pass --tag, set NREA_RELEASE_TAG, or run on refs/tags/vMAJOR.MINOR.PATCH[-PRERELEASE])"
            )
        return
    normalized = normalize_tag(tag)
    if not RELEASE_TAG.fullmatch(normalized):
        checker.fail(
            f"Git tag {tag!r} is not a canonical vMAJOR.MINOR.PATCH or prerelease tag"
        )
        return
    checker.expect("Git tag", normalized, expected_tag)


def run_binary(binary: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(binary), *args],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )


def check_binary(checker: Checker, binary: Path, version: str) -> None:
    if not binary.is_file():
        checker.fail(f"binary not found: {binary}")
        return
    version_proc = run_binary(binary, ["--version"])
    output = (version_proc.stdout or "").strip()
    if version_proc.returncode != 0:
        checker.fail(
            f"nrea --version failed with exit {version_proc.returncode}: {(version_proc.stderr or output).strip()}"
        )
    else:
        checker.expect("nrea --version", output, f"nrea {version}")
    import tempfile

    with tempfile.TemporaryDirectory() as temp:
        doctor_path = Path(temp) / "doctor.json"
        doctor_proc = run_binary(binary, ["doctor", "--json", str(doctor_path)])
        if doctor_proc.returncode != 0:
            checker.fail(
                f"nrea doctor --json failed with exit {doctor_proc.returncode}: {(doctor_proc.stderr or doctor_proc.stdout).strip()}"
            )
            return
        if not doctor_path.is_file():
            checker.fail("nrea doctor --json did not write a report")
            return
        try:
            report = json.loads(doctor_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            checker.fail(f"nrea doctor --json wrote invalid JSON: {exc}")
            return
        tool = report.get("tool") if isinstance(report, dict) else None
        actual = tool.get("version") if isinstance(tool, dict) else None
        checker.expect("nrea doctor --json tool.version", actual, version)


def detect_release_tag(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    tagged = os.environ.get("NREA_RELEASE_TAG")
    if tagged:
        return tagged
    ref = os.environ.get("GITHUB_REF", "")
    if ref.startswith("refs/tags/"):
        return os.environ.get("GITHUB_REF_NAME") or ref
    # Pull-request merge refs such as "251/merge" are not release tags.
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=None, help="repository root (default: parent of scripts/)")
    parser.add_argument("--tag", default=None, help="Git tag to require, e.g. v2.0.0-rc.1")
    parser.add_argument("--binary", type=Path, default=None, help="nrea binary whose --version and doctor output must match")
    parser.add_argument("--release", action="store_true", help="require a Git tag and treat this as a release invocation")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = (args.root or Path(__file__).resolve().parent.parent).resolve()
    checker = Checker(root)
    version = workspace_version(checker)
    if version is None:
        report(checker, None, None, args.json)
        return 1
    tag = "v" + version
    check_members(checker, version)
    check_lockfile(checker, version)
    check_installers_and_verifiers(checker, tag)
    check_changelog(checker, version)
    check_readme(checker, version, tag)
    check_release_metadata_file(checker, tag, version)
    release_tag = detect_release_tag(args.tag)
    in_release = args.release or os.environ.get("GITHUB_REF", "").startswith("refs/tags/")
    check_tag(checker, release_tag, tag, required=in_release)
    if args.binary is not None:
        check_binary(checker, args.binary if args.binary.is_absolute() else (Path.cwd() / args.binary), version)
    report(checker, version, tag, args.json)
    return 1 if checker.errors else 0


def report(checker: Checker, version: str | None, tag: str | None, as_json: bool) -> None:
    payload = {
        "ok": not checker.errors,
        "version": version,
        "tag": tag,
        "errors": checker.errors,
        "notes": checker.notes,
    }
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    if checker.errors:
        print("version consistency check FAILED", file=sys.stderr)
        for error in checker.errors:
            print(f"  - {error}", file=sys.stderr)
        return
    print(f"version consistency check PASSED ({tag})")
    for note in checker.notes:
        print(f"  - {note}")


if __name__ == "__main__":
    sys.exit(main())
