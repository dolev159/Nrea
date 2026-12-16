#!/usr/bin/env python3
"""Prepare decompiled artifacts for the .NET functional reconstruction benchmark.

This is a deterministic, stdlib-only preparation script. It never calls a paid
LLM service and never modifies the source fixture.

Pipeline (default):
  1. Create a temporary protected build:
       nrea protect fixtures/dotnet-demo/artifacts/release --output <WORK>/protected
  2. Create an Obfuscar-obfuscated build from the protected build:
       nrea harden <WORK>/protected --output <WORK>/obfuscated \
         --adapter dotnet-obfuscar --target Nrea.Demo.dll \
         --tool-dir tools/.tools/obfuscar
  3. Decompile <WORK>/<variant>/Nrea.Demo.dll with ILSpy CLI (`ilspycmd`) to C#.
  4. Write analysis artifact directories under benchmarks/raw/dotnet-reconstruction/:
       <variant>/Decompiled.cs
       <variant>/README.md
       <variant>/metadata.json
     and a combined metrics file:
       benchmarks/raw/dotnet-reconstruction/metrics.json

Paths that could identify the local machine/user (repo root, home directory,
temporary work directory, C:\\Users\\<name>) are scrubbed from decompiler output
before it is written. The script fails if any personal-path pattern remains.

`--emit-only` skips the nrea protect/harden steps and re-decompiles an existing
work directory (or explicit --protected-dir/--obfuscated-dir inputs). This is
useful to re-emit a specific obfuscated build: Obfuscar's string encryption uses
fresh random identifiers/keys per run, so obfuscated hashes vary between fresh
builds even though the protected build and structural metrics are stable.

The private Obfuscar mapping archive (`*-private/Mapping.txt`) is read only to
record aggregate "do mapping names appear in the decompiled text" metrics. It is
never copied into emitted evidence.

Requirements:
  - built CLI: target/release/nrea.exe (cargo build --release -p nrea-cli)
  - Obfuscar tool dir: tools/.tools/obfuscar (Obfuscar.GlobalTool 3.0.2)
  - ILSpy CLI (MIT): dotnet tool install ilspycmd --tool-path tools/.tools/ilspycmd
    (observed version: ilspycmd 11.3.0.10298, ICSharpCode.Decompiler 11.3.0.10298)

Examples:
  python scripts/dotnet-reconstruct-prep.py
  python scripts/dotnet-reconstruct-prep.py --out-dir benchmarks/raw/dotnet-reconstruction
  python scripts/dotnet-reconstruct-prep.py --work-dir C:\\Temp\\nrea-recon-build
  python scripts/dotnet-reconstruct-prep.py --emit-only --work-dir C:\\Temp\\nrea-recon-build
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE = "fixtures/dotnet-demo/artifacts/release"
DEFAULT_OUT_DIR = "benchmarks/raw/dotnet-reconstruction"
DEFAULT_TOOL_DIR = "tools/.tools/obfuscar"
DEFAULT_ILSPY_DIR = "tools/.tools/ilspycmd"
TARGET_ASSEMBLY = "Nrea.Demo.dll"

# Same known identifier/constant lists as scripts/analyze-dotnet-metadata.py.
KNOWN_IDENTIFIERS = [
    "Program", "PricingEngine", "Entitlements", "ComputeQuote", "VolumeRateBps",
    "Fingerprint", "Has", "BaseSeatPriceCents", "VolumeTierTwoThreshold",
    "VolumeTierThreeThreshold", "VolumeTierTwoBps", "VolumeTierThreeBps",
    "LoyaltyBonusBps", "AnnualBonusBps", "MaxDiscountBps", "Quote", "PlanRanks",
    "FeatureRanks", "GetOption", "HasFlag", "SubtotalCents", "DiscountRateBps",
    "DiscountCents", "TotalCents",
]
KNOWN_CONSTANTS = [
    "pricing.engine", "audit.export", "sso.saml", "custom.contracts",
    "starter", "pro", "enterprise",
]

GUID_RE = re.compile(
    r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"
)
WINDOWS_USER_PATH_RE = re.compile(r"(?i)[A-Z]:\\{1,2}Users\\{1,2}")
WINDOWS_USER_PATH_SLASH_RE = re.compile(r"(?i)[A-Z]:/{1,2}Users/{1,2}")
POSIX_USER_PATH_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])/(?:home|Users)/[^/\s\"'<>]+")


class PrepError(RuntimeError):
    pass


def resolve_path(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = REPO_ROOT / path
    return path.resolve()


def display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return "<EXTERNAL>/" + path.name


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def decode_console_bytes(raw: bytes) -> tuple[str, str]:
    """Decode subprocess output that may be UTF-8 or BOM-prefixed UTF-16."""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16"), "utf-16-with-bom"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8-with-bom"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        try:
            return raw.decode("utf-16-le"), "utf-16-le"
        except UnicodeDecodeError:
            return raw.decode("latin-1"), "latin-1-fallback"


def run_command(argv: list[str], timeout: int = 180) -> tuple[int, bytes, bytes]:
    try:
        proc = subprocess.run(
            argv,
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise PrepError(f"command not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise PrepError(f"command timed out after {timeout}s: {argv[0]}") from exc
    return proc.returncode, proc.stdout, proc.stderr


def default_nrea_path() -> Path:
    exe = REPO_ROOT / "target" / "release" / ("nrea.exe" if os.name == "nt" else "nrea")
    return exe


def default_ilspy_path() -> Path:
    candidates = []
    if os.name == "nt":
        candidates.append(REPO_ROOT / DEFAULT_ILSPY_DIR / "ilspycmd.cmd")
    else:
        candidates.append(REPO_ROOT / DEFAULT_ILSPY_DIR / "ilspycmd")
    candidates.append(REPO_ROOT / DEFAULT_ILSPY_DIR / "ilspycmd.exe")
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    # Also allow a native ilspycmd executable installed elsewhere on PATH.
    found = shutil.which("ilspycmd")
    if found:
        return Path(found).resolve()
    return candidates[0].resolve()


def require_file(path: Path, label: str, hint: str = "") -> None:
    if not path.is_file():
        message = f"{label} not found: {display_path(path)}"
        if hint:
            message += f"\n{hint}"
        raise PrepError(message)


def path_variants(path: Path) -> list[str]:
    raw = str(path)
    variants = {
        raw,
        raw.replace("\\", "/"),
        raw.replace("\\", "\\\\"),
        raw.replace("/", "\\"),
    }
    return sorted((v for v in variants if v), key=len, reverse=True)


def scrub_personal_paths(text: str, repo_root: Path, home: Path, work_dir: Path) -> tuple[str, int]:
    replacements: list[tuple[str, str]] = []
    seen: set[str] = set()
    for path, placeholder in ((work_dir, "<WORK>"), (repo_root, "<REPO>"), (home, "<USERPROFILE>")):
        for variant in path_variants(path):
            key = variant.lower()
            if key in seen:
                continue
            seen.add(key)
            replacements.append((variant, placeholder))
    replacements.sort(key=lambda item: len(item[0]), reverse=True)

    total = 0
    for literal, placeholder in replacements:
        text, count = re.subn(re.escape(literal), placeholder, text, flags=re.IGNORECASE)
        total += count

    generic_patterns = [
        (r"(?i)[A-Z]:\\{1,2}Users\\{1,2}[^\\/\s\"'<>\\]+", "<USERPROFILE>"),
        (r"(?i)[A-Z]:/{1,2}Users/{1,2}[^/\s\"'<>]+", "<USERPROFILE>"),
        (r"(?i)(?<![A-Za-z0-9_])/(?:home|Users)/[^/\s\"'<>]+", "<USERPROFILE>"),
    ]
    for pattern, placeholder in generic_patterns:
        text, count = re.subn(pattern, placeholder, text)
        total += count
    return text, total


def assert_no_personal_paths(
    text: str, label: str, repo_root: Path, home: Path, work_dir: Path | None = None
) -> None:
    lower = text.lower()
    paths = [repo_root, home]
    if work_dir is not None:
        paths.append(work_dir)
    for path in paths:
        for variant in path_variants(path):
            if variant.lower() in lower:
                raise PrepError(f"personal/absolute path remained in {label}")
    if WINDOWS_USER_PATH_RE.search(text) or WINDOWS_USER_PATH_SLASH_RE.search(text):
        raise PrepError(f"Windows user-profile path remained in {label}")
    if POSIX_USER_PATH_RE.search(text):
        raise PrepError(f"POSIX user-profile path remained in {label}")
    if re.search(r"(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]", text) or re.search(
        r"(?<![A-Za-z0-9_])/(?:home|Users|root|tmp|mnt)/", text
    ):
        raise PrepError(f"generic absolute path remained in {label}")


def token_count(text: str, token: str) -> int:
    pattern = r"(?<![A-Za-z0-9_])" + re.escape(token) + r"(?![A-Za-z0-9_])"
    return len(re.findall(pattern, text))


def identifier_metrics(text: str) -> dict:
    ident_counts = {name: token_count(text, name) for name in KNOWN_IDENTIFIERS}
    const_counts = {name: text.count(name) for name in KNOWN_CONSTANTS}
    return {
        "known_identifiers_found": sorted(k for k, v in ident_counts.items() if v > 0),
        "known_identifiers_missing": sorted(k for k, v in ident_counts.items() if v == 0),
        "known_identifier_hits": sum(ident_counts.values()),
        "known_constants_found": sorted(k for k, v in const_counts.items() if v > 0),
        "known_constants_missing": sorted(k for k, v in const_counts.items() if v == 0),
        "known_constant_hits": sum(const_counts.values()),
        "counting_method": (
            "Identifier counts use token boundaries; string-constant counts use substring matches. "
            "Same known lists as scripts/analyze-dotnet-metadata.py."
        ),
    }


def parse_obfuscar_mapping(path: Path) -> tuple[list[tuple[str, str]], list[str]]:
    """Return (renamed type pairs, renamed member target names) from Mapping.txt.

    The mapping file itself is private and is never copied into evidence.
    """
    text = path.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff")
    types: list[tuple[str, str]] = []
    member_targets: list[str] = []
    in_block = False
    type_line_re = re.compile(r"^\[[^\]]+\](.+?) -> \[[^\]]+\](.+?)\s*$")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "{":
            in_block = True
            continue
        if line == "}":
            in_block = False
            continue
        if not in_block:
            match = type_line_re.match(line)
            if match:
                types.append((match.group(1).strip(), match.group(2).strip()))
            continue
        if " -> " in line and "skipped:" not in line:
            target = line.rsplit(" -> ", 1)[1].strip()
            if target and target != "dropped" and not target.startswith("skipped"):
                member_targets.append(target)
    return types, member_targets


def renamed_type_is_declared(text: str, renamed_full_name: str) -> bool:
    if "." in renamed_full_name:
        namespace, short_name = renamed_full_name.rsplit(".", 1)
        ns_pattern = r"(?<![A-Za-z0-9_.])namespace\s+" + re.escape(namespace) + r"(?![A-Za-z0-9_.])"
        if not re.search(ns_pattern, text):
            return False
    else:
        short_name = renamed_full_name
    decl_pattern = (
        r"\b(?:class|struct|record|interface|enum)\s+"
        + re.escape(short_name)
        + r"\b"
    )
    return bool(re.search(decl_pattern, text))


def mapping_metrics(text: str, mapping_path: Path | None) -> dict:
    if mapping_path is None or not mapping_path.is_file():
        return {
            "mapping_archive_available": False,
            "mapping_names_present": None,
            "note": "Obfuscar Mapping.txt was not available; mapping-name presence was not evaluated.",
        }
    types, member_targets = parse_obfuscar_mapping(mapping_path)
    present_types = sorted(
        renamed for _, renamed in types if renamed_type_is_declared(text, renamed)
    )
    unique_members = sorted(set(member_targets))
    present_members = [m for m in unique_members if token_count(text, m) > 0]
    return {
        "mapping_archive_available": True,
        "renamed_types_total": len(types),
        "renamed_type_names_present": present_types,
        "renamed_type_names_present_count": len(present_types),
        "renamed_member_targets_total": len(member_targets),
        "renamed_member_target_names_unique_count": len(unique_members),
        "renamed_member_target_names_present_count": len(present_members),
        "mapping_names_present": bool(present_types),
        "note": (
            "Mapping.txt is private nrea harden output and is not copied into evidence. "
            "Type-name presence checks for the renamed namespace + type declaration; renamed "
            "member targets are single-letter names (A/a/B/b) that collide with ordinary "
            "identifiers, so type-name presence is the meaningful signal."
        ),
    }


def find_mapping_path(work_dir: Path | None, obfuscated_dir: Path) -> Path | None:
    candidates = [
        obfuscated_dir.with_name(obfuscated_dir.name + "-private") / "Mapping.txt",
    ]
    if work_dir is not None:
        candidates.append(work_dir / "obfuscated-private" / "Mapping.txt")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def decompile_assembly(ilspy: Path, assembly: Path) -> tuple[str, dict]:
    require_file(assembly, "assembly to decompile")
    code, stdout, stderr = run_command([str(ilspy), str(assembly)])
    stderr_text, stderr_encoding = decode_console_bytes(stderr)
    if code != 0:
        raise PrepError(
            f"ilspycmd failed with exit code {code} for {display_path(assembly)}: "
            f"{stderr_text.strip()}"
        )
    text, stdout_encoding = decode_console_bytes(stdout)
    if not text.strip():
        raise PrepError(f"ilspycmd produced empty output for {display_path(assembly)}")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n"):
        text += "\n"
    return text, {
        "exit_code": code,
        "stdout_encoding": stdout_encoding,
        "stderr_encoding": stderr_encoding,
        "stderr": stderr_text.strip()[:1000],
    }


def get_ilspy_version(ilspy: Path) -> dict:
    require_file(
        ilspy,
        "ilspycmd",
        "Install ILSpy CLI (MIT): dotnet tool install ilspycmd --tool-path tools/.tools/ilspycmd",
    )
    code, stdout, stderr = run_command([str(ilspy), "--version"])
    text, _ = decode_console_bytes(stdout)
    stderr_text, _ = decode_console_bytes(stderr)
    if code != 0:
        raise PrepError(f"ilspycmd --version failed ({code}): {stderr_text.strip()}")
    tool_version = None
    library_version = None
    for line in text.splitlines():
        line = line.strip()
        if line.lower().startswith("ilspycmd:"):
            tool_version = line.split(":", 1)[1].strip()
        elif line.lower().startswith("icsharpcode.decompiler:"):
            library_version = line.split(":", 1)[1].strip()
    if not tool_version:
        raise PrepError(f"could not parse ilspycmd version from: {text!r}")
    return {
        "tool": "ilspycmd",
        "version": tool_version,
        "library": "ICSharpCode.Decompiler",
        "library_version": library_version or tool_version,
        "license": "MIT",
        "package": "ilspycmd (NuGet .NET tool)",
    }


def variant_readme(
    variant: str,
    source_variant: str,
    description: str,
    artifact_sha256: str,
    decompiler: dict,
    command: str,
) -> str:
    lines = [
        f"# Decompiled .NET analysis artifact: {variant}",
        "",
        f"Variant: {source_variant}.",
        f"Description: {description}",
        "",
        f"- Target assembly: `{TARGET_ASSEMBLY}`",
        f"- Source artifact SHA-256: `{artifact_sha256}`",
        f"- Decompiler: `{decompiler['tool']}` {decompiler['version']} "
        f"({decompiler['library']} {decompiler['library_version']}, {decompiler['license']})",
        f"- Command: `{command}`",
        "- Decompiled output file: `Decompiled.cs`",
        "",
        "Prepared by `scripts/dotnet-reconstruct-prep.py` from the first-party synthetic fixture "
        "`fixtures/dotnet-demo/artifacts/release`. No real secrets are present.",
        "See `metadata.json` for hashes, version details, and path-scrubbing information.",
        "",
    ]
    if variant == "obfuscated":
        lines.extend([
            "Note: this variant was processed by Obfuscar. Symbol names were renamed and string "
            "literals were encrypted, so some identifiers/strings in `Decompiled.cs` may be "
            "unreadable or not directly compilable C#.",
            "",
        ])
    return "\n".join(lines)


def build_variant(
    variant: str,
    assembly_dir: Path,
    out_dir: Path,
    work_dir: Path,
    repo_root: Path,
    home: Path,
    ilspy: Path,
    ilspy_display: str,
    decompiler: dict,
    source_variant: str,
    description: str,
    commands: dict,
    mapping_path: Path | None,
) -> tuple[dict, dict]:
    assembly = assembly_dir / TARGET_ASSEMBLY
    require_file(assembly, f"{variant} target assembly")
    assembly_bytes = assembly.read_bytes()
    assembly_sha = sha256_bytes(assembly_bytes)

    raw_text, decompile_info = decompile_assembly(ilspy, assembly)
    if isinstance(decompile_info.get("stderr"), str):
        decompile_info["stderr"], _ = scrub_personal_paths(
            decompile_info["stderr"], repo_root, home, work_dir
        )
    scrubbed_text, scrub_count = scrub_personal_paths(raw_text, repo_root, home, work_dir)
    decompiled_bytes = scrubbed_text.encode("utf-8")
    decompiled_sha = sha256_bytes(decompiled_bytes)
    line_count = len(scrubbed_text.splitlines())

    decompile_command = f'{ilspy_display} "<WORK>/{variant}/{TARGET_ASSEMBLY}" > Decompiled.cs'
    metadata = {
        "schema_version": "1.0",
        "source_variant": variant,
        "source_variant_description": source_variant,
        "description": description,
        "target_assembly": TARGET_ASSEMBLY,
        "artifact_sha256": assembly_sha,
        "artifact_size_bytes": len(assembly_bytes),
        "decompiler": decompiler,
        "command": decompile_command,
        "commands": commands,
        "decompiled_file": "Decompiled.cs",
        "decompiled_sha256": decompiled_sha,
        "decompiled_bytes": len(decompiled_bytes),
        "decompiled_lines": line_count,
        "output_normalization": (
            "stdout decoded (UTF-8 or BOM-prefixed UTF-16), line endings normalized to LF, "
            "written as UTF-8 without BOM, personal/absolute paths scrubbed"
        ),
        "path_scrub_replacements": scrub_count,
        "decompilation": decompile_info,
    }
    readme = variant_readme(
        variant, source_variant, description, assembly_sha, decompiler, decompile_command
    )

    metrics = {
        "source_variant": variant,
        "artifact_sha256": assembly_sha,
        "artifact_size_bytes": len(assembly_bytes),
        "decompiled": {
            "path": f"{variant}/Decompiled.cs",
            "sha256": decompiled_sha,
            "bytes": len(decompiled_bytes),
            "lines": line_count,
            "path_scrub_replacements": scrub_count,
            "contains_guid_like_identifiers": bool(GUID_RE.search(scrubbed_text)),
        },
        "plaintext": identifier_metrics(scrubbed_text),
        "obfuscar_mapping": mapping_metrics(scrubbed_text, mapping_path),
        "decompilation": decompile_info,
    }

    files = {
        "Decompiled.cs": scrubbed_text,
        "README.md": readme,
        "metadata.json": json.dumps(metadata, indent=2, sort_keys=True) + "\n",
    }
    for filename in list(files):
        files[filename], extra_scrubs = scrub_personal_paths(
            files[filename], repo_root, home, work_dir
        )
        if filename == "metadata.json":
            metadata["path_scrub_replacements"] = (
                int(metadata.get("path_scrub_replacements", 0)) + extra_scrubs
            )
            files[filename] = json.dumps(metadata, indent=2, sort_keys=True) + "\n"
    metrics["decompilation"] = decompile_info
    for filename, content in files.items():
        assert_no_personal_paths(content, f"{variant}/{filename}", repo_root, home, work_dir)

    variant_out = out_dir / variant
    variant_out.mkdir(parents=True, exist_ok=True)
    for filename, content in files.items():
        (variant_out / filename).write_text(content, encoding="utf-8", newline="\n")
    return metrics, {
        "files": {filename: len(content.encode("utf-8")) for filename, content in files.items()},
        "path": variant_out,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--nrea", default=None, help="Path to nrea CLI (default: target/release/nrea[.exe])")
    parser.add_argument("--fixture", default=DEFAULT_FIXTURE, help="Release fixture directory")
    parser.add_argument("--tool-dir", default=DEFAULT_TOOL_DIR, help="Obfuscar tool directory")
    parser.add_argument(
        "--ilspycmd",
        default=None,
        help="Path to ilspycmd executable (default: tools/.tools/ilspycmd/ilspycmd[.cmd])",
    )
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR, help="Output evidence directory")
    parser.add_argument(
        "--work-dir",
        default=None,
        help=(
            "Working directory for protected/obfuscated builds. If omitted, a temporary directory "
            "is used and deleted afterwards. A supplied directory is kept (it may contain the "
            "private obfuscated-private/Mapping.txt archive)."
        ),
    )
    parser.add_argument(
        "--emit-only",
        action="store_true",
        help=(
            "Skip nrea protect/harden; decompile existing builds from --protected-dir/--obfuscated-dir "
            "(default: <WORK>/protected and <WORK>/obfuscated) and emit analysis artifacts/metrics."
        ),
    )
    parser.add_argument("--protected-dir", default=None, help="Existing protected build dir (with --emit-only)")
    parser.add_argument("--obfuscated-dir", default=None, help="Existing obfuscated build dir (with --emit-only)")
    args = parser.parse_args()

    repo_root = REPO_ROOT.resolve()
    home = Path.home().resolve()
    fixture = resolve_path(args.fixture)
    out_dir = resolve_path(args.out_dir)
    nrea = resolve_path(args.nrea) if args.nrea else default_nrea_path().resolve()
    tool_dir = resolve_path(args.tool_dir)
    ilspy = resolve_path(args.ilspycmd) if args.ilspycmd else default_ilspy_path()
    ilspy_display = display_path(ilspy)

    if args.emit_only and args.protected_dir is None and args.obfuscated_dir is None and args.work_dir is None:
        raise PrepError("--emit-only requires --work-dir and/or --protected-dir/--obfuscated-dir")
    if not args.emit_only and (args.protected_dir or args.obfuscated_dir):
        raise PrepError("--protected-dir/--obfuscated-dir are only supported with --emit-only")

    keep_work_dir = args.work_dir is not None
    if args.work_dir is not None:
        work_dir = resolve_path(args.work_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
    else:
        work_dir = Path(tempfile.mkdtemp(prefix="nrea-dotnet-recon-")).resolve()

    protected_dir = (
        resolve_path(args.protected_dir) if args.protected_dir else work_dir / "protected"
    )
    obfuscated_dir = (
        resolve_path(args.obfuscated_dir) if args.obfuscated_dir else work_dir / "obfuscated"
    )

    fixture_display = display_path(fixture)
    tool_dir_display = display_path(tool_dir)
    nrea_display = display_path(nrea)
    commands = {
        "protect": f"{nrea_display} protect {fixture_display} --output <WORK>/protected",
        "harden": (
            f"{nrea_display} harden <WORK>/protected --output <WORK>/obfuscated "
            f"--adapter dotnet-obfuscar --target {TARGET_ASSEMBLY} --tool-dir {tool_dir_display}"
        ),
        "decompile_protected": f'{ilspy_display} "<WORK>/protected/{TARGET_ASSEMBLY}" > Decompiled.cs',
        "decompile_obfuscated": f'{ilspy_display} "<WORK>/obfuscated/{TARGET_ASSEMBLY}" > Decompiled.cs',
    }

    try:
        if not args.emit_only:
            require_file(
                nrea,
                "nrea CLI",
                "Build it with: cargo build --release -p nrea-cli",
            )
            if not fixture.is_dir():
                raise PrepError(f"fixture directory not found: {fixture_display}")
            if not (tool_dir / "obfuscar.console.exe").is_file():
                raise PrepError(
                    f"Obfuscar tool not found in {tool_dir_display}; "
                    "expected tools/.tools/obfuscar/obfuscar.console.exe"
                )

            code, stdout, stderr = run_command(
                [str(nrea), "protect", str(fixture), "--output", str(protected_dir)]
            )
            out_text, _ = decode_console_bytes(stdout)
            err_text, _ = decode_console_bytes(stderr)
            if code != 0:
                raise PrepError(
                    f"nrea protect failed with exit code {code}: {(out_text + err_text).strip()}"
                )

            code, stdout, stderr = run_command(
                [
                    str(nrea), "harden", str(protected_dir),
                    "--output", str(obfuscated_dir),
                    "--adapter", "dotnet-obfuscar",
                    "--target", TARGET_ASSEMBLY,
                    "--tool-dir", str(tool_dir),
                ]
            )
            out_text, _ = decode_console_bytes(stdout)
            err_text, _ = decode_console_bytes(stderr)
            if code != 0:
                raise PrepError(
                    f"nrea harden failed with exit code {code}: {(out_text + err_text).strip()}"
                )
        else:
            require_file(protected_dir / TARGET_ASSEMBLY, "protected target assembly")
            require_file(obfuscated_dir / TARGET_ASSEMBLY, "obfuscated target assembly")

        decompiler = get_ilspy_version(ilspy)
        mapping_path = find_mapping_path(
            work_dir if (args.work_dir is not None or not args.emit_only) else None,
            obfuscated_dir,
        )

        protected_metrics, protected_info = build_variant(
            variant="protected",
            assembly_dir=protected_dir,
            out_dir=out_dir,
            work_dir=work_dir,
            repo_root=repo_root,
            home=home,
            ilspy=ilspy,
            ilspy_display=ilspy_display,
            decompiler=decompiler,
            source_variant="baseline protected build (`nrea protect` output, no Obfuscar pass)",
            description="Baseline protected release assembly decompiled with ILSpy CLI.",
            commands=commands,
            mapping_path=mapping_path,
        )
        obfuscated_metrics, obfuscated_info = build_variant(
            variant="obfuscated",
            assembly_dir=obfuscated_dir,
            out_dir=out_dir,
            work_dir=work_dir,
            repo_root=repo_root,
            home=home,
            ilspy=ilspy,
            ilspy_display=ilspy_display,
            decompiler=decompiler,
            source_variant="Obfuscar-obfuscated build (`nrea harden --adapter dotnet-obfuscar`)",
            description=(
                "Obfuscar-obfuscated release assembly decompiled with ILSpy CLI; symbol names "
                "and string literals may be renamed/encrypted."
            ),
            commands=commands,
            mapping_path=mapping_path,
        )

        metrics = {
            "schema_version": "1.0",
            "generated_by": "scripts/dotnet-reconstruct-prep.py",
            "fixture": fixture_display,
            "target_assembly": TARGET_ASSEMBLY,
            "decompiler": decompiler,
            "commands": commands,
            "known_identifier_source": "scripts/analyze-dotnet-metadata.py KNOWN_IDENTIFIERS/KNOWN_CONSTANTS",
            "variants": {
                "protected": protected_metrics,
                "obfuscated": obfuscated_metrics,
            },
            "measurement": (
                "MEASURED (ilspycmd decompilation of real nrea-protected and Obfuscar-obfuscated "
                "assemblies; token/substring scan of decompiled C# text)"
            ),
            "reproducibility": {
                "script_deterministic": True,
                "protected_decompiled_bit_reproducible": True,
                "obfuscated_decompiled_bit_reproducible": False,
                "note": (
                    "No timestamps or absolute work paths are written. The protected build and its "
                    "decompiled text are reproducible across runs. Obfuscar 3.0.2 string encryption "
                    "generates fresh random GUID-like type names and encrypted byte data per run, so "
                    "the obfuscated assembly/decompiled text hashes vary while byte/line counts and "
                    "identifier-exposure counts are stable. Use --emit-only with --work-dir to "
                    "re-emit a specific obfuscated build."
                ),
            },
            "limitations": [
                "Decompiler-assisted benchmark: measures what a human/LLM with an ILSpy decompiler can reconstruct, not raw byte-only reverse engineering.",
                "Obfuscar renames symbols and encrypts strings; decompiled obfuscated C# contains non-compilable identifiers and encrypted string stubs even though arithmetic/logic may remain readable.",
                "Absence of plaintext identifiers/constants in decompiled text does not prove logic cannot be reconstructed.",
                "The private Obfuscar Mapping.txt is not copied into evidence; mapping metrics are aggregate presence counts only.",
            ],
        }
        metrics_text = json.dumps(metrics, indent=2, sort_keys=True) + "\n"
        metrics_text, _ = scrub_personal_paths(metrics_text, repo_root, home, work_dir)
        assert_no_personal_paths(metrics_text, "metrics.json", repo_root, home, work_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "metrics.json").write_text(metrics_text, encoding="utf-8", newline="\n")

        for variant, info, m in (
            ("protected", protected_info, protected_metrics),
            ("obfuscated", obfuscated_info, obfuscated_metrics),
        ):
            print(
                f"{variant}: wrote {display_path(info['path'])}/Decompiled.cs "
                f"({m['decompiled']['bytes']} bytes, {m['decompiled']['lines']} lines)"
            )
        print(f"metrics: wrote {display_path(out_dir / 'metrics.json')}")
        print(
            "known identifiers found: "
            f"protected={len(protected_metrics['plaintext']['known_identifiers_found'])}/{len(KNOWN_IDENTIFIERS)}, "
            f"obfuscated={len(obfuscated_metrics['plaintext']['known_identifiers_found'])}/{len(KNOWN_IDENTIFIERS)}"
        )
        print(
            "known constants found: "
            f"protected={len(protected_metrics['plaintext']['known_constants_found'])}/{len(KNOWN_CONSTANTS)}, "
            f"obfuscated={len(obfuscated_metrics['plaintext']['known_constants_found'])}/{len(KNOWN_CONSTANTS)}"
        )
        return 0
    finally:
        if not keep_work_dir and work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PrepError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
