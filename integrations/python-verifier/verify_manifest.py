#!/usr/bin/env python3
"""NREA application-side manifest verifier for Python 3.12+.

Verifies nrea-manifest.json (file presence, size, SHA-256, unexpected files) and,
when present, nrea-manifest.sig.json (Ed25519 over the canonical manifest bytes).

Canonical manifest bytes (verified against crates/nrea-integrity/src/manifest.rs):
  serde_json::to_string_pretty of the Manifest struct, with files sorted by path
  (UTF-8 byte order), file_count and total_bytes recomputed, followed by "\\n".
  Field order is fixed: schema_version, algorithm, file_count, total_bytes, files;
  each file record is path, size, sha256.

Ed25519 verification requires the optional ``cryptography`` package
(``pip install cryptography``). If it is not installed and a signature must be
checked, the verifier raises ``VerifierDependencyError`` / exits with code 2
instead of silently skipping authenticity.

CLI:
  python verify_manifest.py <artifact-dir> [options]

Exit codes: 0 ok, 1 verification failed, 2 usage/error.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

MANIFEST_FILE = "nrea-manifest.json"
SIGNATURE_FILE = "nrea-manifest.sig.json"
METADATA_PREFIX = "nrea-"

MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_SIGNATURE_BYTES = 1024 * 1024
MAX_KEY_FILE_BYTES = 1024 * 1024
MAX_DEPTH = 32
MAX_FILES = 20_000
MAX_WALK_ENTRIES = 100_000
MAX_TOTAL_BYTES = 4 * 1024 * 1024 * 1024
MAX_PATH_LENGTH = 4096
MAX_ISSUES = 10_000

HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
HEX128 = re.compile(r"^[0-9a-fA-F]{128}$")
WINDOWS_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$")

USAGE = """Usage: python verify_manifest.py <artifact-dir> [options]

Options:
  --manifest <path>          Manifest file (default: <artifact-dir>/nrea-manifest.json)
  --signature <path>         Detached signature envelope (default: <artifact-dir>/nrea-manifest.sig.json)
  --public-key <spec>        Trusted Ed25519 public key: 64-char hex or path to hex/JSON key file
  --public-key-hex <hex>     Trusted Ed25519 public key as 64-char hex
  --require-signature        Require a valid signature and trusted public key
  --json                     Print the verification report as JSON
  -h, --help                 Show this help

For publisher verification, use --require-signature with an independently
trusted --public-key. Prefix paths starting with a dash with ./ (e.g. ./-key.json).

Exit codes: 0 ok, 1 verification failed, 2 usage or IO error.
"""


class VerifierDependencyError(RuntimeError):
    """Raised when the optional ``cryptography`` package is required but missing."""


class ManifestFormatError(ValueError):
    """Raised when manifest or signature JSON is structurally invalid."""


def _load_ed25519():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover - exercised via import mocking in tests
        raise VerifierDependencyError(
            "Python 'cryptography' package is required for Ed25519 verification "
            "(install with: python -m pip install cryptography)"
        ) from exc
    return Ed25519PublicKey, InvalidSignature


def _reject_constant(value: str):
    raise ValueError(f"invalid JSON constant: {value}")


def _reject_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON object key")
        out[key] = value
    return out


def parse_json_strict(data: bytes):
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ManifestFormatError("invalid UTF-8") from exc
    if text.startswith("\ufeff"):
        raise ManifestFormatError("unexpected UTF-8 BOM")
    try:
        return json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (ValueError, RecursionError) as exc:
        raise ManifestFormatError(str(exc)) from exc


def _json_escape(value: str) -> str:
    """Escape a string like serde_json (minimal escapes, raw non-ASCII, lowercase \\u00xx)."""
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        elif 0xD800 <= code <= 0xDFFF:
            raise ManifestFormatError("unpaired surrogate in string")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical_manifest_bytes(files: list[dict]) -> bytes:
    """Canonical manifest bytes matching nrea-integrity canonical_manifest_bytes."""
    sorted_files = sorted(files, key=lambda f: f["path"].encode("utf-8"))
    total_bytes = sum(f["size"] for f in sorted_files)
    lines = [
        "{",
        '  "schema_version": "1.0",',
        '  "algorithm": "sha256",',
        f'  "file_count": {len(sorted_files)},',
        f'  "total_bytes": {total_bytes},',
    ]
    if not sorted_files:
        lines.append('  "files": []')
    else:
        lines.append('  "files": [')
        for index, rec in enumerate(sorted_files):
            lines.append("    {")
            lines.append(f'      "path": {_json_escape(rec["path"])},')
            lines.append(f'      "size": {rec["size"]},')
            lines.append(f'      "sha256": {_json_escape(rec["sha256"])}')
            lines.append("    }" + ("," if index + 1 < len(sorted_files) else ""))
        lines.append("  ]")
    lines.append("}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def is_safe_manifest_path(p) -> bool:
    if not isinstance(p, str) or not p or len(p) > MAX_PATH_LENGTH:
        return False
    if "\\" in p or "\0" in p or ":" in p:
        return False
    if p.startswith("/"):
        return False
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF for ch in p):
        return False
    for seg in p.split("/"):
        if not seg or seg in (".", ".."):
            return False
        if seg.endswith(".") or seg.endswith(" "):
            return False
        base = seg.split(".", 1)[0].rstrip(" ").upper()
        if WINDOWS_RESERVED.match(base):
            return False
    return True


def is_metadata_file(rel_path: str) -> bool:
    return "/" not in rel_path and rel_path.startswith(METADATA_PREFIX)


@contextmanager
def _open_regular(path: Path, label: str):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode):
        raise OSError(f"{label} is not a regular file")

    def check(current, opened=None):
        # Timestamps are compared handle-to-handle only: on Windows a
        # path-based lstat can report stale sub-second times for a file that
        # was just rewritten, which would be a false "changed" report.
        if (not stat.S_ISREG(current.st_mode)
                or not os.path.samestat(before, current)
                or before.st_size != current.st_size
                or (opened is not None
                    and (opened.st_mtime_ns != current.st_mtime_ns
                         or opened.st_ctime_ns != current.st_ctime_ns))):
            raise OSError(f"{label} changed during verification")

    def opener(name, flags):
        return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

    with open(path, "rb", opener=opener) as handle:
        opened = os.fstat(handle.fileno())
        check(opened)
        yield handle, before.st_size
        check(os.fstat(handle.fileno()), opened)
        check(os.lstat(path))


def _read_regular_bounded(path: Path, max_bytes: int, label: str) -> bytes:
    with _open_regular(path, label) as (handle, size):
        if size > max_bytes:
            raise OSError(f"{label} exceeds size limit ({max_bytes} bytes)")
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise OSError(f"{label} exceeds size limit ({max_bytes} bytes)")
    return data


def load_public_key_hex(spec: str) -> str:
    if spec is None:
        raise OSError("public key is missing")
    trimmed = spec.strip()
    if HEX64.match(trimmed):
        return trimmed.lower()
    path = Path(trimmed)
    data = _read_regular_bounded(path, MAX_KEY_FILE_BYTES, "public key file")
    try:
        text = data.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise OSError("public key file is not valid UTF-8") from exc
    if HEX64.match(text):
        return text.lower()
    try:
        parsed = parse_json_strict(data)
    except ManifestFormatError as exc:
        raise OSError(f"cannot parse public key file: {exc}") from exc
    if not isinstance(parsed, dict):
        raise OSError("public key file is not a JSON object")
    key = parsed.get("public_key")
    if not isinstance(key, str):
        raise OSError("public key file has no public_key field")
    key = key.strip()
    if not HEX64.match(key):
        raise OSError("public key is not 64 hex characters (32 bytes)")
    return key.lower()


def _require_non_negative_int(obj: dict, key: str) -> int:
    value = obj.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ManifestFormatError(f"missing or non-integer field: {key}")
    if value > 0xFFFFFFFFFFFFFFFF:
        raise ManifestFormatError(f"integer field out of range: {key}")
    return value


def _parse_manifest(data: bytes, issues: list):
    try:
        parsed = parse_json_strict(data)
    except ManifestFormatError as exc:
        issues.append({"kind": "manifest_invalid", "path": MANIFEST_FILE, "detail": f"cannot parse manifest: {exc}"})
        return None
    if not isinstance(parsed, dict):
        issues.append({"kind": "manifest_invalid", "path": MANIFEST_FILE, "detail": "manifest must be a JSON object"})
        return None
    before = len(issues)
    schema = parsed.get("schema_version")
    if schema != "1.0":
        issues.append(
            {
                "kind": "manifest_invalid",
                "path": MANIFEST_FILE,
                "detail": "unsupported manifest schema_version",
            }
        )
    algorithm = parsed.get("algorithm")
    if algorithm != "sha256":
        issues.append(
            {
                "kind": "manifest_invalid",
                "path": MANIFEST_FILE,
                "detail": "unsupported manifest algorithm",
            }
        )
    try:
        file_count = _require_non_negative_int(parsed, "file_count")
        total_bytes = _require_non_negative_int(parsed, "total_bytes")
    except ManifestFormatError as exc:
        issues.append({"kind": "manifest_invalid", "path": MANIFEST_FILE, "detail": str(exc)})
        return None
    files = parsed.get("files")
    if not isinstance(files, list):
        issues.append({"kind": "manifest_invalid", "path": MANIFEST_FILE, "detail": "manifest files must be an array"})
        return None
    if len(files) > MAX_FILES:
        _add_issue(issues, "manifest_invalid", MANIFEST_FILE, f"manifest exceeds file limit {MAX_FILES}")
        return None
    records = []
    seen = set()
    for index, rec in enumerate(files):
        if len(issues) >= MAX_ISSUES:
            return None
        if not isinstance(rec, dict):
            issues.append(
                {"kind": "manifest_invalid", "path": MANIFEST_FILE, "detail": f"files[{index}] is not an object"}
            )
            continue
        path = rec.get("path")
        if not is_safe_manifest_path(path):
            issues.append(
                {
                    "kind": "manifest_invalid",
                    "path": MANIFEST_FILE,
                    "detail": f"files[{index}] has an unsafe or invalid path",
                }
            )
            continue
        try:
            size = _require_non_negative_int(rec, "size")
        except ManifestFormatError:
            issues.append(
                {
                    "kind": "manifest_invalid",
                    "path": MANIFEST_FILE,
                    "detail": f"files[{index}] ({path}) has an invalid size",
                }
            )
            continue
        sha = rec.get("sha256")
        if not isinstance(sha, str) or not HEX64.fullmatch(sha):
            issues.append(
                {
                    "kind": "manifest_invalid",
                    "path": MANIFEST_FILE,
                    "detail": f"files[{index}] ({path}) has an invalid sha256",
                }
            )
            continue
        if path in seen:
            issues.append(
                {
                    "kind": "manifest_invalid",
                    "path": MANIFEST_FILE,
                    "detail": f"duplicate manifest entry for {path}",
                }
            )
            continue
        seen.add(path)
        records.append({"path": path, "size": size, "sha256": sha})
    if len(issues) == before:
        if file_count != len(records):
            issues.append(
                {
                    "kind": "manifest_invalid",
                    "path": MANIFEST_FILE,
                    "detail": f"manifest file_count {file_count} does not match files length {len(records)}",
                }
            )
        computed_total = sum(rec["size"] for rec in records)
        if computed_total > 0xFFFFFFFFFFFFFFFF:
            issues.append(
                {
                    "kind": "manifest_invalid",
                    "path": MANIFEST_FILE,
                    "detail": "manifest total_bytes overflow",
                }
            )
        elif total_bytes != computed_total:
            issues.append(
                {
                    "kind": "manifest_invalid",
                    "path": MANIFEST_FILE,
                    "detail": f"manifest total_bytes {total_bytes} does not match sum of file sizes {computed_total}",
                }
            )
    if len(issues) != before:
        return None
    return records


def _add_issue(issues: list, kind: str, path: str, detail: str) -> None:
    if len(issues) < MAX_ISSUES:
        issues.append({"kind": kind, "path": path, "detail": detail})


def _walk_files(root_real: Path, issues: list) -> tuple[list[str], bool]:
    rel_paths: list[str] = []
    truncated = False
    remaining = MAX_WALK_ENTRIES

    def incomplete(path: str, detail: str) -> None:
        nonlocal truncated
        truncated = True
        _add_issue(issues, "verification_incomplete", path or ".", detail)

    def visit(directory: Path, rel_prefix: str, depth: int) -> None:
        nonlocal remaining
        entries = []
        try:
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    if not remaining:
                        incomplete(rel_prefix, f"artifact walk exceeded max entries {MAX_WALK_ENTRIES}")
                        return
                    remaining -= 1
                    entry.name.encode("utf-8")
                    entries.append(entry)
        except UnicodeEncodeError:
            incomplete(rel_prefix, "directory contains a non-UTF-8 entry name")
            return
        except OSError:
            incomplete(rel_prefix, "cannot enumerate directory")
            return
        entries.sort(key=lambda entry: entry.name)
        for entry in entries:
            if truncated:
                return
            name = entry.name
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if not rel_prefix and name.lower() == ".git":
                        continue
                    next_depth = depth + 1
                    if next_depth > MAX_DEPTH:
                        incomplete(".", f"artifact walk exceeded max depth {MAX_DEPTH}")
                        return
                    visit(Path(entry.path), rel, next_depth)
                elif entry.is_file(follow_symlinks=False):
                    if is_metadata_file(rel):
                        continue
                    if len(rel_paths) >= MAX_FILES:
                        incomplete(".", f"artifact walk exceeded max files {MAX_FILES}")
                        return
                    real = Path(os.path.realpath(entry.path))
                    if root_real != real and root_real not in real.parents:
                        incomplete(rel, "entry resolved outside the artifact")
                        return
                    rel_paths.append(rel)
            except OSError:
                incomplete(rel, "cannot inspect directory entry")
                return

    visit(root_real, "", 0)
    return rel_paths, truncated


def _hash_file(path: Path, remaining_total: int) -> tuple[int, str]:
    digest = hashlib.sha256()
    counted = 0
    with _open_regular(path, "artifact file") as (handle, size):
        if size > remaining_total:
            raise OverflowError("artifact exceeds max total bytes")
        while True:
            chunk = handle.read(64 * 1024)
            if not chunk:
                break
            counted += len(chunk)
            if counted > remaining_total:
                raise OverflowError("artifact exceeds max total bytes")
            digest.update(chunk)
    return counted, digest.hexdigest()


def _verify_signature(
    result: dict,
    records,
    manifest_bytes,
    sig_path: Path,
    trusted_hex,
    trusted_key_error,
    require_signature: bool,
) -> None:
    issues = result["issues"]
    notes = result["notes"]

    def fail(detail: str) -> None:
        result["signature_ok"] = False
        if trusted_hex is not None:
            result["signature_trusted"] = False
        _add_issue(issues, "signature_invalid", SIGNATURE_FILE, detail)

    if trusted_key_error is not None:
        result["signature_trusted"] = False
        _add_issue(
            issues,
            "signature_invalid",
            SIGNATURE_FILE,
            f"cannot load trusted public key: {trusted_key_error}",
        )

    if not os.path.lexists(sig_path):
        if require_signature:
            _add_issue(
                issues,
                "unsigned",
                SIGNATURE_FILE,
                "policy requires a signed manifest but no signature file was found",
            )
        else:
            notes.append(
                "Manifest is unsigned; integrity only (no authenticity). Use protect --sign-key to sign."
            )
        return
    result["signature_present"] = True
    if records is None or manifest_bytes is None:
        fail("cannot verify signature without a valid manifest")
        return
    try:
        sig_raw = _read_regular_bounded(sig_path, MAX_SIGNATURE_BYTES, "signature")
    except OSError as exc:
        fail(str(exc))
        return
    try:
        env = parse_json_strict(sig_raw)
    except ManifestFormatError as exc:
        fail(f"parse signature: {exc}")
        return
    if not isinstance(env, dict):
        fail("signature envelope must be a JSON object")
        return
    if not isinstance(env.get("schema_version"), str):
        fail("signature envelope has no schema_version")
        return
    if env["schema_version"] != "1.0":
        fail("unsupported signature schema_version")
        return
    if env.get("algorithm") != "ed25519":
        fail("unsupported signature algorithm")
        return
    pk = env.get("public_key")
    if not isinstance(pk, str) or not HEX64.match(pk):
        fail("bad public key hex")
        return
    sig = env.get("signature")
    if not isinstance(sig, str) or not HEX128.match(sig):
        fail("bad signature hex")
        return
    msha = env.get("manifest_sha256")
    if not isinstance(msha, str) or not HEX64.match(msha):
        fail("bad manifest_sha256 hex")
        return

    embedded_hex = pk.lower()
    try:
        canonical = canonical_manifest_bytes(records)
    except (ManifestFormatError, UnicodeEncodeError):
        fail("manifest cannot be canonicalized")
        return
    actual_hash = hashlib.sha256(canonical).hexdigest()
    if actual_hash != msha.lower():
        fail("manifest_sha256 in signature envelope does not match canonical manifest bytes")
        return
    if trusted_hex is not None and trusted_hex != embedded_hex:
        result["signature_trusted"] = False
        fail("signature was made with a different public key than the trusted key")
        return

    Ed25519PublicKey, InvalidSignature = _load_ed25519()
    try:
        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(embedded_hex))
        public_key.verify(bytes.fromhex(sig), canonical)
    except InvalidSignature:
        result["signature_ok"] = False
        if trusted_hex is not None:
            result["signature_trusted"] = False
        _add_issue(issues, "signature_invalid", SIGNATURE_FILE, "Ed25519 signature verification failed")
        return
    except Exception as exc:
        fail(f"bad public key or signature: {exc}")
        return

    result["signature_ok"] = True
    if trusted_hex is not None:
        result["signature_trusted"] = True
    elif trusted_key_error is None and require_signature:
        _add_issue(
            issues, "signature_untrusted", SIGNATURE_FILE,
            "Signature is valid only against the embedded key. Pass --public-key to establish trust.",
        )
    elif trusted_key_error is None:
        result["signature_trusted"] = None
        notes.append(
            "Signature is cryptographically valid against the embedded public key, but no trusted "
            "--public-key was supplied. Pass --public-key to establish trust."
        )


def verify_artifact(
    artifact_dir,
    public_key: str | None = None,
    require_signature: bool = False,
    manifest_path=None,
    signature_path=None,
) -> dict:
    """Verify an artifact directory and return a report dict (mirrors nrea verify)."""
    if not artifact_dir:
        raise ValueError("artifact directory is required")
    root = Path(artifact_dir)
    if root.is_symlink():
        raise OSError("refusing to verify a symlink or reparse point root")
    if not root.is_dir():
        raise OSError(f"artifact directory does not exist: {artifact_dir}")
    root_real = Path(os.path.realpath(root))
    if root_real.parent == root_real:
        raise OSError("refusing to verify a filesystem root")

    manifest_path = Path(manifest_path) if manifest_path is not None else root_real / MANIFEST_FILE
    sig_path = Path(signature_path) if signature_path is not None else root_real / SIGNATURE_FILE

    result = {
        "schema_version": "1.0",
        "ok": False,
        "manifest_present": False,
        "manifest_ok": False,
        "signature_present": False,
        "signature_ok": None,
        "signature_trusted": None,
        "files_expected": 0,
        "files_verified": 0,
        "files_missing": 0,
        "files_modified": 0,
        "files_unexpected": 0,
        "issues": [],
        "notes": [],
    }
    issues = result["issues"]
    notes = result["notes"]

    trusted_hex = None
    trusted_key_error = None
    if public_key is not None and public_key != "":
        try:
            trusted_hex = load_public_key_hex(public_key)
        except Exception as exc:
            trusted_key_error = str(exc)

    manifest_bytes = None
    if not os.path.lexists(manifest_path):
        _add_issue(issues, "manifest_invalid", MANIFEST_FILE, "manifest file is missing")
    else:
        result["manifest_present"] = True
        try:
            manifest_bytes = _read_regular_bounded(manifest_path, MAX_MANIFEST_BYTES, "manifest")
        except OSError as exc:
            _add_issue(issues, "manifest_invalid", MANIFEST_FILE, str(exc))

    records = None
    if manifest_bytes is not None:
        if len(manifest_bytes) == 0:
            _add_issue(issues, "manifest_invalid", MANIFEST_FILE, "manifest file is empty")
        else:
            records = _parse_manifest(manifest_bytes, issues)
    result["manifest_ok"] = records is not None and not any(i["kind"] == "manifest_invalid" for i in issues)

    walk_truncated = False
    if result["manifest_ok"] and records is not None:
        expected = {rec["path"]: rec for rec in records}
        result["files_expected"] = len(expected)
        rel_paths, walk_truncated = _walk_files(root_real, issues)
        if walk_truncated:
            notes.append(
                "Verification walk did not finish; result is INCOMPLETE (not verified)."
            )
        present = {}
        total_bytes = 0
        for rel in rel_paths:
            abs_path = root_real / rel
            try:
                size, digest = _hash_file(abs_path, MAX_TOTAL_BYTES - total_bytes)
            except OverflowError:
                walk_truncated = True
                _add_issue(
                    issues,
                    "verification_incomplete",
                    rel,
                    f"artifact exceeds max total bytes {MAX_TOTAL_BYTES}",
                )
                break
            except OSError as exc:
                walk_truncated = True
                _add_issue(issues, "missing", rel, f"unreadable file: {exc}")
                continue
            total_bytes += size
            present[rel] = (size, digest)

        for rel in sorted(expected, key=lambda s: s.encode("utf-8")):
            rec = expected[rel]
            if rel not in present:
                result["files_missing"] += 1
                _add_issue(issues, "missing", rel, "file listed in manifest is missing from artifact")
                continue
            size, digest = present[rel]
            if size != rec["size"] or digest != rec["sha256"].lower():
                result["files_modified"] += 1
                _add_issue(
                    issues,
                    "modified",
                    rel,
                    f"expected sha256 {rec['sha256']} ({rec['size']} bytes), "
                    f"found {digest} ({size} bytes)",
                )
            else:
                result["files_verified"] += 1

        for rel in sorted(present, key=lambda s: s.encode("utf-8")):
            if rel not in expected:
                result["files_unexpected"] += 1
                _add_issue(issues, "unexpected", rel, "file is not listed in the manifest")

    _verify_signature(
        result,
        records,
        manifest_bytes,
        sig_path,
        trusted_hex,
        trusted_key_error,
        require_signature,
    )

    sig_failure = (
        result["signature_ok"] is False
        or result["signature_trusted"] is False
        or (require_signature and result["signature_trusted"] is not True)
        or trusted_key_error is not None
    )
    result["ok"] = bool(
        result["manifest_present"]
        and result["manifest_ok"]
        and not walk_truncated
        and result["files_missing"] == 0
        and result["files_modified"] == 0
        and result["files_unexpected"] == 0
        and not sig_failure
        and not any(i["kind"] == "manifest_invalid" for i in issues)
    )
    return result


def _signature_label(report: dict) -> str:
    if not report["signature_present"]:
        return "unsigned"
    if report["signature_ok"] is True:
        if report["signature_trusted"] is True:
            return "valid+trusted"
        return "valid (untrusted key)"
    return "invalid"


def main(argv: list[str]) -> int:
    dir_arg = None
    manifest_override = None
    signature_override = None
    public_key_spec = None
    public_key_must_be_hex = False
    require_signature = False
    as_json = False
    help_requested = False
    i = 0
    try:
        while i < len(argv):
            arg = argv[i]
            if arg in ("-h", "--help"):
                help_requested = True
            elif arg in ("--manifest", "--signature", "--public-key", "--public-key-hex"):
                value = argv[i + 1] if i + 1 < len(argv) else ""
                if not value.strip() or value.startswith("-"):
                    raise ValueError(f"missing value for {arg}")
                i += 1
                if arg == "--manifest":
                    manifest_override = value
                elif arg == "--signature":
                    signature_override = value
                elif arg == "--public-key":
                    public_key_spec = value
                    public_key_must_be_hex = False
                else:
                    public_key_spec = value
                    public_key_must_be_hex = True
            elif arg == "--require-signature":
                require_signature = True
            elif arg == "--json":
                as_json = True
            elif arg.startswith("-"):
                raise ValueError(f"unknown option: {arg}")
            else:
                if dir_arg is not None:
                    raise ValueError(f"unexpected argument: {arg}")
                dir_arg = arg
            i += 1
    except ValueError as exc:
        print(f"error: {exc}\n\n{USAGE}", file=sys.stderr, end="")
        return 2
    if help_requested:
        print(USAGE, end="")
        return 0
    if dir_arg is None:
        print(f"error: missing <artifact-dir>\n\n{USAGE}", file=sys.stderr, end="")
        return 2
    if public_key_must_be_hex and public_key_spec is not None:
        trimmed = public_key_spec.strip()
        if not HEX64.match(trimmed):
            print("error: --public-key-hex must be 64 hex characters (32 bytes)", file=sys.stderr)
            return 2
        public_key_spec = trimmed
    try:
        report = verify_artifact(
            dir_arg,
            public_key=public_key_spec,
            require_signature=require_signature,
            manifest_path=manifest_override,
            signature_path=signature_override,
        )
    except VerifierDependencyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if as_json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        status = "OK" if report["ok"] else "FAILED"
        sys.stdout.write(
            f"verify '{dir_arg}': {status} (expected {report['files_expected']}, "
            f"verified {report['files_verified']}, missing {report['files_missing']}, "
            f"modified {report['files_modified']}, unexpected {report['files_unexpected']}, "
            f"signature: {_signature_label(report)})\n"
        )
        for issue in report["issues"]:
            sys.stdout.write(f"  [{issue['kind']}] {issue['path']}: {issue['detail']}\n")
        for note in report["notes"]:
            sys.stdout.write(f"  note: {note}\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
