#!/usr/bin/env python3
"""Independently inspect pinned unseen public trees and freeze ground-truth labels.

This script never invokes nrea or any competitor scanner. Labels are produced
from file and artifact inspection only. Third-party trees stay outside git.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import time
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "manifest.json"
LABELS = HERE / "labels.json"
EVIDENCE = HERE / "inspection-evidence.json"
DEFAULT_WORK = Path("/tmp/nrea-unseen-public")

SOURCE_EXTS = {
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rs", ".go",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".java", ".kt", ".cs", ".gd",
    ".lua", ".hx",
}
NEGATIVE_NAMES = {
    "license", "license.md", "license.txt", "licence", "copying", "notice",
    "package.json", "package-lock.json", "cargo.toml", "cargo.lock", "go.mod",
    "go.sum", "pyproject.toml", "setup.py", "setup.cfg", "makefile",
    ".gitignore", ".gitattributes", "composer.json",
}
NEGATIVE_EXTS = {
    ".md", ".rst", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".css", ".scss", ".txt", ".html",
}
ENV_TEMPLATES = {".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults"}
LIVE_ENV = {".env", ".env.local", ".env.production", ".env.development"}
ARCHIVE_EXTS = {".zip", ".jar", ".apk", ".whl", ".aar"}
SOURCE_SAMPLE_CAP = 12
NEGATIVE_SAMPLE_CAP = 10
MAX_READ = 2_000_000

SECRET_MARKERS = (
    b"-----BEGIN ",
    b"AKIA",
    b"ASIA",
    b"ghp_",
    b"gho_",
    b"github_pat_",
    b"xoxb-",
    b"xoxp-",
    b"sk_live_",
    b"AIza",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_git(args: list[str], cwd: Path | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)


def clone_pinned(project: dict, dest: Path) -> dict:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    sha = project["commit_sha"]
    url = project["clone_url"]
    started = time.perf_counter()
    init = run_git(["init"], cwd=dest, timeout=30)
    if init.returncode != 0:
        return {"ok": False, "reason": "git-init-failed"}
    remote = run_git(["remote", "add", "origin", url], cwd=dest, timeout=30)
    if remote.returncode != 0:
        return {"ok": False, "reason": "git-remote-failed"}
    fetch = run_git(["fetch", "--depth", "1", "origin", sha], cwd=dest, timeout=300)
    if fetch.returncode != 0:
        shutil.rmtree(dest)
        clone = run_git(["clone", "--depth", "1", "--branch", project.get("default_branch") or "HEAD", url, str(dest)], timeout=300)
        if clone.returncode != 0:
            return {"ok": False, "reason": "clone-failed", "seconds": round(time.perf_counter() - started, 6)}
        head = run_git(["rev-parse", "HEAD"], cwd=dest, timeout=30)
        current = (head.stdout or "").strip()
        if current != sha:
            fetch2 = run_git(["fetch", "--depth", "1", "origin", sha], cwd=dest, timeout=300)
            checkout = run_git(["checkout", "--detach", sha], cwd=dest, timeout=60)
            if fetch2.returncode != 0 or checkout.returncode != 0:
                return {"ok": False, "reason": "sha-pin-mismatch", "expected": sha, "actual": current}
    else:
        checkout = run_git(["checkout", "--detach", "FETCH_HEAD"], cwd=dest, timeout=60)
        if checkout.returncode != 0:
            return {"ok": False, "reason": "checkout-failed"}
    actual = (run_git(["rev-parse", "HEAD"], cwd=dest, timeout=30).stdout or "").strip()
    if actual != sha:
        return {"ok": False, "reason": "sha-mismatch", "expected": sha, "actual": actual}
    git_dir = dest / ".git"
    if git_dir.exists():
        shutil.rmtree(git_dir)
    return {"ok": True, "seconds": round(time.perf_counter() - started, 6), "commit_sha": actual}


def fetch_npm(artifact: dict, dest: Path, cache: Path) -> dict:
    cache.mkdir(parents=True, exist_ok=True)
    tarball = cache / f"{artifact['package']}-{artifact['version']}.tgz"
    if not tarball.is_file() or sha256_file(tarball) != artifact["sha256"]:
        with urllib.request.urlopen(artifact["tarball_url"], timeout=120) as resp:
            blob = resp.read()
        tarball.write_bytes(blob)
    digest = sha256_file(tarball)
    if digest != artifact["sha256"]:
        return {"ok": False, "reason": "tarball-sha256-mismatch", "actual": digest}
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball, "r:gz") as archive:
        archive.extractall(dest)
    roots = [path for path in dest.iterdir() if path.is_dir()]
    scan_root = roots[0] if len(roots) == 1 else dest
    return {"ok": True, "scan_root": str(scan_root), "sha256": digest}


def read_prefix(path: Path, limit: int = MAX_READ) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(limit)
    except OSError:
        return b""


def is_probably_text(data: bytes) -> bool:
    if not data:
        return True
    if b"\x00" in data[:4096]:
        return False
    return True


def looks_minified_js(path: Path, data: bytes) -> bool:
    name = path.name.lower()
    if name.endswith(".min.js") or name.endswith(".min.mjs"):
        return True
    if path.suffix.lower() not in {".js", ".mjs", ".cjs"}:
        return False
    if not data:
        return False
    lines = data.splitlines() or [data]
    avg = len(data) / max(len(lines), 1)
    return avg > 400 and len(lines) < 20


def parse_source_map(data: bytes) -> bool:
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(payload, dict) and "mappings" in payload and "version" in payload


def wasm_has_name_section(data: bytes) -> bool | None:
    if len(data) < 8 or data[:4] != b"\x00asm":
        return None
    if data[4:8] != b"\x01\x00\x00\x00":
        return None
    offset = 8
    while offset < len(data):
        section_id = data[offset]
        offset += 1
        size = 0
        shift = 0
        while offset < len(data):
            byte = data[offset]
            offset += 1
            size |= (byte & 0x7F) << shift
            if byte & 0x80 == 0:
                break
            shift += 7
        end = offset + size
        if end > len(data):
            return None
        if section_id == 0:
            name_len = data[offset] if offset < end else 0
            name = data[offset + 1 : offset + 1 + name_len]
            if name == b"name":
                return True
        offset = end
    return False


def elf_has_debug(path: Path) -> bool | None:
    data = read_prefix(path, 64)
    if data[:4] != b"\x7fELF":
        return None
    readelf = shutil.which("readelf")
    if not readelf:
        return None
    proc = subprocess.run([readelf, "-S", str(path)], capture_output=True, text=True, check=False)
    text = (proc.stdout or "") + (proc.stderr or "")
    return ".debug_info" in text or ".debug_line" in text or "debug_info" in text


def archive_contains_source(path: Path) -> bool | None:
    try:
        with zipfile.ZipFile(path) as archive:
            for name in archive.namelist():
                lower = name.lower()
                if lower.endswith(tuple(SOURCE_EXTS)) and not lower.endswith(".min.js"):
                    return True
            return False
    except (OSError, zipfile.BadZipFile):
        return None


def dotenv_has_value(data: bytes) -> bool:
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        _, value = stripped.split("=", 1)
        if value.strip().strip("'\""):
            return True
    return False


def inspect_file(root: Path, path: Path) -> dict | None:
    rel = path.relative_to(root).as_posix()
    name = path.name
    lower_name = name.lower()
    suffix = path.suffix.lower()
    try:
        if path.is_symlink() and not path.exists():
            return {
                "path": rel,
                "size": 0,
                "sha256": "",
                "label": "unsupported",
                "polarity": "unsupported",
                "verification": "dangling-symlink",
            }
        size = path.stat().st_size
        data = read_prefix(path)
        digest = sha256_file(path)
    except OSError:
        return {
            "path": rel,
            "size": 0,
            "sha256": "",
            "label": "unsupported",
            "polarity": "unsupported",
            "verification": "unreadable-or-missing-file",
        }
    row = {
        "path": rel,
        "size": size,
        "sha256": digest,
        "label": None,
        "polarity": "unlabeled",
        "verification": "ordinary-unsampled-file",
    }

    if suffix == ".map" and parse_source_map(data):
        row.update({"label": "source-map", "polarity": "positive", "verification": "json-source-map-version-and-mappings"})
        return row
    if suffix in {".js", ".mjs", ".cjs"} and b"sourceMappingURL=data:" in data:
        row.update({"label": "inline-source-map", "polarity": "positive", "verification": "inline-data-uri-sourcemappingurl"})
        return row
    if suffix in {".pdb", ".dbg"} or lower_name.endswith(".pdb"):
        row.update({"label": "debug-symbols", "polarity": "positive", "verification": "debug-companion-extension"})
        return row
    debug_elf = elf_has_debug(path)
    if debug_elf is True:
        row.update({"label": "debug-symbols", "polarity": "positive", "verification": "elf-debug-sections-via-readelf"})
        return row
    if b"-----BEGIN " in data and b"PRIVATE KEY-----" in data:
        row.update({"label": "private-key", "polarity": "positive", "verification": "pem-private-key-armor-present", "evidence_sha256": sha256_bytes(data)})
        return row
    if lower_name in LIVE_ENV and dotenv_has_value(data):
        row.update({"label": "dotenv-secret", "polarity": "positive", "verification": "live-dotenv-assigns-nonempty-value", "evidence_sha256": sha256_bytes(data)})
        return row
    if lower_name in ENV_TEMPLATES:
        row.update({"label": None, "polarity": "negative", "verification": "env-template-is-ordinary-documentation"})
        return row
    if any(marker in data for marker in SECRET_MARKERS if marker != b"-----BEGIN "):
        # Credential-shaped markers in public trees are labeled, with bytes hashed.
        row.update({"label": "hardcoded-secret", "polarity": "positive", "verification": "well-known-credential-shape", "evidence_sha256": sha256_bytes(data)})
        return row
    if suffix in ARCHIVE_EXTS:
        contained = archive_contains_source(path)
        if contained is True:
            row.update({"label": "archive-source", "polarity": "positive", "verification": "archive-lists-original-source-entries"})
            return row
        if contained is None:
            row.update({"label": "unsupported", "polarity": "unsupported", "verification": "archive-unlistable"})
            return row
    if suffix == ".wasm":
        named = wasm_has_name_section(data if size <= MAX_READ else read_prefix(path, min(size, 8_000_000)))
        if named is True:
            row.update({"label": "wasm-metadata", "polarity": "positive", "verification": "wasm-name-custom-section"})
            return row
        if named is None:
            row.update({"label": "unsupported", "polarity": "unsupported", "verification": "wasm-truncated-or-non-v1"})
            return row
    if lower_name == "androidmanifest.xml" and b'android:debuggable="true"' in data:
        row.update({"label": "debug-posture", "polarity": "positive", "verification": "android-debuggable-true"})
        return row
    if lower_name == "appsettings.development.json":
        row.update({"label": "dev-config", "polarity": "positive", "verification": "development-appsettings-filename"})
        return row
    if suffix in SOURCE_EXTS and is_probably_text(data) and not looks_minified_js(path, data):
        row.update({"label": "source-exposure", "polarity": "candidate-source", "verification": "readable-source-extension-and-text"})
        return row
    if lower_name in NEGATIVE_NAMES or lower_name.startswith("readme") or lower_name.startswith("license"):
        row.update({"label": None, "polarity": "candidate-negative", "verification": "ordinary-manifest-or-public-doc"})
        return row
    if suffix in NEGATIVE_EXTS or looks_minified_js(path, data):
        row.update({"label": None, "polarity": "candidate-negative", "verification": "ordinary-doc-asset-or-minified-runtime"})
        return row
    return row


def walk_files(root: Path) -> list[Path]:
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in {".git", "node_modules"}]
        for name in filenames:
            files.append(Path(dirpath) / name)
    files.sort()
    return files


def freeze_labels(project_id: str, inspected: list[dict]) -> list[dict]:
    high = [row for row in inspected if row["polarity"] in {"positive", "unsupported"} or (row["polarity"] == "negative" and row["verification"].startswith("env-template"))]
    sources = [row for row in inspected if row["polarity"] == "candidate-source"]
    negatives = [row for row in inspected if row["polarity"] == "candidate-negative"]
    chosen = []
    for row in high:
        chosen.append({**row, "project_id": project_id, "sampled": False})
    for row in sources[:SOURCE_SAMPLE_CAP]:
        chosen.append({**row, "project_id": project_id, "label": "source-exposure", "polarity": "positive", "sampled": True})
    for row in negatives[:NEGATIVE_SAMPLE_CAP]:
        chosen.append({**row, "project_id": project_id, "label": None, "polarity": "negative", "sampled": True})
    return chosen


def inspect_tree(project_id: str, root: Path) -> dict:
    inspected = [row for path in walk_files(root) if (row := inspect_file(root, path)) is not None]
    labels = freeze_labels(project_id, inspected)
    counts = {
        "files": len(inspected),
        "positive": sum(1 for row in labels if row["polarity"] == "positive"),
        "negative": sum(1 for row in labels if row["polarity"] == "negative"),
        "unsupported": sum(1 for row in labels if row["polarity"] == "unsupported"),
        "high_signal": sum(1 for row in inspected if row["polarity"] == "positive"),
    }
    return {"project_id": project_id, "root": str(root), "counts": counts, "labels": labels, "inspected_files": len(inspected)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--work", type=Path, default=DEFAULT_WORK)
    parser.add_argument("--labels-out", type=Path, default=LABELS)
    parser.add_argument("--evidence-out", type=Path, default=EVIDENCE)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    args.work.mkdir(parents=True, exist_ok=True)
    trees = args.work / "trees"
    trees.mkdir(parents=True, exist_ok=True)
    cache = args.work / "npm-cache"
    frozen = []
    evidence_projects = []
    failures = []

    for project in manifest.get("projects") or []:
        dest = trees / project["id"]
        print(f"inspect git {project['id']} @ {project['commit_sha'][:12]}", flush=True)
        cloned = clone_pinned(project, dest)
        if not cloned.get("ok"):
            failures.append({"id": project["id"], **cloned})
            continue
        report = inspect_tree(project["id"], dest)
        frozen.extend(report["labels"])
        evidence_projects.append(
            {
                "id": project["id"],
                "kind": "git",
                "commit_sha": project["commit_sha"],
                "license": project.get("license"),
                "clone": cloned,
                "counts": report["counts"],
                "label_paths": [
                    {"path": row["path"], "label": row["label"], "polarity": row["polarity"], "sha256": row["sha256"], "verification": row["verification"]}
                    for row in report["labels"]
                ],
            }
        )

    for artifact in manifest.get("release_artifacts") or []:
        dest = trees / artifact["id"]
        print(f"inspect npm {artifact['id']}", flush=True)
        fetched = fetch_npm(artifact, dest, cache)
        if not fetched.get("ok"):
            failures.append({"id": artifact["id"], **fetched})
            continue
        scan_root = Path(fetched["scan_root"])
        report = inspect_tree(artifact["id"], scan_root)
        frozen.extend(report["labels"])
        evidence_projects.append(
            {
                "id": artifact["id"],
                "kind": "npm",
                "sha256": artifact["sha256"],
                "license": artifact.get("license"),
                "fetch": {k: v for k, v in fetched.items() if k != "scan_root"},
                "scan_root_name": scan_root.name,
                "counts": report["counts"],
                "label_paths": [
                    {"path": row["path"], "label": row["label"], "polarity": row["polarity"], "sha256": row["sha256"], "verification": row["verification"]}
                    for row in report["labels"]
                ],
            }
        )

    labels_doc = {
        "schema": "nrea-unseen-public-labels/v1",
        "generated_utc": utc_now(),
        "labeled_before_nrea": True,
        "nrea_invoked": False,
        "competitor_invoked": False,
        "policy": "benchmarks/unseen-public/labeling-policy.md",
        "source_sample_cap": SOURCE_SAMPLE_CAP,
        "negative_sample_cap": NEGATIVE_SAMPLE_CAP,
        "case_count": len(frozen),
        "positive_cases": sum(1 for row in frozen if row["polarity"] == "positive"),
        "negative_cases": sum(1 for row in frozen if row["polarity"] == "negative"),
        "unsupported_cases": sum(1 for row in frozen if row["polarity"] == "unsupported"),
        "cases": [
            {
                "project_id": row["project_id"],
                "path": row["path"],
                "label": row["label"],
                "polarity": row["polarity"],
                "sha256": row["sha256"],
                "size": row["size"],
                "verification": row["verification"],
                "sampled": row.get("sampled", False),
            }
            for row in frozen
        ],
        "failures": failures,
    }
    evidence_doc = {
        "schema": "nrea-unseen-public-inspection/v1",
        "generated_utc": utc_now(),
        "labeled_before_nrea": True,
        "projects": evidence_projects,
        "failures": failures,
    }
    args.labels_out.write_text(json.dumps(labels_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.evidence_out.write_text(json.dumps(evidence_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"cases": labels_doc["case_count"], "positives": labels_doc["positive_cases"], "negatives": labels_doc["negative_cases"], "failures": len(failures)}, indent=2))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
