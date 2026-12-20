#!/usr/bin/env python3
"""Pin unseen public seed repositories and npm artifacts to exact SHAs.

Only public GitHub repositories and public npm tarballs are accepted.
Private, missing, overlapping, or disallowed-license projects are rejected.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SEED = HERE / "seed.json"
MANIFEST = HERE / "manifest.json"
REAL_WORLD = ROOT / "benchmarks" / "real-world-oss" / "manifest.json"

ALLOWED_SPDX = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "MPL-2.0",
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "0BSD",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def gh_json(path: str) -> dict | list | None:
    proc = subprocess.run(["gh", "api", path], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def license_files(owner_repo: str) -> list[str]:
    listing = gh_json(f"repos/{owner_repo}/contents/")
    names = []
    if isinstance(listing, list):
        for row in listing:
            name = str(row.get("name") or "")
            lower = name.lower()
            if lower.startswith("license") or lower.startswith("licence") or lower.startswith("copying"):
                names.append(name)
    return names


def decode_license_blob(owner_repo: str, files: list[str]) -> str:
    import base64

    blob = " ".join(files)
    for name in files[:6]:
        payload = gh_json(f"repos/{owner_repo}/contents/{name}")
        if isinstance(payload, dict) and payload.get("encoding") == "base64" and payload.get("content"):
            try:
                text = base64.b64decode(payload["content"]).decode("utf-8", errors="replace")[:6000]
            except Exception:  # noqa: BLE001
                text = ""
            blob += "\n" + text
    return blob


def spdx_from_text(blob: str) -> str | None:
    lower = blob.lower()
    if "apache license" in lower and "version 2.0" in lower:
        return "Apache-2.0"
    if "permission is hereby granted, free of charge" in lower or "mit license" in lower:
        return "MIT"
    if "redistribution and use in source and binary forms" in lower:
        if "neither the name" in lower:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    if "isc license" in lower:
        return "ISC"
    return None


def classify_license(spdx: str | None, files: list[str], owner_repo: str) -> tuple[str | None, str]:
    if spdx and spdx in ALLOWED_SPDX:
        return spdx, "github-spdx"
    blob = decode_license_blob(owner_repo, files)
    from_text = spdx_from_text(blob)
    if from_text in ALLOWED_SPDX:
        return from_text, f"license-file-overrides:{spdx or 'none'}"
    return None, f"unresolved-license:{spdx or 'none'}"


def occupied_repos() -> set[str]:
    if not REAL_WORLD.is_file():
        return set()
    data = json.loads(REAL_WORLD.read_text(encoding="utf-8"))
    return {str(row.get("repo")) for row in data.get("projects") or [] if row.get("repo")}


def pin_git(seed: dict, occupied: set[str]) -> dict:
    owner_repo = seed["repo"]
    row = {
        "id": seed["id"],
        "kind": "git",
        "repo": owner_repo,
        "url": f"https://github.com/{owner_repo}",
        "category": seed["category"],
        "framework": seed["framework"],
    }
    if owner_repo in occupied:
        row.update({"accepted": False, "reason": "overlaps-real-world-oss"})
        return row
    meta = gh_json(f"repos/{owner_repo}")
    if not isinstance(meta, dict):
        row.update({"accepted": False, "reason": "github-api-miss"})
        return row
    if meta.get("private") is True:
        row.update({"accepted": False, "reason": "private-repository"})
        return row
    default_branch = meta.get("default_branch") or "main"
    commit = gh_json(f"repos/{owner_repo}/commits/{default_branch}")
    sha = commit.get("sha") if isinstance(commit, dict) else None
    if not sha or len(sha) < 40:
        row.update({"accepted": False, "reason": "missing-commit-sha", "default_branch": default_branch})
        return row
    license_obj = meta.get("license") or {}
    spdx = license_obj.get("spdx_id") if isinstance(license_obj, dict) else None
    files = license_files(owner_repo)
    classified, source = classify_license(spdx, files, owner_repo)
    row.update(
        {
            "default_branch": default_branch,
            "commit_sha": sha,
            "github_spdx": spdx,
            "license_files": files,
            "license": classified,
            "license_source": source,
            "clone_url": meta.get("clone_url") or f"https://github.com/{owner_repo}.git",
            "html_url": meta.get("html_url") or f"https://github.com/{owner_repo}",
            "description": (meta.get("description") or "")[:240],
        }
    )
    if not classified:
        row.update({"accepted": False, "reason": source})
        return row
    row["accepted"] = True
    return row


def pin_npm(seed: dict) -> dict:
    package = seed["package"]
    version = seed["version"]
    row = {
        "id": seed["id"],
        "kind": "npm",
        "package": package,
        "version": version,
        "category": seed["category"],
        "framework": seed["framework"],
        "parent_repo": seed.get("parent_repo"),
        "license": seed.get("license"),
    }
    url = f"https://registry.npmjs.org/{package}/{version}"
    try:
        with urllib.request.urlopen(url, timeout=60) as resp:
            meta = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        row.update({"accepted": False, "reason": f"npm-metadata-miss:{type(exc).__name__}"})
        return row
    tarball = ((meta.get("dist") or {}).get("tarball")) or ""
    license_id = meta.get("license") or seed.get("license")
    if isinstance(license_id, dict):
        license_id = license_id.get("type")
    if not tarball:
        row.update({"accepted": False, "reason": "missing-tarball"})
        return row
    try:
        with urllib.request.urlopen(tarball, timeout=120) as resp:
            blob = resp.read()
    except Exception as exc:  # noqa: BLE001
        row.update({"accepted": False, "reason": f"npm-download-miss:{type(exc).__name__}"})
        return row
    digest = hashlib.sha256(blob).hexdigest()
    row.update(
        {
            "tarball_url": tarball,
            "sha256": digest,
            "bytes": len(blob),
            "license": license_id or seed.get("license"),
            "license_source": "npm-metadata",
            "accepted": True,
        }
    )
    if row["license"] not in ALLOWED_SPDX:
        row["accepted"] = False
        row["reason"] = f"disallowed-npm-license:{row['license']}"
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=Path, default=SEED)
    parser.add_argument("--out", type=Path, default=MANIFEST)
    args = parser.parse_args()
    seed = json.loads(args.seed.read_text(encoding="utf-8"))
    occupied = occupied_repos()
    pinned = []
    rejected = []
    artifacts = []
    for index, project in enumerate(seed["projects"], start=1):
        print(f"[git {index}/{len(seed['projects'])}] {project['repo']}", flush=True)
        row = pin_git(project, occupied)
        (pinned if row.get("accepted") else rejected).append(row)
        time.sleep(0.1)
    for index, artifact in enumerate(seed.get("release_artifacts") or [], start=1):
        print(f"[npm {index}/{len(seed.get('release_artifacts') or [])}] {artifact['package']}@{artifact['version']}", flush=True)
        row = pin_npm(artifact)
        (artifacts if row.get("accepted") else rejected).append(row)
    manifest = {
        "schema": "nrea-unseen-public-manifest/v1",
        "generated_utc": utc_now(),
        "source": "public GitHub API default-branch HEAD and public npm tarballs at pin time",
        "allowed_licenses": sorted(ALLOWED_SPDX),
        "excluded_real_world_oss_repos": sorted(occupied),
        "project_count": len(pinned),
        "artifact_count": len(artifacts),
        "rejected_count": len(rejected),
        "projects": pinned,
        "release_artifacts": artifacts,
        "rejected": rejected,
    }
    args.out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"pinned": len(pinned), "artifacts": len(artifacts), "rejected": len(rejected)}, indent=2))
    return 0 if len(pinned) >= 12 and not rejected else 1


if __name__ == "__main__":
    raise SystemExit(main())
