#!/usr/bin/env python3
"""Pin public OSS seed repositories to exact commit SHAs and SPDX licenses.

Only public GitHub repositories are accepted. Private, missing, or
disallowed-license projects are recorded as rejected and omitted from the
scan manifest.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEED = HERE / "seed.json"
MANIFEST = HERE / "manifest.json"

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
# Dual-licensed trees that GitHub reports as NOASSERTION.
LICENSE_FILE_HINTS = (
    "MIT",
    "Apache-2.0",
    "Apache License",
    "BSD 2-Clause",
    "BSD 3-Clause",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC License",
    "zlib License",
    "Mozilla Public License",
    "GNU GENERAL PUBLIC LICENSE",
    "GNU General Public License",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def gh_json(path: str) -> dict | list | None:
    proc = subprocess.run(
        ["gh", "api", path],
        capture_output=True,
        text=True,
        check=False,
    )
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
            if lower.startswith("license") or lower.startswith("licence") or lower.startswith("copying") or lower in {
                "unlicense",
                "copyright",
            }:
                names.append(name)
    return names


def decode_license_blob(owner_repo: str, files: list[str]) -> str:
    import base64

    blob = " ".join(files)
    preferred = []
    for name in files:
        lower = name.lower()
        if lower in {"license-mit", "license.mit", "copying", "license", "license.txt", "license.md", "licence"}:
            preferred.append(name)
    ordered = preferred + [name for name in files if name not in preferred]
    for name in ordered[:6]:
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
    if "zlib license" in lower or ("zlib" in lower and "altered source versions must be plainly marked" in lower):
        return "Zlib"
    if "mozilla public license" in lower:
        return "MPL-2.0"
    if "apache license" in lower and "version 2.0" in lower:
        return "Apache-2.0"
    if "only valid version of the gpl" in lower and "v2" in lower:
        return "GPL-2.0"
    if "gnu general public license" in lower or "gnu gpl" in lower:
        if "or (at your option) version 3" in lower or "either version 2 or" in lower:
            return "GPL-2.0-or-later"
        if "version 3" in lower or "gplv3" in lower or "gpl-3" in lower:
            return "GPL-3.0"
        if "version 2" in lower or "gpl v2" in lower or "gplv2" in lower:
            return "GPL-2.0"
        return "GPL-3.0"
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
    from_text = spdx_from_text(blob[:1800]) or spdx_from_text(blob)
    if spdx and spdx not in {None, "NOASSERTION", "OTHER", "Unlicense"}:
        tokens = [part.strip() for part in spdx.replace("(", " ").replace(")", " ").replace("/", " OR ").split("OR")]
        cleaned = [token for token in tokens if token and token not in {"AND", "WITH"}]
        if cleaned and all(token in ALLOWED_SPDX or token == "Unlicense" for token in cleaned) and any(
            token in ALLOWED_SPDX for token in cleaned
        ):
            return spdx, "github-spdx-dual"
        if from_text in ALLOWED_SPDX:
            return from_text, f"license-file-overrides:{spdx}"
        return None, f"disallowed-spdx:{spdx}"
    if from_text in ALLOWED_SPDX:
        source = "license-file-mit-dual" if spdx == "Unlicense" else "license-file-heuristic"
        return from_text, source
    return None, f"unresolved-license:{spdx or 'none'}"


def pin_one(seed: dict) -> dict:
    owner_repo = seed["repo"]
    meta = gh_json(f"repos/{owner_repo}")
    row = {
        "id": seed["id"],
        "repo": owner_repo,
        "url": f"https://github.com/{owner_repo}",
        "category": seed["category"],
        "framework": seed["framework"],
    }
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=Path, default=SEED)
    parser.add_argument("--out", type=Path, default=MANIFEST)
    args = parser.parse_args()
    seed = json.loads(args.seed.read_text(encoding="utf-8"))
    pinned = []
    rejected = []
    for index, project in enumerate(seed["projects"], start=1):
        print(f"[{index}/{len(seed['projects'])}] {project['repo']}", flush=True)
        row = pin_one(project)
        if row.get("accepted"):
            pinned.append(row)
        else:
            rejected.append(row)
        time.sleep(0.15)
    manifest = {
        "schema": "nrea-real-world-oss-manifest/v1",
        "generated_utc": utc_now(),
        "source": "public GitHub API; default-branch HEAD at pin time",
        "allowed_licenses": sorted(ALLOWED_SPDX),
        "project_count": len(pinned),
        "rejected_count": len(rejected),
        "projects": pinned,
        "rejected": rejected,
    }
    args.out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"pinned": len(pinned), "rejected": len(rejected), "out": str(args.out)}, indent=2))
    return 0 if len(pinned) >= 50 else 1


if __name__ == "__main__":
    raise SystemExit(main())
