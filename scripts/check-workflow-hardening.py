#!/usr/bin/env python3
"""Static supply-chain checks for GitHub Actions workflows."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


USES = re.compile(r"^\s*uses:\s*(\S+)", re.MULTILINE)
SHA_PIN = re.compile(r"^[^@]+@[0-9a-f]{40}$")
SECRET = re.compile(r"secrets\.([A-Za-z0-9_]+)")
WRITE_PERMS = {"contents": "write", "id-token": "write", "packages": "write"}


def load_workflow(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    if yaml is None:
        raise RuntimeError("PyYAML is required: pip install pyyaml")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} is not a mapping")
    data["_text"] = text
    return data


def permissions_of(node: dict | None) -> dict:
    if not isinstance(node, dict):
        return {}
    perms = node.get("permissions")
    if perms == "read-all":
        return {"contents": "read"}
    if isinstance(perms, dict):
        return perms
    return {}


def check_workflow(path: Path) -> list[str]:
    errors: list[str] = []
    data = load_workflow(path)
    text = data["_text"]
    name = path.name

    if "pull_request_target" in (data.get("on") or data.get(True) or {}):
        errors.append(f"{name}: pull_request_target is forbidden")
    if re.search(r"^on:\s*\[?.*pull_request_target", text, re.MULTILINE):
        errors.append(f"{name}: pull_request_target is forbidden")

    top = data.get("permissions")
    if top is None:
        errors.append(f"{name}: missing top-level permissions")
    elif top not in ("read-all",) and not isinstance(top, dict):
        errors.append(f"{name}: top-level permissions must be a mapping or read-all")

    jobs = data.get("jobs") or {}
    if not isinstance(jobs, dict) or not jobs:
        errors.append(f"{name}: no jobs defined")
        jobs = {}

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            errors.append(f"{name}: job {job_name} is not a mapping")
            continue
        job_perms = job.get("permissions")
        effective = permissions_of(job) or permissions_of(data)
        if job_perms is None and top is None:
            errors.append(f"{name}: job {job_name} has no permissions")
        if job_perms is None and isinstance(top, dict):
            # Require explicit job permissions so a later top-level widen cannot leak.
            errors.append(f"{name}: job {job_name} must declare least-privilege permissions")
        for key, value in (effective or {}).items():
            if value == "write" and name != "release.yml":
                errors.append(f"{name}: job {job_name} grants {key}: write outside the release workflow")
        if name == "release.yml" and job_name != "publish":
            for key, value in (effective or {}).items():
                if value == "write":
                    errors.append(f"{name}: job {job_name} must not grant {key}: write")
        if name == "release.yml" and job_name == "publish":
            if (effective or {}).get("contents") != "write":
                errors.append(f"{name}: publish job must set contents: write")

    for match in USES.finditer(text):
        ref = match.group(1)
        if ref.startswith("./") or ref.startswith(".github/"):
            continue
        if not SHA_PIN.fullmatch(ref):
            errors.append(f"{name}: action {ref} is not pinned to a 40-character commit SHA")
        line = text[: match.start()].count("\n")
        window = "\n".join(text.splitlines()[line : line + 1])
        if "#" not in window:
            errors.append(f"{name}: action {ref} is missing a version comment")

    secrets = SECRET.findall(text)
    triggers = data.get("on") or data.get(True) or {}
    trigger_text = str(triggers)
    untrusted = "pull_request" in trigger_text and "push" in trigger_text or "pull_request" in trigger_text
    if secrets and name != "release.yml":
        errors.append(f"{name}: publishing or signing secrets must not appear outside release.yml")
    if secrets and "pull_request" in trigger_text:
        errors.append(f"{name}: untrusted pull requests must never receive secrets")
    if name == "release.yml":
        if "tags" not in trigger_text and "v*" not in text:
            errors.append("release.yml: release workflow must trigger on version tags")
        if "environment: release-signing" not in text:
            errors.append("release.yml: signing secrets must be gated by the release-signing environment")
        if "pull_request" in trigger_text:
            errors.append("release.yml: must not run on pull_request")
    elif untrusted and "NREA_RELEASE_METADATA_KEY_PEM" in text:
        errors.append(f"{name}: signing key referenced from a pull-request workflow")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    workflow_dir = args.root / ".github" / "workflows"
    errors: list[str] = []
    files = sorted(workflow_dir.glob("*.yml")) + sorted(workflow_dir.glob("*.yaml"))
    if not files:
        print("no workflow files found", file=sys.stderr)
        return 1
    for path in files:
        try:
            errors.extend(check_workflow(path))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{path.name}: {exc}")
    if errors:
        print("workflow hardening check FAILED", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"workflow hardening check PASSED ({len(files)} workflows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
