#!/usr/bin/env python3
"""Generate a reproducible workspace dependency SBOM from `cargo metadata`.

Writes CycloneDX 1.5 JSON. The document is deterministic for a given
Cargo.lock: components are sorted, and the timestamp is omitted unless
SOURCE_DATE_EPOCH is set.

This is a dependency inventory, not a vulnerability scan. Pair it with
`cargo audit` for advisory checks.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def cargo_metadata() -> dict:
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(proc.returncode or 1)
    return json.loads(proc.stdout)


def cyclonedx(meta: dict) -> dict:
    packages = sorted(meta.get("packages", []), key=lambda p: (p["name"], p["version"]))
    components = []
    for pkg in packages:
        component = {
            "type": "library",
            "name": pkg["name"],
            "version": pkg["version"],
            "bom-ref": f"{pkg['name']}@{pkg['version']}",
        }
        if pkg.get("license"):
            component["licenses"] = [{"license": {"id": pkg["license"]}}]
        if pkg.get("repository"):
            component["externalReferences"] = [
                {"type": "vcs", "url": pkg["repository"]}
            ]
        components.append(component)
    metadata = {
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": "nrea-workspace-sbom",
                    "version": "1.0",
                }
            ]
        },
        "component": {
            "type": "application",
            "name": "nrea-workspace",
            "version": next(
                (
                    p["version"]
                    for p in packages
                    if p["name"] == "nrea-cli"
                ),
                "unknown",
            ),
        },
    }
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch and epoch.isdigit():
        metadata["timestamp"] = datetime.fromtimestamp(
            int(epoch), tz=timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": metadata,
        "components": components,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "benchmarks" / "performance" / "workspace-sbom.cdx.json",
    )
    args = parser.parse_args()
    doc = cyclonedx(cargo_metadata())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {args.output} ({len(doc['components'])} components)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
