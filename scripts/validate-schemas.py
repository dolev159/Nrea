#!/usr/bin/env python3
"""Validate NREA JSON outputs against the versioned schemas in schemas/.

Usage: python scripts/validate-schemas.py [paths...]
If no paths are given, validates all raw reports under benchmarks/raw/.
Requires the `jsonschema` Python package.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "schemas"


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main():
    try:
        import jsonschema
    except ImportError:
        sys.exit("jsonschema package is required: pip install jsonschema")

    report_schema = load(SCHEMAS / "report.schema.json")
    ai_schema = load(SCHEMAS / "ai-benchmark.schema.json")
    manifest_schema = load(SCHEMAS / "manifest.schema.json")
    policy_schema = load(SCHEMAS / "policy.schema.json")
    plan_schema = load(SCHEMAS / "plan.schema.json")
    config_schema = load(SCHEMAS / "config.schema.json")

    targets = []
    if len(sys.argv) > 1:
        targets = [Path(p) for p in sys.argv[1:]]
    else:
        raw = ROOT / "benchmarks" / "raw"
        if raw.exists():
            targets = sorted(p for p in raw.rglob("*.json") if p.is_file())

    checked = 0
    failed = 0
    for path in targets:
        try:
            data = load(path)
        except Exception as exc:  # noqa: BLE001
            print(f"SKIP {path}: not JSON ({exc})")
            continue
        name = path.name
        schema = None
        if name.startswith("scan-") or name == "protect-dryrun.json":
            schema = report_schema if name.startswith("scan-") else None
        elif name == "ai-benchmark.json":
            schema = ai_schema
        elif name == "nrea-manifest.json":
            schema = manifest_schema
        elif name == "nrea.policy.json":
            schema = policy_schema
        elif name == "plan.json" or (name.startswith("plan-") and name.endswith(".json")):
            schema = plan_schema
        elif name == "nrea.config.json":
            schema = config_schema
        if schema is None:
            continue
        try:
            jsonschema.validate(instance=data, schema=schema)
            checked += 1
        except jsonschema.ValidationError as exc:
            failed += 1
            print(f"FAIL {path}: {exc.message}")
    print(f"schema validation: checked={checked} failed={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
