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
    assets_schema = load(SCHEMAS / "assets.schema.json")
    harden_schema = load(SCHEMAS / "harden.schema.json")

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
        elif name == "nrea-harden.json" or name.startswith("harden-"):
            schema = harden_schema
        if schema is None:
            continue
        try:
            jsonschema.validate(instance=data, schema=schema)
            checked += 1
        except jsonschema.ValidationError as exc:
            failed += 1
            print(f"FAIL {path}: {exc.message}")
    def path_schema_check(label, schema, instance_for):
        validator = jsonschema.Draft202012Validator(schema)
        valid_paths = ["README.txt", "assets/nested.dat", "unicode-?.txt", "console.txt"]
        invalid_paths = [
            "./README.txt",
            "assets//nested.dat",
            "assets/nested.dat/",
            "assets/./nested.dat",
            "../escape.txt",
            "/abs.txt",
            "C:/win.txt",
            "assets\\nested.dat",
            "assets/con.txt",
            "con .txt",
            "CON .txt",
            "assets/COM1 .txt",
            "assets/foo.",
            "assets/foo ",
            "a/\u0085b.txt",
        ]
        bad = []
        for path in valid_paths:
            if not validator.is_valid(instance_for(path)):
                bad.append(f"rejected valid {path!r}")
        for path in invalid_paths:
            if validator.is_valid(instance_for(path)):
                bad.append(f"accepted invalid {path!r}")
        if bad:
            print(f"FAIL schema path self-check {label}: " + "; ".join(bad))
            return 1
        return 0

    failed += path_schema_check(
        "manifest.schema.json",
        manifest_schema,
        lambda p: {
            "schema_version": "1.0",
            "algorithm": "sha256",
            "file_count": 1,
            "total_bytes": 1,
            "files": [{"path": p, "size": 1, "sha256": "0" * 64}],
        },
    )
    failed += path_schema_check(
        "assets.schema.json",
        assets_schema,
        lambda p: {
            "schema_version": "1.0",
            "artifact_label": "release",
            "generated_utc": "2026-01-01T00:00:00Z",
            "algorithm": "sha256",
            "asset_count": 1,
            "total_bytes": 1,
            "assets": [
                {
                    "path": p,
                    "size": 1,
                    "sha256": "0" * 64,
                    "sensitivity": "internal",
                    "distribution": "authenticated",
                    "reason": "test",
                }
            ],
        },
    )
    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
        "total": 0,
    }
    failed += path_schema_check(
        "harden.schema.json",
        harden_schema,
        lambda p: {
            "schema_version": "1.0",
            "tool": {"name": "nrea", "version": "0.8.0"},
            "generated_utc": "2026-01-01T00:00:00Z",
            "source_label": "release",
            "output_label": "out",
            "adapter": "js-terser",
            "adapter_version": "5.51.4",
            "tool_command": "node nrea-js-terser.mjs",
            "dry_run": True,
            "targets": [p],
            "changes": [
                {
                    "path": p,
                    "status": "rewritten",
                    "before_sha256": "0" * 64,
                    "after_sha256": "1" * 64,
                    "before_size": 1,
                    "after_size": 1,
                    "detail": "test",
                }
            ],
            "artifact_bytes_before": 1,
            "artifact_bytes_after": 1,
            "artifact_files": 1,
            "before_findings": severity_counts,
            "after_findings": severity_counts,
            "manifest_written": False,
            "manifest_signed": False,
            "mapping_archive": None,
            "rollback": "test",
            "notes": [],
        },
    )
    print(f"schema validation: checked={checked} failed={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
