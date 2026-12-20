#!/usr/bin/env python3
"""Validate NREA JSON outputs against the versioned schemas in schemas/.

Usage: python scripts/validate-schemas.py [paths...]
If no paths are given, validates remaining committed JSON under benchmarks/raw/
and compact summaries under benchmarks/results/.
Requires the `jsonschema` Python package.
"""
import json
import sys
from pathlib import Path

import release_metadata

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
    scan_schema = load(SCHEMAS / "scan.schema.json")
    ai_schema = load(SCHEMAS / "ai-benchmark.schema.json")
    ai_scan_schema = load(SCHEMAS / "ai-scan.schema.json")
    manifest_schema = load(SCHEMAS / "manifest.schema.json")
    policy_schema = load(SCHEMAS / "policy.schema.json")
    plan_schema = load(SCHEMAS / "plan.schema.json")
    config_schema = load(SCHEMAS / "config.schema.json")
    assets_schema = load(SCHEMAS / "assets.schema.json")
    assets_cli_schema = load(SCHEMAS / "assets-cli.schema.json")
    assets_verify_schema = load(SCHEMAS / "assets-verify.schema.json")
    assets_encrypt_schema = load(SCHEMAS / "assets-encrypt.schema.json")
    assets_decrypt_schema = load(SCHEMAS / "assets-decrypt.schema.json")
    assets_rotate_schema = load(SCHEMAS / "assets-rotate.schema.json")
    harden_schema = load(SCHEMAS / "harden.schema.json")
    protect_schema = load(SCHEMAS / "protect.schema.json")
    verify_schema = load(SCHEMAS / "verify.schema.json")
    compare_schema = load(SCHEMAS / "compare.schema.json")
    benchmark_schema = load(SCHEMAS / "benchmark.schema.json")
    doctor_schema = load(SCHEMAS / "doctor.schema.json")
    sbom_schema = load(SCHEMAS / "sbom.schema.json")
    sarif_schema = load(SCHEMAS / "sarif.schema.json")
    provenance_schema = load(SCHEMAS / "provenance.schema.json")
    provenance_verify_schema = load(SCHEMAS / "provenance-verify.schema.json")

    metadata_schema = load(SCHEMAS / "release-metadata.schema.json")
    jsonschema.Draft202012Validator.check_schema(metadata_schema)
    metadata_validator = jsonschema.Draft202012Validator(metadata_schema)

    targets = []
    if len(sys.argv) > 1:
        targets = [Path(p) for p in sys.argv[1:]]
    else:
        raw = ROOT / "benchmarks" / "raw"
        results = ROOT / "benchmarks" / "results"
        if raw.exists():
            targets = sorted(p for p in raw.rglob("*.json") if p.is_file())
        if results.exists():
            targets.extend(sorted(p for p in results.glob("*.json") if p.is_file()))

    def provenance_schema_kind(name):
        if not name.endswith(".json"):
            return None
        if (
            name.startswith("verify-provenance")
            or name.startswith("provenance-verify")
            or name.startswith("provenance-verification")
        ):
            return "provenance-verify"
        if name in ("provenance.json", "provenance-file.json", "nrea-provenance.json") or name.startswith("provenance-"):
            return "provenance"
        return None

    checked = 0
    failed = 0
    for path in targets:
        if path.name in ("nrea-release-metadata.json", "release-metadata.json"):
            try:
                document = release_metadata.load_json_object(path, label="release metadata")
                metadata_validator.validate(document)
                release_metadata.validate_metadata(document)
            except (OSError, ValueError, jsonschema.ValidationError) as exc:
                failed += 1
                print(f"FAIL {path}: invalid release metadata ({type(exc).__name__})")
            else:
                checked += 1
            continue
        try:
            data = load(path)
        except Exception as exc:  # noqa: BLE001
            print(f"SKIP {path}: not JSON ({exc})")
            continue
        name = path.name
        schema = None
        extra_schema = None
        if name.startswith("scan-") or name in ("scan.json", "report.json"):
            schema = scan_schema
            extra_schema = report_schema
        elif name.startswith("protect") and name.endswith(".json"):
            schema = protect_schema
        elif name == "ai-benchmark.json":
            schema = ai_schema
        elif name in ("ai-scan.json",) or name.startswith("ai-scan"):
            schema = ai_scan_schema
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
        elif provenance_schema_kind(name) == "provenance-verify":
            schema = provenance_verify_schema
        elif provenance_schema_kind(name) == "provenance":
            schema = provenance_schema
        elif name in ("verify.json",) or (
            name.startswith("verify-")
            and name.endswith(".json")
            and provenance_schema_kind(name) is None
        ):
            schema = verify_schema
        elif name == "compare.json" or name.startswith("compare-"):
            schema = compare_schema
        elif name == "benchmark.json" or (
            name.startswith("benchmark-") and name.endswith(".json")
        ):
            schema = benchmark_schema
        elif name == "doctor.json" or name.startswith("doctor-"):
            schema = doctor_schema
        elif name in ("sbom.json", "nrea-sbom.json") or name.startswith("sbom-"):
            schema = sbom_schema
        elif name.endswith(".sarif") or name.endswith(".sarif.json") or name == "sarif.json":
            schema = sarif_schema
        elif name in ("assets.json", "assets-cli.json") or name.startswith("assets-cli"):
            schema = assets_cli_schema
        elif name in ("assets-verify.json",) or name.startswith("assets-verify"):
            schema = assets_verify_schema
        elif name in ("encrypt.json", "assets-encrypt.json") or name.startswith("assets-encrypt"):
            schema = assets_encrypt_schema
        elif name in ("decrypt.json", "assets-decrypt.json") or name.startswith("assets-decrypt"):
            schema = assets_decrypt_schema
        elif name in ("rotate.json", "assets-rotate.json") or name.startswith("assets-rotate"):
            schema = assets_rotate_schema
        if schema is None:
            continue
        try:
            jsonschema.validate(instance=data, schema=schema)
            if extra_schema is not None:
                jsonschema.validate(instance=data, schema=extra_schema)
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
    def protect_report(action_path="src/main.c", destination=None, private_dir=None):
        return {
            "schema_version": "1.0",
            "tool": {"name": "nrea", "version": "0.8.0"},
            "generated_utc": "2026-01-01T00:00:00Z",
            "source_label": "release",
            "output_label": "protected",
            "profile": "standard",
            "dry_run": True,
            "actions": [
                {
                    "id": "remove:src/main.c",
                    "kind": "remove",
                    "path": action_path,
                    "status": "planned",
                    "purpose": "test",
                    "reversible": True,
                    "destination": destination,
                    "detail": "test",
                }
            ],
            "files_copied": 0,
            "files_removed": 0,
            "files_archived": 0,
            "bytes_copied": 0,
            "before_findings": severity_counts,
            "after_findings": severity_counts,
            "manifest_written": False,
            "manifest_signed": False,
            "private_archive_dir": private_dir,
            "rollback": "test",
            "notes": [],
        }

    protect_validator = jsonschema.Draft202012Validator(protect_schema)
    if not protect_validator.is_valid(protect_report()):
        print("FAIL schema path self-check protect.schema.json null fields rejected")
        failed += 1
    for label, kwargs in (
        ("destination", {"destination": ""}),
        ("private_archive_dir", {"private_dir": ""}),
    ):
        if protect_validator.is_valid(protect_report(**kwargs)):
            print(f"FAIL schema path self-check protect.schema.json empty {label} accepted")
            failed += 1
    protect_extra = protect_report()
    protect_extra["extra_field"] = True
    protect_action_extra = protect_report()
    protect_action_extra["actions"][0]["extra_field"] = True
    for label, instance in (
        ("top-level extra", protect_extra),
        ("action extra", protect_action_extra),
    ):
        if protect_validator.is_valid(instance):
            print(f"FAIL schema protect negative self-check accepted {label}")
            failed += 1
    failed += path_schema_check(
        "protect.schema.json actions.path",
        protect_schema,
        lambda p: protect_report(action_path=p),
    )
    failed += path_schema_check(
        "protect.schema.json actions.destination",
        protect_schema,
        lambda p: protect_report(destination=p),
    )
    failed += path_schema_check(
        "protect.schema.json private_archive_dir",
        protect_schema,
        lambda p: protect_report(private_dir=p),
    )
    def harden_report(target="app.js", change="app.js", mapping=None):
        return {
            "schema_version": "1.0",
            "tool": {"name": "nrea", "version": "0.8.0"},
            "generated_utc": "2026-01-01T00:00:00Z",
            "source_label": "release",
            "output_label": "out",
            "adapter": "js-terser",
            "adapter_version": "5.51.4",
            "tool_command": "node nrea-js-terser.mjs",
            "dry_run": True,
            "targets": [target],
            "changes": [
                {
                    "path": change,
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
            "mapping_archive": mapping,
            "rollback": "test",
            "notes": [],
        }

    harden_validator = jsonschema.Draft202012Validator(harden_schema)
    if not harden_validator.is_valid(harden_report()):
        print("FAIL schema path self-check harden.schema.json null mapping_archive rejected")
        failed += 1
    harden_extra = harden_report()
    harden_extra["extra_field"] = True
    harden_change_extra = harden_report()
    harden_change_extra["changes"][0]["extra_field"] = True
    for label, instance in (
        ("top-level extra", harden_extra),
        ("change extra", harden_change_extra),
    ):
        if harden_validator.is_valid(instance):
            print(f"FAIL schema harden negative self-check accepted {label}")
            failed += 1
    failed += path_schema_check(
        "harden.schema.json targets",
        harden_schema,
        lambda p: harden_report(target=p),
    )
    failed += path_schema_check(
        "harden.schema.json changes",
        harden_schema,
        lambda p: harden_report(change=p),
    )
    failed += path_schema_check(
        "harden.schema.json mapping_archive",
        harden_schema,
        lambda p: harden_report(mapping=p),
    )
    for name, expected in (
        ("provenance.json", "provenance"),
        ("provenance-file.json", "provenance"),
        ("nrea-provenance.json", "provenance"),
        ("provenance-copy.json", "provenance"),
        ("verify-provenance.json", "provenance-verify"),
        ("provenance-verify.json", "provenance-verify"),
        ("provenance-verification.json", "provenance-verify"),
        ("verify-provenance-copy.json", "provenance-verify"),
    ):
        if provenance_schema_kind(name) != expected:
            print(f"FAIL schema name matcher self-check: {name} expected {expected}")
            failed += 1

    provenance_base = {
        "schema_version": "1.0",
        "payload_type": "application/vnd.in-toto+json",
        "public_key": "a" * 64,
        "statement_sha256": "b" * 64,
        "signature": "c" * 128,
        "statement": {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {
                    "name": "protected",
                    "digest": {"sha256": "d" * 64},
                }
            ],
            "predicate_type": "https://slsa.dev/provenance/v1",
            "predicate": {
                "build_definition": {
                    "build_type": "https://github.com/dolev159/Nrea/attest/v1",
                    "external_parameters": {
                        "profile": "standard",
                        "policy_name": "nrea-standard",
                        "tool": {"name": "nrea", "version": "0.8.0"},
                        "manifest_sha256": "e" * 64,
                        "file_count": 1,
                    },
                },
                "run_details": {
                    "builder": {"id": "nrea"},
                    "metadata": {
                        "invocation_id": "nrea-" + "0" * 32,
                        "generated_utc": "2026-01-01T00:00:00Z",
                    },
                },
            },
        },
    }
    pv = jsonschema.Draft202012Validator(provenance_schema)
    if not pv.is_valid(provenance_base):
        print("FAIL schema provenance self-check base envelope rejected")
        failed += 1
    import copy

    def mutated(fn):
        value = copy.deepcopy(provenance_base)
        fn(value)
        return value

    provenance_bad = [
        ("uppercase signature", lambda v: v.__setitem__("signature", "C" * 128)),
        ("missing manifest_sha256", lambda v: v["statement"]["predicate"]["build_definition"]["external_parameters"].pop("manifest_sha256")),
        ("empty profile", lambda v: v["statement"]["predicate"]["build_definition"]["external_parameters"].__setitem__("profile", "")),
        ("empty policy_name", lambda v: v["statement"]["predicate"]["build_definition"]["external_parameters"].__setitem__("policy_name", "")),
        ("empty tool.version", lambda v: v["statement"]["predicate"]["build_definition"]["external_parameters"]["tool"].__setitem__("version", "")),
        ("empty started_on", lambda v: v["statement"]["predicate"]["run_details"]["metadata"].__setitem__("started_on", "")),
        ("extra digest algorithm", lambda v: v["statement"]["subject"][0]["digest"].__setitem__("sha512", "x" * 64)),
        ("bad invocation_id", lambda v: v["statement"]["predicate"]["run_details"]["metadata"].__setitem__("invocation_id", "x")),
        ("bad generated_utc", lambda v: v["statement"]["predicate"]["run_details"]["metadata"].__setitem__("generated_utc", "not-a-date")),
        ("absolute subject name", lambda v: v["statement"]["subject"][0].__setitem__("name", "/abs/path")),
        ("extra top-level field", lambda v: v.__setitem__("extra", True)),
    ]
    for label, fn in provenance_bad:
        if pv.is_valid(mutated(fn)):
            print(f"FAIL schema provenance negative self-check accepted {label}")
            failed += 1

    verify_base = {
        "present": True,
        "valid": True,
        "signature_valid": True,
        "signature_trusted": True,
        "subject_digest_matches_manifest": True,
        "issues": [],
        "notes": [],
    }
    pvv = jsonschema.Draft202012Validator(provenance_verify_schema)
    if not pvv.is_valid(verify_base):
        print("FAIL schema provenance-verify self-check base result rejected")
        failed += 1
    verify_null = copy.deepcopy(verify_base)
    verify_null["signature_valid"] = None
    if not pvv.is_valid(verify_null):
        print("FAIL schema provenance-verify rejected nullable signature_valid")
        failed += 1

    def verify_mutated(fn):
        value = copy.deepcopy(verify_base)
        fn(value)
        return value

    verify_bad = [
        ("missing present", lambda v: v.pop("present")),
        ("non-bool valid", lambda v: v.__setitem__("valid", "yes")),
        ("non-array issues", lambda v: v.__setitem__("issues", "bad")),
        ("extra field", lambda v: v.__setitem__("extra", True)),
    ]
    for label, fn in verify_bad:
        if pvv.is_valid(verify_mutated(fn)):
            print(f"FAIL schema provenance-verify negative self-check accepted {label}")
            failed += 1

    examples_root = SCHEMAS / "examples"
    if examples_root.is_dir() and len(sys.argv) == 1:
        for kind, expect_valid in (("valid", True), ("invalid", False)):
            folder = examples_root / kind
            if not folder.is_dir():
                print(f"FAIL missing schema examples directory {folder}")
                failed += 1
                continue
            for path in sorted(folder.glob("*.json")):
                schema_path = SCHEMAS / f"{path.stem}.schema.json"
                if not schema_path.is_file():
                    failed += 1
                    print(f"FAIL {path}: no matching schema {schema_path.name}")
                    continue
                try:
                    instance = load(path)
                    schema = load(schema_path)
                    validator = jsonschema.Draft202012Validator(schema)
                    is_valid = validator.is_valid(instance)
                except Exception as exc:  # noqa: BLE001
                    failed += 1
                    print(f"FAIL {path}: example check error ({type(exc).__name__}: {exc})")
                    continue
                if is_valid != expect_valid:
                    failed += 1
                    expectation = "valid" if expect_valid else "invalid"
                    print(f"FAIL {path}: expected {expectation} example")
                else:
                    checked += 1

    print(f"schema validation: checked={checked} failed={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
