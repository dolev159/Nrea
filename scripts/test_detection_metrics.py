#!/usr/bin/env python3
"""Tests for scripts/detection_metrics.py (stdlib unittest only, no network).

Run from the repository root:
    python scripts/test_detection_metrics.py

Uses a tiny fake NREA CLI written into a temp directory; it does not require the
built Rust binary.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "detection_metrics.py"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


METRICS = load_module("nrea_detection_metrics_under_test", SCRIPT)

FAKE_CLI = '''#!/usr/bin/env python3
import json
import sys
from pathlib import Path


def main():
    here = Path(__file__).resolve().parent
    scenario = json.loads((here / "scenario.json").read_text(encoding="utf-8"))
    args = sys.argv[1:]
    report_path = None
    if "--json" in args:
        index = args.index("--json")
        if index + 1 < len(args):
            report_path = Path(args[index + 1])
    if scenario.get("stderr"):
        print(scenario["stderr"], file=sys.stderr)
    if scenario.get("write_report", True) and report_path is not None:
        findings = scenario.get("findings", [])
        report = {
            "schema_version": "1.0",
            "tool": {"name": "fake-nrea", "version": "0.0-test"},
            "generated_utc": "2026-01-01T00:00:00Z",
            "root_label": "detection-corpus",
            "profile": "standard",
            "policy_name": "fake-standard",
            "policy_schema_version": "1.0",
            "files_scanned": scenario.get("files_scanned", 0),
            "directories_scanned": 1,
            "total_bytes": 1,
            "findings": findings,
            "summary": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0,
                "total": len(findings),
            },
            "assets": [],
            "capabilities": [],
            "completeness": {
                "complete": scenario.get("complete", True),
                "skipped": [],
                "notes": [],
            },
            "limitations": [],
        }
        report_path.write_text(json.dumps(report), encoding="utf-8")
    return int(scenario.get("exit_code", 0))


if __name__ == "__main__":
    sys.exit(main())
'''


def finding(rule_id: str, path: str, origin: str = "builtin-scanner") -> dict:
    return {
        "id": f"{rule_id}:{path}",
        "rule_id": rule_id,
        "title": "synthetic test finding",
        "severity": "low",
        "category": "test",
        "path": path,
        "origin": origin,
        "evidence": "synthetic",
        "remediation": "synthetic",
    }


def expected_finding_dicts(corpus=None) -> list[dict]:
    return [
        finding(rule, path)
        for rule, path in sorted(METRICS.expected_findings(METRICS.CORPUS if corpus is None else corpus))
    ]


def make_fake_cli(tmp_path: Path, scenario: dict) -> Path:
    cli_dir = Path(tmp_path) / "fake-cli"
    cli_dir.mkdir(parents=True, exist_ok=True)
    fake = cli_dir / "fake_nrea.py"
    fake.write_text(FAKE_CLI, encoding="utf-8", newline="\n")
    scenario = dict(scenario)
    scenario.setdefault("files_scanned", len(METRICS.CORPUS))
    (cli_dir / "scenario.json").write_text(
        json.dumps(scenario, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return fake


def run_main(argv: list[str]) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = METRICS.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class CorpusTests(unittest.TestCase):
    def test_corpus_materialization_is_deterministic_and_has_safe_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = METRICS.materialize_corpus(Path(tmp) / "one")
            second = METRICS.materialize_corpus(Path(tmp) / "two")
            self.assertEqual(first, second)
            self.assertEqual(
                METRICS.corpus_fingerprint(first), METRICS.corpus_fingerprint(second)
            )
            self.assertEqual(len(first), len(METRICS.CORPUS))
            self.assertEqual(len(first), 135)
            self.assertEqual(METRICS.corpus_fingerprint(first), "80afdf9680443475b9ded06a9b7e78db695b04b15255d912107ef5f02b1c00db")
            for rel, data in first.items():
                self.assertNotIn("\\", rel)
                self.assertFalse(rel.startswith("/"))
                self.assertNotIn("..", rel.split("/"))
                self.assertNotIn(b"\r\n", data)
                self.assertEqual((Path(tmp) / "one" / rel).read_bytes(), data)
            self.assertEqual(
                sorted(p.relative_to(Path(tmp) / "one").as_posix() for p in (Path(tmp) / "one").rglob("*") if p.is_file()),
                sorted(first),
            )

    def test_every_scored_rule_has_positive_labels_and_hard_negatives_exist(self):
        expected = METRICS.expected_findings()
        self.assertEqual(len(expected), 54)
        self.assertEqual(set(METRICS.SCORED_RULES), {rule for rule, _ in expected})
        support = {
            rule: sum(1 for r, _ in expected if r == rule)
            for rule in METRICS.SCORED_RULES
        }
        self.assertTrue(all(count >= 1 for count in support.values()), support)
        self.assertEqual(sum(support.values()), len(expected))
        self.assertEqual(
            support,
            {
                "NREA-ARCH-001": 3,
                "NREA-ASSET-001": 4,
                "NREA-CFG-001": 11,
                "NREA-DBG-001": 5,
                "NREA-DOC-001": 3,
                "NREA-MAP-001": 7,
                "NREA-META-001": 4,
                "NREA-SEC-001": 2,
                "NREA-SEC-002": 2,
                "NREA-SEC-003": 2,
                "NREA-SEC-004": 3,
                "NREA-SEC-005": 2,
                "NREA-SRC-001": 6,
            },
        )
        kinds = {
            kind: sum(1 for item in METRICS.CORPUS if item.kind == kind)
            for kind in ("positive", "negative", "hard-negative")
        }
        self.assertEqual(kinds, {"positive": 54, "negative": 15, "hard-negative": 66})

        by_path = {item.path: item for item in METRICS.CORPUS}
        # Hard negative examples explicitly required by the benchmark scope.
        mono = by_path["vendor/MonoBleedingEdge/EmbedRuntime/settings.map"]
        self.assertEqual(mono.expected, ())
        self.assertIn("<Settings>", mono.content)
        self.assertEqual(by_path["docs/env-placeholder.txt"].expected, ())
        self.assertEqual(by_path["README.md"].expected, ())
        self.assertEqual(by_path["dist/app.js"].expected, ())
        # Stock standard policy intentionally globs **/.env.* as dev config;
        # this placeholder remains a hard negative for secret rules only.
        self.assertEqual(by_path["config/.env.example"].expected, ("NREA-CFG-001",))

        # All required positive categories are represented.
        for path in (
            "src/engine.ts",
            "debug/game.pdb",
            "config/dev.json",
            "dist/app.js.map",
            "docs/design-notes.md",
            "dist/entitlement-check.js",
        ):
            self.assertTrue(by_path[path].expected, path)

    def test_expanded_coverage_and_kind_consistency(self):
        by_path = {item.path: item for item in METRICS.CORPUS}
        for item in METRICS.CORPUS:
            self.assertIn(item.kind, {"positive", "negative", "hard-negative"}, item.path)
            if item.kind == "positive":
                self.assertTrue(item.expected, item.path)
            else:
                self.assertEqual(item.expected, (), item.path)

        new_positives = {
            "assets/private-design.secret.dat": "NREA-ASSET-001",
            "data/private-customers.json": "NREA-ASSET-001",
            "models/proprietary-weights.onnx": "NREA-ASSET-001",
            "src/core/engine.rs": "NREA-SRC-001",
            "src/runtime.mjs": "NREA-SRC-001",
            "src/player.cjs": "NREA-SRC-001",
            "src/ui/widget.tsx": "NREA-SRC-001",
            "symbols/Game.dSYM/Contents/Info.plist": "NREA-DBG-001",
            "debug/game.sym": "NREA-DBG-001",
            "debug/app.dbg": "NREA-DBG-001",
            "dist/index.js.map": "NREA-MAP-001",
            "dist/duplicate-keys.js.map": "NREA-MAP-001",
            "dist/bom.js.map": "NREA-MAP-001",
            "dist/mappings-only.map": "NREA-MAP-001",
            "web/appsettings.Development.json": "NREA-CFG-001",
            "services/appsettings.Payments.Development.json": "NREA-CFG-001",
            "config/dev.properties": "NREA-CFG-001",
            "config/development.json": "NREA-CFG-001",
            "config/application-development.properties": "NREA-CFG-001",
            "config/settings.dev.json": "NREA-CFG-001",
            "docs/architecture-internal.md": "NREA-DOC-001",
            "internal/pricing.md": "NREA-DOC-001",
            "assets/Thumbs.db": "NREA-META-001",
            "web/.gitignore": "NREA-META-001",
            "config/db-settings.ini": "NREA-SEC-004",
            "config/passwd-assignment.ini": "NREA-SEC-004",
            "docs/key-rsa-example.txt": "NREA-SEC-001",
            "config/cloud-asia-example.txt": "NREA-SEC-002",
            "config/github-pat-example.txt": "NREA-SEC-003",
            "config/session-jwt-example.txt": "NREA-SEC-005",
            "dist/license-helper.js": "NREA-ARCH-001",
            "dist/account.js": "NREA-ARCH-001",
        }
        for path, rule in new_positives.items():
            self.assertEqual(by_path[path].expected, (rule,), path)

        new_hard_negatives = (
            "config/db-settings.json",
            "config/appsettings.Production.json",
            "config/settings.Development.json.example",
            "config/feature.dev.json.bak",
            "config/development-notes.md",
            "internal-notes/readme.txt",
            "docs/design-notes.txt",
            "docs/security-guidance.md",
            "docs/key-policy.md",
            "config/short-value.txt",
            "config/unquoted-value.txt",
            "config/template-value.txt",
            "config/cloud-lower.txt",
            "config/token-short.txt",
            "config/jwt-short.txt",
            "assets/array.map",
            "assets/empty.map",
            "assets/source-map.json",
            "dist/app.js.map.txt",
            "packages/readme.nupkg.txt",
            "debug/readme.md",
            "src/engine.ts.bak",
            "public/vendor.min.js",
            "dist/license.js",
            "config/application-staging.properties",
            "config/dev.json.example",
            "config/not-dev.properties",
            "config/settings.Production.json",
            "config/appsettings.Development.json.txt",
            "config/dev.yaml",
            "docs/design-notes.md.bak",
            "docs/internal-guide.md",
            "notes/internal-notes.txt",
            "docs/entitlement-notes.md",
            "docs/pricing-overview.md",
            "web/.gitignore.bak",
            "packages/app.nupkg.sha512",
            "src/app.user.txt",
            "private/readme.txt",
            "assets/proprietor-model.dat",
            "assets/public-poster.png",
            "tools/src/helper.cjs.bak",
            "src/player.mjs.bak",
            "docs/example.go.txt",
            "vendor/third_party/main.pyc",
            "symbols/game.pdb.txt",
            "symbols/app.dSYM.txt",
            "assets/empty-object.map",
            "assets/bad-array.map",
            "assets/null.map",
            "assets/whitespace.map",
            "config/cloud-long.txt",
            "config/ghp-29.txt",
            "config/space-value.txt",
            "config/my-key-value.txt",
            "config/angle-value.txt",
            "config/jwt-not-eyj.txt",
            "docs/key-lower-example.txt",
            "docs/pgp-block-example.txt",
            "assets/icon.bin",
            "docs/plan-rules.txt",
        )
        for path in new_hard_negatives:
            self.assertEqual(by_path[path].expected, (), path)

    def test_real_world_derived_corpus_is_deterministic_and_labeled(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = METRICS.materialize_corpus(Path(tmp) / "one", METRICS.REAL_WORLD_CORPUS)
            second = METRICS.materialize_corpus(Path(tmp) / "two", METRICS.REAL_WORLD_CORPUS)
            self.assertEqual(first, second)
            self.assertEqual(
                METRICS.corpus_fingerprint(first), METRICS.corpus_fingerprint(second)
            )
            self.assertEqual(len(first), 37)
            self.assertEqual(len(METRICS.expected_findings(METRICS.REAL_WORLD_CORPUS)), 33)
            for rel, data in first.items():
                self.assertNotIn("\\", rel)
                self.assertFalse(rel.startswith("/"))
                self.assertNotIn("..", rel.split("/"))
                self.assertNotIn(b"\r\n", data)
            kinds = {
                kind: sum(1 for item in METRICS.REAL_WORLD_CORPUS if item.kind == kind)
                for kind in ("positive", "negative", "hard-negative")
            }
            self.assertEqual(kinds, {"positive": 28, "negative": 4, "hard-negative": 5})
            for item in METRICS.REAL_WORLD_CORPUS:
                self.assertTrue(item.source_path, item.path)
                self.assertTrue((ROOT / item.source_path).is_file(), item.source_path)
                self.assertEqual(item.content, "", item.path)
                if item.kind == "positive":
                    self.assertTrue(item.expected, item.path)
                else:
                    self.assertEqual(item.expected, (), item.path)

    def test_validation_rejects_unsafe_or_unscored_corpus_labels(self):
        with self.assertRaises(ValueError):
            METRICS._validate_corpus(
                [METRICS.CorpusFile("../escape.txt", "x\n", (), "negative", "")]
            )
        with self.assertRaises(ValueError):
            METRICS._validate_corpus(
                [METRICS.CorpusFile("a.txt", "x\n", ("NREA-UNKNOWN-999",), "positive", "")]
            )
        with self.assertRaises(ValueError):
            METRICS._validate_corpus(
                [
                    METRICS.CorpusFile("a.txt", "x\n", (), "negative", ""),
                    METRICS.CorpusFile("a.txt", "y\n", (), "negative", ""),
                ]
            )
        with self.assertRaises(ValueError):
            METRICS._validate_corpus(
                [METRICS.CorpusFile("a.txt", "", (), "negative", "", "../escape")]
            )
        with self.assertRaises(ValueError):
            METRICS._validate_corpus(
                [METRICS.CorpusFile("a.txt", "", (), "negative", "", "missing-source-file.txt")]
            )
        with self.assertRaises(ValueError):
            METRICS._validate_corpus(
                [METRICS.CorpusFile("a.txt", "x", (), "negative", "", "README.md")]
            )


class MetricsTests(unittest.TestCase):
    def test_score_findings_handles_undefined_metrics_without_inflating(self):
        out = METRICS.score_findings([], [], ["R1"])
        self.assertIsNone(out["rules"]["R1"]["precision"])
        self.assertIsNone(out["rules"]["R1"]["recall"])
        self.assertIsNone(out["rules"]["R1"]["f1"])
        self.assertIsNone(out["micro"]["precision"])
        self.assertIsNone(out["micro"]["recall"])
        self.assertIsNone(out["micro"]["f1"])
        self.assertIsNone(out["macro"]["precision"])
        self.assertIsNone(out["macro"]["recall"])
        self.assertEqual(out["macro"]["rules_with_precision"], 0)

        out = METRICS.score_findings(
            [("R1", "a")],
            [("R2", "b")],
            ["R1", "R2"],
        )
        self.assertEqual(out["rules"]["R1"]["fn"], 1)
        self.assertIsNone(out["rules"]["R1"]["precision"])
        self.assertEqual(out["rules"]["R1"]["recall"], 0.0)
        self.assertEqual(out["rules"]["R2"]["fp"], 1)
        self.assertEqual(out["rules"]["R2"]["precision"], 0.0)
        self.assertIsNone(out["rules"]["R2"]["recall"])
        self.assertEqual(out["micro"]["precision"], 0.0)
        self.assertEqual(out["micro"]["recall"], 0.0)
        self.assertEqual(out["micro"]["f1"], 0.0)
        self.assertEqual(out["macro"]["precision"], 0.0)
        self.assertEqual(out["macro"]["recall"], 0.0)
        self.assertEqual(out["macro"]["f1"], 0.0)
        self.assertEqual(out["false_positives"], [{"rule_id": "R2", "path": "b"}])
        self.assertEqual(out["false_negatives"], [{"rule_id": "R1", "path": "a"}])

    def test_perfect_fake_cli_passes_writes_json_and_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            findings = expected_finding_dicts()
            findings.append(finding("NREA-INT-001", "."))
            findings.append(finding("NREA-EXT-GITLEAKS", "docs/key-example.txt", origin="external:gitleaks"))
            fake = make_fake_cli(tmp_path, {"findings": findings, "exit_code": 1})
            out_path = tmp_path / "out" / "metrics.json"
            code, stdout, stderr = run_main(
                ["--nrea", str(fake), "--json-out", str(out_path)]
            )
            self.assertEqual(code, 0, stderr)
            self.assertEqual(stderr, "")
            result = json.loads(stdout)
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), result)

            self.assertEqual(result["measurement"], "MEASURED")
            self.assertEqual(result["scope"], "synthetic-controlled-corpus")
            self.assertIn("not evidence of real-world", result["claim"])
            self.assertTrue(result["passed"])
            self.assertEqual(result["threshold_failures"], [])
            self.assertEqual(result["corpus"]["files"], 135)
            self.assertEqual(result["corpus"]["expected_findings"], 54)
            self.assertEqual(result["corpus"]["positive_files"], 54)
            self.assertEqual(result["corpus"]["negative_files"], 81)
            self.assertEqual(result["corpus"]["hard_negative_files"], 66)
            self.assertEqual(result["scanner"]["name"], "fake-nrea")
            self.assertEqual(result["scanner"]["version"], "0.0-test")
            self.assertEqual(result["scanner"]["exit_code"], 1)
            self.assertEqual(result["scanner"]["files_scanned"], 135)
            self.assertTrue(result["scanner"]["complete"])
            self.assertEqual(
                result["ignored_builtin_findings"],
                [{"rule_id": "NREA-INT-001", "path": "."}],
            )
            self.assertEqual(result["unexpected_builtin_findings"], [])
            self.assertEqual(result["duplicate_builtin_findings"], [])
            self.assertEqual(result["false_positives"], [])
            self.assertEqual(result["false_negatives"], [])
            self.assertEqual(result["micro"]["tp"], 54)
            self.assertEqual(result["micro"]["fp"], 0)
            self.assertEqual(result["micro"]["fn"], 0)
            self.assertEqual(result["micro"]["precision"], 1.0)
            self.assertEqual(result["micro"]["recall"], 1.0)
            self.assertEqual(result["micro"]["f1"], 1.0)
            self.assertEqual(result["macro"]["precision"], 1.0)
            self.assertEqual(result["macro"]["recall"], 1.0)
            self.assertEqual(result["macro"]["f1"], 1.0)
            self.assertEqual(result["macro"]["rules_with_precision"], 13)
            for rule in METRICS.SCORED_RULES:
                row = result["rules"][rule]
                self.assertEqual(row["tp"], row["support"], rule)
                self.assertEqual(row["fp"], 0, rule)
                self.assertEqual(row["fn"], 0, rule)
                self.assertEqual(row["precision"], 1.0, rule)
                self.assertEqual(row["recall"], 1.0, rule)
                self.assertEqual(row["f1"], 1.0, rule)
            self.assertTrue(any("not a real-world" in note for note in result["limitations"]))
            self.assertNotIn(str(tmp_path), stdout)
            self.assertNotIn(str(tmp_path), out_path.read_text(encoding="utf-8"))

            again = METRICS.run_benchmark(fake)
            self.assertEqual(again, result)

    def test_false_positive_false_negative_and_threshold_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            findings = expected_finding_dicts()
            missing = ("NREA-SEC-003", "config/token-example.txt")
            findings = [
                item
                for item in findings
                if (item["rule_id"], item["path"]) != missing
            ]
            findings.append(finding("NREA-MAP-001", "assets/lookup.map"))
            fake = make_fake_cli(tmp_path, {"findings": findings, "exit_code": 1})

            code, stdout, stderr = run_main(["--nrea", str(fake)])
            self.assertEqual(code, 1)
            result = json.loads(stdout)
            self.assertFalse(result["passed"])
            self.assertIn("NREA-SEC-003 recall", stderr)
            self.assertIn("NREA-MAP-001 precision", stderr)
            self.assertEqual(result["micro"]["tp"], 53)
            self.assertEqual(result["micro"]["fp"], 1)
            self.assertEqual(result["micro"]["fn"], 1)
            self.assertAlmostEqual(result["micro"]["precision"], 53 / 54)
            self.assertAlmostEqual(result["micro"]["recall"], 53 / 54)
            self.assertAlmostEqual(result["micro"]["f1"], 53 / 54)
            self.assertEqual(result["rules"]["NREA-MAP-001"]["tp"], 7)
            self.assertEqual(result["rules"]["NREA-MAP-001"]["fp"], 1)
            self.assertEqual(result["rules"]["NREA-MAP-001"]["fn"], 0)
            self.assertAlmostEqual(result["rules"]["NREA-MAP-001"]["precision"], 7 / 8)
            self.assertEqual(result["rules"]["NREA-MAP-001"]["recall"], 1.0)
            self.assertEqual(result["rules"]["NREA-SEC-003"]["tp"], 1)
            self.assertEqual(result["rules"]["NREA-SEC-003"]["fp"], 0)
            self.assertEqual(result["rules"]["NREA-SEC-003"]["fn"], 1)
            self.assertEqual(result["rules"]["NREA-SEC-003"]["precision"], 1.0)
            self.assertAlmostEqual(result["rules"]["NREA-SEC-003"]["recall"], 0.5)
            # Macro averages cover all 13 defined rules.
            self.assertAlmostEqual(result["macro"]["precision"], (12 + 7 / 8) / 13)
            self.assertAlmostEqual(result["macro"]["recall"], (12 + 0.5) / 13)
            self.assertAlmostEqual(result["macro"]["f1"], (11 + 14 / 15 + 2 / 3) / 13)
            self.assertEqual(
                result["false_positives"],
                [{"rule_id": "NREA-MAP-001", "path": "assets/lookup.map"}],
            )
            self.assertEqual(
                result["false_negatives"],
                [{"rule_id": "NREA-SEC-003", "path": "config/token-example.txt"}],
            )

            # Thresholds are configurable: all zero floors pass despite errors.
            code, stdout, stderr = run_main(
                [
                    "--nrea",
                    str(fake),
                    "--min-precision",
                    "0",
                    "--min-recall",
                    "0",
                    "--min-rule-precision",
                    "0",
                    "--min-rule-recall",
                    "0",
                ]
            )
            self.assertEqual(code, 0, stderr)
            self.assertEqual(stderr, "")
            relaxed = json.loads(stdout)
            self.assertTrue(relaxed["passed"])
            self.assertEqual(relaxed["threshold_failures"], [])
            self.assertEqual(relaxed["thresholds"]["micro_precision"], 0.0)
            self.assertEqual(relaxed["thresholds"]["rule_recall"], 0.0)

            # Explicit aggregate flags override the convenience aliases.
            code, stdout, _ = run_main(
                [
                    "--nrea",
                    str(fake),
                    "--min-micro-precision",
                    "0.99",
                    "--min-micro-recall",
                    "0",
                    "--min-macro-precision",
                    "0",
                    "--min-macro-recall",
                    "0",
                    "--min-rule-precision",
                    "0",
                    "--min-rule-recall",
                    "0",
                ]
            )
            self.assertEqual(code, 1)
            strict = json.loads(stdout)
            self.assertEqual(
                strict["threshold_failures"],
                [f"micro_precision {53 / 54:.6f} < 0.9900"],
            )

    def test_duplicates_and_external_origin_findings_are_not_double_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            findings = expected_finding_dicts()
            findings.append(finding("NREA-SEC-001", "docs/key-example.txt"))
            findings.append(finding("NREA-MAP-001", "assets/lookup.map", origin="external:gitleaks"))
            fake = make_fake_cli(tmp_path, {"findings": findings})
            result = METRICS.run_benchmark(fake)
            self.assertTrue(result["passed"], result["threshold_failures"])
            self.assertEqual(result["micro"]["tp"], 54)
            self.assertEqual(result["micro"]["fp"], 0)
            self.assertEqual(result["micro"]["fn"], 0)
            self.assertEqual(
                result["duplicate_builtin_findings"],
                [{"rule_id": "NREA-SEC-001", "path": "docs/key-example.txt"}],
            )

    def test_unexpected_builtin_rule_incomplete_scan_and_file_count_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            findings = expected_finding_dicts()
            findings.append(finding("NREA-WASM-001", "dist/app.js"))
            fake = make_fake_cli(
                tmp_path,
                {"findings": findings, "complete": False, "files_scanned": 134},
            )
            code, stdout, stderr = run_main(
                [
                    "--nrea",
                    str(fake),
                    "--min-precision",
                    "0",
                    "--min-recall",
                    "0",
                    "--min-rule-precision",
                    "0",
                    "--min-rule-recall",
                    "0",
                ]
            )
            self.assertEqual(code, 1)
            result = json.loads(stdout)
            self.assertFalse(result["passed"])
            failures = result["threshold_failures"]
            self.assertIn("scan completeness.complete is false", failures)
            self.assertIn("files_scanned does not equal the corpus file count", failures)
            self.assertTrue(
                any("unexpected built-in finding NREA-WASM-001:dist/app.js" in item for item in failures),
                failures,
            )
            self.assertEqual(
                result["unexpected_builtin_findings"],
                [{"rule_id": "NREA-WASM-001", "path": "dist/app.js"}],
            )
            self.assertIn("threshold failure:", stderr)

    def test_real_world_corpus_fake_cli_and_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            findings = expected_finding_dicts(METRICS.REAL_WORLD_CORPUS)
            fake = make_fake_cli(
                tmp_path,
                {"findings": findings, "exit_code": 1, "files_scanned": 37},
            )
            code, stdout, stderr = run_main(
                ["--nrea", str(fake), "--corpus", "real-world-derived"]
            )
            self.assertEqual(code, 0, stderr)
            result = json.loads(stdout)
            self.assertEqual(result["measurement"], "MEASURED")
            self.assertEqual(result["scope"], "repository-derived-real-code-corpus")
            self.assertEqual(result["corpus_selection"], "real-world-derived")
            self.assertEqual(result["corpus"]["name"], "detection-corpus-real-world-derived")
            self.assertEqual(result["corpus"]["files"], 37)
            self.assertEqual(result["corpus"]["expected_findings"], 33)
            self.assertEqual(result["corpus"]["positive_files"], 28)
            self.assertEqual(result["corpus"]["negative_files"], 9)
            self.assertEqual(result["corpus"]["hard_negative_files"], 5)
            self.assertEqual(result["micro"]["tp"], 33)
            self.assertEqual(result["micro"]["fp"], 0)
            self.assertEqual(result["micro"]["fn"], 0)
            self.assertIn("not independent third-party real-world", result["claim"])
            self.assertTrue(result["passed"])
            again = METRICS.run_benchmark(fake, corpus_name="real-world-derived")
            self.assertEqual(again, result)
            with self.assertRaises(ValueError):
                METRICS.run_benchmark(fake, corpus_name="unknown")

    def test_external_manifest_ingestion_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "external-root"
            (root / "config").mkdir(parents=True)
            (root / "src").mkdir()
            (root / "docs").mkdir()
            (root / "config" / "dev.json").write_text('{"environment":"development"}\n', encoding="utf-8")
            (root / "src" / "app.js").write_text("export const value = 1;\n", encoding="utf-8")
            (root / "docs" / "guide.md").write_text("# Guide\nBenign documentation.\n", encoding="utf-8")
            manifest = {
                "schema": METRICS.EXTERNAL_MANIFEST_SCHEMA,
                "name": "external-demo",
                "source": "https://example.invalid/pinned-corpus",
                "license": "MIT",
                "notes": "caller-attested labels",
                "files": [
                    {"path": "config/dev.json", "expected": ["NREA-CFG-001"], "kind": "positive", "note": "dev config",
                     "sha256": hashlib.sha256((root / "config" / "dev.json").read_bytes()).hexdigest()},
                    {"path": "src/app.js", "expected": ["NREA-SRC-001"], "kind": "positive"},
                    {"path": "docs/guide.md", "expected": [], "kind": "hard-negative"},
                ],
            }
            manifest_path = tmp_path / "external-manifest.json"
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            findings = [
                finding("NREA-CFG-001", "config/dev.json"),
                finding("NREA-SRC-001", "src/app.js"),
                finding("NREA-INT-001", "."),
            ]
            fake = make_fake_cli(
                tmp_path / "fake",
                {"findings": findings, "exit_code": 1, "files_scanned": 3},
            )
            code, stdout, stderr = run_main([
                "--nrea", str(fake), "--corpus", "external",
                "--external-manifest", str(manifest_path), "--external-root", str(root),
            ])
            self.assertEqual(code, 0, stderr)
            result = json.loads(stdout)
            self.assertEqual(result["scope"], "external-labeled-corpus")
            self.assertEqual(result["corpus_selection"], "external")
            self.assertEqual(result["corpus"]["name"], "external-demo")
            self.assertEqual(result["corpus"]["files"], 3)
            self.assertEqual(result["corpus"]["expected_findings"], 2)
            self.assertEqual(result["corpus"]["positive_files"], 2)
            self.assertEqual(result["corpus"]["negative_files"], 1)
            self.assertEqual(result["corpus"]["hard_negative_files"], 1)
            self.assertEqual(result["micro"]["tp"], 2)
            self.assertEqual(result["micro"]["fp"], 0)
            self.assertEqual(result["micro"]["fn"], 0)
            self.assertIn("caller-attested", result["claim"])
            self.assertEqual(result["external_manifest"]["source"], "https://example.invalid/pinned-corpus")
            self.assertEqual(result["external_manifest"]["license"], "MIT")
            self.assertEqual(len(result["external_manifest"]["manifest_sha256"]), 64)
            self.assertTrue(result["passed"])
            self.assertNotIn(str(tmp_path), stdout)
            again = METRICS.run_benchmark(
                fake, corpus_name="external", external_manifest=manifest_path, external_root=root
            )
            self.assertEqual(again, result)

    def test_external_manifest_validation_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "root"
            root.mkdir()
            (root / "a.txt").write_text("x\n", encoding="utf-8")
            fake = make_fake_cli(tmp_path / "fake", {"findings": [], "files_scanned": 1})
            base = {
                "schema": METRICS.EXTERNAL_MANIFEST_SCHEMA,
                "name": "ext",
                "source": "https://example.invalid/source",
                "files": [{"path": "a.txt", "expected": [], "kind": "hard-negative"}],
            }
            manifest_path = tmp_path / "manifest.json"

            def run_with(data=None, raw=None):
                manifest_path.write_text(raw if raw is not None else json.dumps(data), encoding="utf-8")
                return run_main([
                    "--nrea", str(fake), "--corpus", "external",
                    "--external-manifest", str(manifest_path), "--external-root", str(root),
                ])

            for bad in [
                {**base, "extra": True},
                {**base, "schema": "wrong"},
                {**base, "name": "../bad"},
                {**base, "source": ""},
                {**base, "files": []},
                {**base, "files": [{"path": "../escape.txt", "expected": [], "kind": "negative"}]},
                {**base, "files": [{"path": "missing.txt", "expected": [], "kind": "negative"}]},
                {**base, "files": [{"path": "a.txt", "expected": ["NREA-UNKNOWN"], "kind": "positive"}]},
                {**base, "files": [{"path": "a.txt", "expected": [], "kind": "positive"}]},
                {**base, "files": [{"path": "a.txt", "expected": ["NREA-MAP-001"], "kind": "negative"}]},
                {**base, "files": [
                    {"path": "a.txt", "expected": [], "kind": "negative"},
                    {"path": "a.txt", "expected": [], "kind": "negative"},
                ]},
                {**base, "files": [{"path": "a.txt", "expected": [], "kind": "negative", "sha256": "XYZ"}]},
            ]:
                code, stdout, stderr = run_with(data=bad)
                self.assertEqual(code, 2, bad)
                self.assertEqual(stdout, "")
            mismatch = {**base, "files": [{"path": "a.txt", "expected": [], "kind": "negative", "sha256": "0" * 64}]}
            code, _, stderr = run_with(data=mismatch)
            self.assertEqual(code, 2)
            self.assertIn("sha256 mismatch", stderr)
            code, _, stderr = run_with(raw='{"schema":1,"schema":2}')
            self.assertEqual(code, 2)
            self.assertIn("duplicate JSON key", stderr)
            code, _, stderr = run_with(raw='not json')
            self.assertEqual(code, 2)
            code, stdout, stderr = run_main([
                "--nrea", str(fake), "--corpus", "external", "--external-root", str(root),
            ])
            self.assertEqual(code, 2)
            self.assertIn("requires --external-manifest and --external-root", stderr)
            code, stdout, stderr = run_main([
                "--nrea", str(fake), "--corpus", "synthetic",
                "--external-manifest", str(manifest_path), "--external-root", str(root),
            ])
            self.assertEqual(code, 2)
            self.assertIn("require --corpus external", stderr)

    def test_cli_errors_and_missing_report_return_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            failing = make_fake_cli(
                tmp_path / "failing",
                {"findings": [], "exit_code": 2, "stderr": "synthetic usage failure"},
            )
            code, stdout, stderr = run_main(["--nrea", str(failing)])
            self.assertEqual(code, 2)
            self.assertEqual(stdout, "")
            self.assertIn("exited with code 2", stderr)
            self.assertIn("synthetic usage failure", stderr)
            with self.assertRaises(METRICS.BenchmarkError):
                METRICS.run_benchmark(failing)

            missing = make_fake_cli(
                tmp_path / "missing",
                {"findings": [], "exit_code": 0, "write_report": False},
            )
            code, stdout, stderr = run_main(["--nrea", str(missing)])
            self.assertEqual(code, 2)
            self.assertEqual(stdout, "")
            self.assertIn("did not write", stderr)
            with self.assertRaises(METRICS.BenchmarkError):
                METRICS.run_benchmark(missing)

            code, stdout, stderr = run_main(["--nrea", str(tmp_path / "does-not-exist.exe")])
            self.assertEqual(code, 2)
            self.assertEqual(stdout, "")
            self.assertIn("not found", stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
