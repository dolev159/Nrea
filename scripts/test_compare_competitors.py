#!/usr/bin/env python3
"""Unit tests for competitor comparison scoring helpers."""
from __future__ import annotations

import unittest

from compare_competitors import (
    INTERSECTION_CATEGORIES,
    bla_file_categories,
    labeled_corpus,
    nrea_file_categories,
    score_labels,
)


class CompareCompetitorTests(unittest.TestCase):
    def test_labeled_corpus_has_positives_and_decoys(self) -> None:
        labels = {path: label for path, (_data, label) in labeled_corpus().items()}
        positives = [path for path, label in labels.items() if label not in (None, "ignore")]
        decoys = [path for path, label in labels.items() if label is None]
        self.assertGreaterEqual(len(positives), 7)
        self.assertGreaterEqual(len(decoys), 5)
        self.assertIn(".env.example", decoys)
        self.assertEqual(labels["config/dev.json"], "dev-config")
        self.assertIsNone(labels["dist/app.js"])

    def test_score_perfect_and_false_positive(self) -> None:
        labels = {"a.map": "source-map", "clean.js": None, "skip.js": "ignore"}
        hits = {"a.map": {"source-map"}}
        scored = score_labels(labels, hits, categories=INTERSECTION_CATEGORIES)
        self.assertEqual(scored["tp"], 1)
        self.assertEqual(scored["fp"], 0)
        self.assertEqual(scored["fn"], 0)
        self.assertEqual(scored["tn"], 1)
        noisy = score_labels(labels, {"a.map": {"source-map"}, "clean.js": {"source-map"}}, categories=None)
        self.assertEqual(noisy["fp"], 1)

    def test_nrea_categories_ignore_external_origin(self) -> None:
        report = {
            "findings": [
                {"rule_id": "NREA-MAP-001", "path": "a.map", "origin": "builtin-scanner"},
                {"rule_id": "NREA-SEC-002", "path": "x.js", "origin": "gitleaks"},
            ]
        }
        hits = nrea_file_categories(report)
        self.assertEqual(hits["a.map"], {"source-map"})
        self.assertNotIn("x.js", hits)

    def test_nrea_cfg_rule_splits_dotenv_from_dev_config(self) -> None:
        report = {
            "findings": [
                {"rule_id": "NREA-CFG-001", "path": ".env", "origin": "builtin-scanner"},
                {"rule_id": "NREA-CFG-001", "path": "config/dev.json", "origin": "builtin-scanner"},
            ]
        }
        hits = nrea_file_categories(report)
        self.assertEqual(hits[".env"], {"dotenv-secret"})
        self.assertEqual(hits["config/dev.json"], {"dev-config"})

    def test_bla_inspect_and_lint_map_to_categories(self) -> None:
        inspect = {
            "findings": [
                {
                    "file": "dist/app.js.map",
                    "kind": "embedded-source-text",
                    "representation": "standalone-map",
                },
                {
                    "file": "dist/inline.js",
                    "kind": "embedded-source-text",
                    "representation": "inline-map",
                },
            ]
        }
        lint = {
            "findings": [
                {
                    "relativePath": ".env",
                    "evidence": [{"id": "leaked-dotenv-secrets"}],
                }
            ]
        }
        hits = bla_file_categories(inspect, lint)
        self.assertEqual(hits["dist/app.js.map"], {"source-map"})
        self.assertEqual(hits["dist/inline.js"], {"inline-source-map"})
        self.assertEqual(hits[".env"], {"dotenv-secret"})

    def test_bla_map_reference_is_not_scored_as_a_source_map(self) -> None:
        inspect = {
            "findings": [
                {
                    "file": "dist/app.js",
                    "kind": "unverified-map-reference",
                    "representation": "reference",
                }
            ]
        }
        hits = bla_file_categories(inspect, None)
        self.assertEqual(hits["dist/app.js"], {"map-reference"})
        scored = score_labels({"dist/app.js": None}, hits, categories=None)
        self.assertEqual(scored["fp"], 0)
        self.assertEqual(scored["tn"], 1)


if __name__ == "__main__":
    unittest.main()
