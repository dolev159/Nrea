#!/usr/bin/env python3
"""Deterministic, honest precision/recall benchmark for built-in NREA scan rules.

This script materializes a small, fixed, synthetic labeled corpus in a temporary
directory, runs the built repository CLI (`nrea scan --no-config --profile
standard`), and compares emitted (rule_id, path) findings against the labels.

What the result means:
- MEASURED on this synthetic controlled corpus only.
- It is not a real-world precision/recall estimate and does not prove protection.
- Only built-in scanner findings whose rule_id is in SCORED_RULES are scored.
  NREA-INT-001 (missing repository integrity manifest) is out of scope and
  recorded separately. Optional external adapter findings are ignored.
- Malformed/incomplete scan output, missing corpus files, or unexpected
  built-in rules fail the benchmark instead of being silently dropped.

Stdlib only. No network access. No repository writes except an optional
--json-out file chosen by the caller.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import json
import re
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_THRESHOLD = 0.90
BENCHMARK_SCHEMA_VERSION = "1.0"
MEASUREMENT = "MEASURED"
SCOPE = "synthetic-controlled-corpus"
EXTERNAL_MANIFEST_SCHEMA = "nrea-detection-external-manifest-v1"
EXTERNAL_SCOPE = "external-labeled-corpus"
MAX_EXTERNAL_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_EXTERNAL_FILES = 100000
MAX_EXTERNAL_TOTAL_BYTES = 512 * 1024 * 1024
EXTERNAL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")

# File-level built-in rules exercised by this corpus. Archive/native/wasm rules
# need binary fixtures and are intentionally outside this small text corpus.
SCORED_RULES: tuple[str, ...] = (
    "NREA-ARCH-001",
    "NREA-ASSET-001",
    "NREA-CFG-001",
    "NREA-DBG-001",
    "NREA-DOC-001",
    "NREA-MAP-001",
    "NREA-META-001",
    "NREA-SEC-001",
    "NREA-SEC-002",
    "NREA-SEC-003",
    "NREA-SEC-004",
    "NREA-SEC-005",
    "NREA-SRC-001",
)

# Repository-level integrity check: every corpus without nrea-manifest.json gets
# NREA-INT-001 at path ".". It is not a file-exposure label, so it is excluded.
OUT_OF_SCOPE_BUILTIN_RULES: tuple[str, ...] = ("NREA-INT-001",)

LIMITATIONS: tuple[str, ...] = (
    "MEASURED only on a small first-party synthetic controlled corpus; not a real-world precision or recall estimate.",
    "Corpus files are tiny text placeholders, not real release artifacts, binaries, archives, or vendor SDKs.",
    "Labels encode the intended behavior of the stock standard profile on these fixtures; they are not independent ground truth from a third party.",
    "Only built-in scanner findings for SCORED_RULES are scored; NREA-INT-001 and optional external adapter findings are excluded.",
    "Passing thresholds is a regression signal for this corpus, not evidence of protection or absence of false positives on other inputs.",
)


def _synth(*parts: str) -> str:
    """Assemble synthetic secret-like strings at runtime so source text stays clean."""
    return "".join(parts)


@dataclass(frozen=True)
class CorpusFile:
    path: str
    content: str
    expected: tuple[str, ...] = ()
    kind: str = "negative"
    note: str = ""
    source_path: str | None = None


CORPUS: tuple[CorpusFile, ...] = (
    # --- Real positives for file-level built-in rules ---
    CorpusFile(
        "assets/proprietary-model.dat",
        "Synthetic proprietary asset placeholder.\n",
        ("NREA-ASSET-001",),
        "positive",
        "Sensitive asset glob matches *proprietary* in the path.",
    ),
    CorpusFile(
        "src/engine.ts",
        "export const add = (a: number, b: number) => a + b;\n",
        ("NREA-SRC-001",),
        "positive",
        "Denied source extension .ts shipped in the tree.",
    ),
    CorpusFile(
        "web/src/app.js",
        'console.log("synthetic source bundle");\n',
        ("NREA-SRC-001",),
        "positive",
        "JavaScript under a src/ path matches **/src/**/*.js.",
    ),
    CorpusFile(
        "debug/game.pdb",
        "synthetic pdb placeholder\n",
        ("NREA-DBG-001",),
        "positive",
        "Debug symbol extension .pdb.",
    ),
    CorpusFile(
        "symbols/app.debug",
        "synthetic debug placeholder\n",
        ("NREA-DBG-001",),
        "positive",
        "Debug symbol extension .debug.",
    ),
    CorpusFile(
        "dist/app.js.map",
        '{"version":3,"sources":["src/app.ts"],"sourcesContent":["const rate = 1;"],"mappings":"AAAA"}\n',
        ("NREA-MAP-001",),
        "positive",
        "JSON source map with embedded sourcesContent.",
    ),
    CorpusFile(
        "dist/vendor.js.map",
        '{"version":3,"sources":["vendor.js"],"names":[],"mappings":"AAAA"}\n',
        ("NREA-MAP-001",),
        "positive",
        "JSON source map without embedded sourcesContent.",
    ),
    CorpusFile(
        "dist/broken.js.map",
        '{"version":3,\n',
        ("NREA-MAP-001",),
        "positive",
        "Truncated JSON-like .map; built-in rule fails closed.",
    ),
    CorpusFile(
        "config/dev.json",
        '{"environment":"development","endpoint":"https://example.invalid"}\n',
        ("NREA-CFG-001",),
        "positive",
        "Development configuration glob config/dev.json.",
    ),
    CorpusFile(
        "config/application-dev.properties",
        "feature.flag=true\n",
        ("NREA-CFG-001",),
        "positive",
        "Java/Spring-style development config name.",
    ),
    CorpusFile(
        "config/.env",
        "APP_MODE=development\nAPI_KEY=<set-at-runtime>\n",
        ("NREA-CFG-001",),
        "positive",
        "Dotenv file; placeholder value is not a secret match.",
    ),
    CorpusFile(
        "config/.env.example",
        "# Synthetic placeholder environment example; not a credential.\n"
        "APP_MODE=development\n"
        "API_KEY=<set-at-runtime>\n"
        "PASSWORD=${PASSWORD}\n",
        (),
        "hard-negative",
        "Env templates such as .env.example are documentation, not shipped development secrets.",
    ),
    CorpusFile(
        "docs/design-notes.md",
        "# Synthetic design notes\nInternal business rule placeholder.\n",
        ("NREA-DOC-001",),
        "positive",
        "Internal documentation glob docs/design-notes.md.",
    ),
    CorpusFile(
        "web/.DS_Store",
        "synthetic metadata placeholder\n",
        ("NREA-META-001",),
        "positive",
        "Sensitive metadata filename .DS_Store.",
    ),
    CorpusFile(
        "src/app.csproj.user",
        "<Project />\n",
        ("NREA-META-001",),
        "positive",
        "Developer artifact extension .user.",
    ),
    CorpusFile(
        "docs/key-example.txt",
        _synth(
            "-----BEGIN ",
            "PRIVATE KEY-----\n",
            "SYNTHETIC_PLACEHOLDER_NOT_A_KEY\n",
            "-----END ",
            "PRIVATE KEY-----\n",
        ),
        ("NREA-SEC-001",),
        "positive",
        "Synthetic private-key header only; not key material.",
    ),
    CorpusFile(
        "config/cloud-example.txt",
        _synth("aws_access_key_id = ", "AKIA", "EXAMPLE000000000", "\n"),
        ("NREA-SEC-002",),
        "positive",
        "Synthetic cloud access key identifier; clearly fake.",
    ),
    CorpusFile(
        "config/token-example.txt",
        _synth("gh_token = ", "ghp_", "EXAMPLE", "0" * 30, "\n"),
        ("NREA-SEC-003",),
        "positive",
        "Synthetic source-control token shape; clearly fake.",
    ),
    CorpusFile(
        "config/app-config.txt",
        _synth(
            "api_key",
            " = ",
            '"',
            "SYNTHETIC_",
            "PLACEHOLDER_VALUE_0001",
            '"',
            "\n",
        ),
        ("NREA-SEC-004",),
        "positive",
        "Synthetic secret-like assignment; not a credential.",
    ),
    CorpusFile(
        "config/db-settings.ini",
        _synth(
            "password",
            " = ",
            '"',
            "SYNTHETIC_",
            "PLACEHOLDER_0002",
            '"',
            "\n",
        ),
        ("NREA-SEC-004",),
        "positive",
        "Synthetic INI-style secret-like assignment; not a credential.",
    ),
    CorpusFile(
        "config/session-example.txt",
        _synth(
            "jwt = ",
            "eyJ",
            "c3ludGhldGlj",
            ".",
            "eyJ",
            "c3ludGhldGlj",
            ".",
            "c3ludGhldGlj",
            "\n",
        ),
        ("NREA-SEC-005",),
        "positive",
        "Synthetic JWT shape; clearly fake.",
    ),
    CorpusFile(
        "dist/entitlement-check.js",
        "export function checkAccess(user) { return user.isPremium === true; }\n",
        ("NREA-ARCH-001",),
        "positive",
        "Architecture keyword isPremium in a bundled JS file.",
    ),
    CorpusFile(
        "assets/private-design.secret.dat",
        "Synthetic proprietary asset placeholder.\n",
        ("NREA-ASSET-001",),
        "positive",
        "Sensitive asset globs **/*private*, **/private-design*, **/*secret*, and **/*.secret.dat.",
    ),
    CorpusFile(
        "src/core/engine.rs",
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        ("NREA-SRC-001",),
        "positive",
        "Denied source extension .rs in a nested src path.",
    ),
    CorpusFile(
        "src/runtime.mjs",
        "export const version = 1;\n",
        ("NREA-SRC-001",),
        "positive",
        "Matches denied source glob **/src/**/*.mjs.",
    ),
    CorpusFile(
        "symbols/Game.dSYM/Contents/Info.plist",
        '<?xml version="1.0" encoding="UTF-8"?>\n<plist><dict/></plist>\n',
        ("NREA-DBG-001",),
        "positive",
        "Matches debug symbol glob **/*.dSYM/**.",
    ),
    CorpusFile(
        "debug/game.sym",
        "synthetic sym placeholder\n",
        ("NREA-DBG-001",),
        "positive",
        "Debug symbol extension .sym.",
    ),
    CorpusFile(
        "dist/index.js.map",
        '{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"mappings":"AAAA"}}]}\n',
        ("NREA-MAP-001",),
        "positive",
        "Valid index source map with sections and no top-level sources.",
    ),
    CorpusFile(
        "dist/duplicate-keys.js.map",
        '{"version":3,"sources":["a.ts"],"sources":["b.ts"],"mappings":"AAAA"}\n',
        ("NREA-MAP-001",),
        "positive",
        "Source map JSON with duplicate object keys; strict parse fails closed.",
    ),
    CorpusFile(
        "web/appsettings.Development.json",
        '{"environment":"development","telemetry":false}\n',
        ("NREA-CFG-001",),
        "positive",
        "Development config glob **/appsettings.Development.json.",
    ),
    CorpusFile(
        "services/appsettings.Payments.Development.json",
        '{"environment":"development","telemetry":false}\n',
        ("NREA-CFG-001",),
        "positive",
        "Development config glob **/appsettings.*.Development.json.",
    ),
    CorpusFile(
        "config/dev.properties",
        "feature.flag=true\n",
        ("NREA-CFG-001",),
        "positive",
        "Java/Spring-style config/dev.properties heuristic.",
    ),
    CorpusFile(
        "docs/architecture-internal.md",
        "# Architecture notes\nInternal design placeholder.\n",
        ("NREA-DOC-001",),
        "positive",
        "Internal documentation glob **/*-internal.md.",
    ),
    CorpusFile(
        "assets/Thumbs.db",
        "synthetic metadata placeholder\n",
        ("NREA-META-001",),
        "positive",
        "Sensitive metadata filename Thumbs.db.",
    ),
    CorpusFile(
        "config/db-settings.json",
        _synth(
            "{\"",
            "password",
            "\": \"",
            "SYNTHETIC_",
            "PLACEHOLDER_0002",
            "\"}\n",
        ),
        (),
        "hard-negative",
        "Quoted JSON key does not match SEC-004, which requires the key word directly followed by : or =.",
    ),
    CorpusFile(
        "dist/license-helper.js",
        "export function checkLicense(state) { return state === true; }\n",
        ("NREA-ARCH-001",),
        "positive",
        "Architecture keyword checkLicense in a bundled JS file.",
    ),
    # --- Additional built-in rule coverage (synthetic placeholders) ---
    CorpusFile(
        "data/private-customers.json",
        '{"note":"synthetic private data placeholder"}\n',
        ("NREA-ASSET-001",),
        "positive",
        "Sensitive asset glob **/*private* matches the filename.",
    ),
    CorpusFile(
        "models/proprietary-weights.onnx",
        "synthetic proprietary asset placeholder.\n",
        ("NREA-ASSET-001",),
        "positive",
        "Sensitive asset glob **/*proprietary* matches the filename.",
    ),
    CorpusFile(
        "src/player.cjs",
        "const ready = true;\n",
        ("NREA-SRC-001",),
        "positive",
        "Matches denied source glob **/src/**/*.cjs.",
    ),
    CorpusFile(
        "src/ui/widget.tsx",
        "export const Widget = () => null;\n",
        ("NREA-SRC-001",),
        "positive",
        "Denied source extension .tsx in a nested src path.",
    ),
    CorpusFile(
        "debug/app.dbg",
        "synthetic dbg placeholder\n",
        ("NREA-DBG-001",),
        "positive",
        "Debug symbol extension .dbg.",
    ),
    CorpusFile(
        "dist/bom.js.map",
        "\ufeff{\"version\":3,\"sources\":[\"src/bom.ts\"],\"mappings\":\"AAAA\"}\n",
        ("NREA-MAP-001",),
        "positive",
        "Valid source map with a UTF-8 BOM before the JSON object.",
    ),
    CorpusFile(
        "dist/mappings-only.map",
        '{"version":3,"mappings":"AAAA"}\n',
        ("NREA-MAP-001",),
        "positive",
        "Valid JSON source map with a mappings key and no sources key.",
    ),
    CorpusFile(
        "config/development.json",
        '{"environment":"development","telemetry":false}\n',
        ("NREA-CFG-001",),
        "positive",
        "Development configuration glob **/config/development.json.",
    ),
    CorpusFile(
        "config/application-development.properties",
        "feature.flag=true\n",
        ("NREA-CFG-001",),
        "positive",
        "Java/Spring-style development config name application-development.properties.",
    ),
    CorpusFile(
        "config/settings.dev.json",
        '{"feature":true}\n',
        ("NREA-CFG-001",),
        "positive",
        "Development configuration glob **/*.dev.json.",
    ),
    CorpusFile(
        "internal/pricing.md",
        "# Pricing notes\nInternal placeholder.\n",
        ("NREA-DOC-001",),
        "positive",
        "Internal documentation glob **/internal/**.",
    ),
    CorpusFile(
        "web/.gitignore",
        "node_modules/\n",
        ("NREA-META-001",),
        "positive",
        "Sensitive metadata glob **/.gitignore.",
    ),
    CorpusFile(
        "docs/key-rsa-example.txt",
        _synth(
            "-----BEGIN ",
            "RSA PRIVATE KEY-----\n",
            "SYNTHETIC_PLACEHOLDER_NOT_A_KEY\n",
            "-----END ",
            "RSA PRIVATE KEY-----\n",
        ),
        ("NREA-SEC-001",),
        "positive",
        "Synthetic RSA private-key header only; not key material.",
    ),
    CorpusFile(
        "config/cloud-asia-example.txt",
        _synth("aws_access_key_id = ", "ASIA", "EXAMPLE", "0" * 9, "\n"),
        ("NREA-SEC-002",),
        "positive",
        "Synthetic temporary cloud access key identifier; clearly fake.",
    ),
    CorpusFile(
        "config/github-pat-example.txt",
        _synth("github_pat_", "EXAMPLE", "0" * 30, "\n"),
        ("NREA-SEC-003",),
        "positive",
        "Synthetic fine-grained source-control token shape; clearly fake.",
    ),
    CorpusFile(
        "config/passwd-assignment.ini",
        _synth("passwd", ": ", "'", "SYNTHETIC_", "PLACEHOLDER_0004", "'", "\n"),
        ("NREA-SEC-004",),
        "positive",
        "Synthetic passwd assignment using single quotes; not a credential.",
    ),
    CorpusFile(
        "config/session-jwt-example.txt",
        _synth(
            "session = ",
            "eyJ",
            "hbGciOiJIUzI1NiJ9",
            ".",
            "eyJ",
            "zdWIiOiJzeW50aGV0aWMifQ",
            ".",
            "c3ludGhldGlj",
            "LXNpZ25hdHVyZQ",
            "\n",
        ),
        ("NREA-SEC-005",),
        "positive",
        "Second synthetic JWT shape; clearly fake.",
    ),
    CorpusFile(
        "dist/account.js",
        "export function account(user) { return user.isEntitled === true; }\n",
        ("NREA-ARCH-001",),
        "positive",
        "Architecture keyword isEntitled in a bundled JS file.",
    ),
    # --- Hard negatives / benign controls ---
    CorpusFile(
        "vendor/MonoBleedingEdge/EmbedRuntime/settings.map",
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<Settings>\n"
        '  <setting name="runtime" value="synthetic" />\n'
        "</Settings>\n",
        (),
        "hard-negative",
        "Legitimate XML runtime settings.map under a vendor/MonoBleedingEdge path.",
    ),
    CorpusFile(
        "assets/lookup.map",
        '{"name":"lookup","values":{"a":1}}\n',
        (),
        "hard-negative",
        "Valid JSON .map that is not a source map (no sources/mappings/sections).",
    ),
    CorpusFile(
        "assets/plain.map",
        "synthetic linker map placeholder\n",
        (),
        "hard-negative",
        "Non-JSON .map text; not a JSON source-map candidate.",
    ),
    CorpusFile(
        "docs/env-placeholder.txt",
        "# Synthetic placeholder environment example; not a credential.\n"
        "API_KEY=<set-at-runtime>\n"
        "PASSWORD=${PASSWORD}\n"
        "ACCESS_TOKEN=replace-me\n",
        (),
        "hard-negative",
        "Placeholder env example with no secret-like quoted assignment and no .env glob match.",
    ),
    CorpusFile(
        "config/settings.example.json",
        '{"apiKey": "<set-at-runtime>", "mode": "production"}\n',
        (),
        "hard-negative",
        "Benign example config, not a development config name.",
    ),
    CorpusFile(
        "config/prod.json",
        '{"mode":"production"}\n',
        (),
        "negative",
        "Production config name.",
    ),
    CorpusFile(
        "config/application-prod.properties",
        "feature.flag=true\n",
        (),
        "negative",
        "Production Java properties name.",
    ),
    CorpusFile(
        ".envrc",
        "export APP_MODE=production\nAPI_KEY=<set-at-runtime>\n",
        ("NREA-CFG-001",),
        "positive",
        "direnv file; shipped .envrc is development configuration (rule added in 04682f1).",
    ),
    CorpusFile(
        "README.md",
        "# Synthetic release\nCompiled assets only.\n",
        (),
        "negative",
        "Benign root documentation.",
    ),
    CorpusFile(
        "docs/user-guide.md",
        "# User guide\nRun the application.\n",
        (),
        "negative",
        "Benign documentation with a non-internal filename.",
    ),
    CorpusFile(
        "docs/security-notes.txt",
        "Never commit credentials. Inject values at runtime.\n",
        (),
        "hard-negative",
        "Security guidance prose with no secret assignment pattern.",
    ),
    CorpusFile(
        "assets/model.dat",
        "synthetic asset placeholder\n",
        (),
        "negative",
        "Non-sensitive .dat asset (internal classification only).",
    ),
    CorpusFile(
        "LICENSE",
        "Synthetic license text.\n",
        (),
        "negative",
        "Benign root text file with no matched extension.",
    ),
    CorpusFile(
        "dist/app.js",
        'console.log("synthetic bundle");\n',
        (),
        "hard-negative",
        "Bundled .js outside src/ is not denied source code by the standard profile.",
    ),
    CorpusFile(
        "public/theme.css",
        "body { color: #111; }\n",
        (),
        "negative",
        "Benign stylesheet.",
    ),
    CorpusFile(
        "docs/symbols.txt",
        "synthetic symbol notes\n",
        (),
        "hard-negative",
        "Text note about symbols; not a debug symbol file.",
    ),
    CorpusFile(
        "config/appsettings.Production.json",
        '{"environment":"production"}\n',
        (),
        "negative",
        "Production appsettings name does not match the Development config glob.",
    ),
    CorpusFile(
        "config/settings.Development.json.example",
        '{"environment":"example"}\n',
        (),
        "hard-negative",
        "Example suffix prevents matching **/settings.Development.json.",
    ),
    CorpusFile(
        "config/prod.properties",
        "feature.flag=true\n",
        (),
        "negative",
        "Production Java properties name.",
    ),
    CorpusFile(
        "config/feature.dev.json.bak",
        '{"flag":true}\n',
        (),
        "hard-negative",
        ".bak suffix prevents matching **/*.dev.json.",
    ),
    CorpusFile(
        "config/appsettings.json",
        '{"environment":"production"}\n',
        (),
        "negative",
        "Base appsettings name without Development.",
    ),
    CorpusFile(
        "config/development-notes.md",
        "# Development notes\nUse the production settings bundle.\n",
        (),
        "hard-negative",
        "Filename contains development but matches no internal-doc or dev-config glob.",
    ),
    CorpusFile(
        "docs/developer-notes.md",
        "# Developer notes\nBuild with the release profile.\n",
        (),
        "negative",
        "Benign developer documentation that is not dev-notes.md or *-internal.md.",
    ),
    CorpusFile(
        "internal-notes/readme.txt",
        "Release checklist placeholder.\n",
        (),
        "hard-negative",
        "Directory name contains internal but is not the internal/ path segment.",
    ),
    CorpusFile(
        "docs/design-notes.txt",
        "# Design notes draft\nPlaceholder text.\n",
        (),
        "hard-negative",
        "Internal doc glob requires .md, not .txt.",
    ),
    CorpusFile(
        "docs/security-guidance.md",
        "# Security guidance\n"
        "Rotate credentials regularly. Keep private keys outside the repository.\n"
        "Never embed passwords in release artifacts; inject values at runtime.\n",
        (),
        "hard-negative",
        "Security prose with no secret assignment pattern or architecture keyword.",
    ),
    CorpusFile(
        "docs/key-policy.md",
        "# Key policy\nNever commit PEM private key blocks. Load credentials at runtime.\n",
        (),
        "hard-negative",
        "Mentions private keys in prose without a PEM header.",
    ),
    CorpusFile(
        "config/short-value.txt",
        _synth("api_key", " = ", '"', "short", '"', "\n"),
        (),
        "hard-negative",
        "Quoted secret-like value shorter than the 12-character minimum.",
    ),
    CorpusFile(
        "config/unquoted-value.txt",
        _synth("password", " = ", "SYNTHETIC_UNQUOTED_VALUE", "\n"),
        (),
        "hard-negative",
        "Secret-like assignment without quotes does not match SEC-004.",
    ),
    CorpusFile(
        "config/template-value.txt",
        _synth("api_key", " = ", '"', "${API_KEY}", '"', "\n"),
        (),
        "hard-negative",
        "Template placeholder value is excluded by the secret-assignment regex.",
    ),
    CorpusFile(
        "config/cloud-lower.txt",
        _synth("akia", "example", "0" * 9, "\n"),
        (),
        "hard-negative",
        "Lowercase cloud-key-like text does not match the uppercase key prefix.",
    ),
    CorpusFile(
        "config/token-short.txt",
        _synth("gh_token = ", "ghp_", "SHORT", "\n"),
        (),
        "hard-negative",
        "Source-control token prefix with too few characters.",
    ),
    CorpusFile(
        "config/jwt-short.txt",
        _synth("token = ", "eyJ", "short", ".", "eyJ", "short", ".", "short", "\n"),
        (),
        "hard-negative",
        "JWT-like shape with segments below the minimum length.",
    ),
    CorpusFile(
        "assets/array.map",
        '["a","b"]\n',
        (),
        "hard-negative",
        "Valid JSON .map array, not a JSON object source map.",
    ),
    CorpusFile(
        "assets/empty.map",
        "",
        (),
        "hard-negative",
        "Empty .map file is not JSON-like and is not flagged.",
    ),
    CorpusFile(
        "assets/source-map.json",
        '{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}\n',
        (),
        "hard-negative",
        "Source-map-shaped JSON with a .json extension, not .map.",
    ),
    CorpusFile(
        "dist/app.js.map.txt",
        '{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}\n',
        (),
        "hard-negative",
        ".txt suffix prevents matching the .map source-map extension.",
    ),
    CorpusFile(
        "packages/readme.nupkg.txt",
        "Synthetic package notes placeholder.\n",
        (),
        "hard-negative",
        "Filename mentions nupkg but extension is .txt.",
    ),
    CorpusFile(
        "debug/readme.md",
        "# Debug directory notes\nSymbols are archived privately.\n",
        (),
        "hard-negative",
        "Markdown note in a debug directory is not a symbol file.",
    ),
    CorpusFile(
        "src/engine.ts.bak",
        "export const legacy = true;\n",
        (),
        "hard-negative",
        ".bak suffix prevents matching denied source extensions.",
    ),
    CorpusFile(
        "public/vendor.min.js",
        'console.log("synthetic minified bundle");\n',
        (),
        "hard-negative",
        "Minified .js outside src/ is not denied source by the standard profile.",
    ),
    CorpusFile(
        "dist/license.js",
        'export const plan = "pro";\n',
        (),
        "hard-negative",
        "Filename contains license but content has no architecture keyword.",
    ),
    CorpusFile(
        "docs/architecture.md",
        "# Architecture\nKeep authoritative checks on the server.\n",
        (),
        "negative",
        "Benign architecture documentation without entitlement keywords.",
    ),
    CorpusFile(
        "assets/hero-banner.png",
        "synthetic png placeholder\n",
        (),
        "negative",
        "Non-sensitive public image asset.",
    ),
    # --- Additional hard negatives / benign controls ---
    CorpusFile(
        "config/application-staging.properties",
        "feature.flag=true\n",
        (),
        "hard-negative",
        "Staging properties name does not match Java dev-config heuristics.",
    ),
    CorpusFile(
        "config/dev.json.example",
        '{"feature":true}\n',
        (),
        "hard-negative",
        "Example suffix prevents matching the config/dev.json dev-config glob.",
    ),
    CorpusFile(
        "config/not-dev.properties",
        "feature.flag=true\n",
        (),
        "hard-negative",
        "Hyphenated not-dev.properties does not end with .dev.properties.",
    ),
    CorpusFile(
        "config/settings.Production.json",
        '{"environment":"production"}\n',
        (),
        "negative",
        "Production settings name does not match Development config globs.",
    ),
    CorpusFile(
        "config/appsettings.Development.json.txt",
        '{"environment":"example"}\n',
        (),
        "hard-negative",
        ".txt suffix prevents matching the Development appsettings glob.",
    ),
    CorpusFile(
        "config/dev.yaml",
        "feature: true\n",
        (),
        "hard-negative",
        "YAML dev file matches no JSON-only dev-config glob.",
    ),
    CorpusFile(
        "docs/design-notes.md.bak",
        "# Design notes backup\nPlaceholder text.\n",
        (),
        "hard-negative",
        ".bak suffix prevents matching the design-notes.md internal-doc glob.",
    ),
    CorpusFile(
        "docs/internal-guide.md",
        "Server-side checks are required.\n",
        (),
        "hard-negative",
        "Filename contains internal but is not the internal/ path segment or *-internal.md.",
    ),
    CorpusFile(
        "notes/internal-notes.txt",
        "Draft notes placeholder.\n",
        (),
        "hard-negative",
        "Filename mentions internal but is not an internal-doc glob match.",
    ),
    CorpusFile(
        "docs/entitlement-notes.md",
        "Plan rules are decided on the server.\n",
        (),
        "hard-negative",
        "Filename mentions a keyword word, but architecture keywords are content-only.",
    ),
    CorpusFile(
        "docs/pricing-overview.md",
        "Premium plans are reviewed manually.\n",
        (),
        "hard-negative",
        "Benign prose without any exact architecture keyword.",
    ),
    CorpusFile(
        "web/.gitignore.bak",
        "node_modules/\n",
        (),
        "hard-negative",
        ".bak suffix prevents matching the .gitignore metadata glob.",
    ),
    CorpusFile(
        "packages/app.nupkg.sha512",
        "synthetic checksum placeholder\n",
        (),
        "hard-negative",
        "Package hash sidecar is not a .nupkg metadata artifact.",
    ),
    CorpusFile(
        "src/app.user.txt",
        "Synthetic user notes.\n",
        (),
        "hard-negative",
        "Filename contains .user but the final extension is .txt.",
    ),
    CorpusFile(
        "private/readme.txt",
        "Synthetic private directory notes.\n",
        (),
        "hard-negative",
        "Directory name private does not match sensitive asset filename globs.",
    ),
    CorpusFile(
        "assets/proprietor-model.dat",
        "synthetic asset placeholder\n",
        (),
        "hard-negative",
        "Filename contains proprietor, not proprietary; .dat is internal only.",
    ),
    CorpusFile(
        "assets/public-poster.png",
        "synthetic png placeholder\n",
        (),
        "negative",
        "Non-sensitive public image asset.",
    ),
    CorpusFile(
        "tools/src/helper.cjs.bak",
        "const legacy = true;\n",
        (),
        "hard-negative",
        ".bak suffix prevents matching the **/src/**/*.cjs source glob.",
    ),
    CorpusFile(
        "src/player.mjs.bak",
        "export const legacy = true;\n",
        (),
        "hard-negative",
        ".bak suffix prevents matching the **/src/**/*.mjs source glob.",
    ),
    CorpusFile(
        "docs/example.go.txt",
        "Go source example notes.\n",
        (),
        "hard-negative",
        "Filename contains .go but the final extension is .txt.",
    ),
    CorpusFile(
        "vendor/third_party/main.pyc",
        "synthetic compiled bytecode placeholder\n",
        (),
        "hard-negative",
        "Compiled .pyc is not a denied .py source extension.",
    ),
    CorpusFile(
        "symbols/game.pdb.txt",
        "Symbol notes placeholder.\n",
        (),
        "hard-negative",
        ".txt suffix prevents matching the .pdb debug symbol extension.",
    ),
    CorpusFile(
        "symbols/app.dSYM.txt",
        "Synthetic symbol bundle notes.\n",
        (),
        "hard-negative",
        "Filename mentions .dSYM but is not a file inside a .dSYM bundle.",
    ),
    CorpusFile(
        "assets/empty-object.map",
        "{}\n",
        (),
        "hard-negative",
        "Valid empty JSON object has no sources, mappings, or sections keys.",
    ),
    CorpusFile(
        "assets/bad-array.map",
        '["a",\n',
        (),
        "hard-negative",
        "Malformed JSON-like .map array does not start with { and is not flagged.",
    ),
    CorpusFile(
        "assets/null.map",
        "null\n",
        (),
        "hard-negative",
        "Valid JSON null is not a JSON object source map.",
    ),
    CorpusFile(
        "assets/whitespace.map",
        "   \n",
        (),
        "hard-negative",
        "Whitespace-only .map is not JSON-like and is not flagged.",
    ),
    CorpusFile(
        "config/cloud-long.txt",
        _synth("aws_access_key_id = ", "AKIA", "EXAMPLE", "0" * 10, "\n"),
        (),
        "hard-negative",
        "Cloud-key-like shape is one character too long for the exact key pattern.",
    ),
    CorpusFile(
        "config/ghp-29.txt",
        _synth("gh_token = ", "ghp_", "EXAMPLE", "0" * 22, "\n"),
        (),
        "hard-negative",
        "Source-control token prefix with 29 body characters is below the minimum.",
    ),
    CorpusFile(
        "config/space-value.txt",
        _synth("secret", " = ", '"', "SYNTHETIC ", "PLACEHOLDER_VALUE", '"', "\n"),
        (),
        "hard-negative",
        "Quoted secret-like value containing a space is excluded by the regex.",
    ),
    CorpusFile(
        "config/my-key-value.txt",
        _synth("my_secret", " = ", '"', "SYNTHETIC_PLACEHOLDER_0010", '"', "\n"),
        (),
        "hard-negative",
        "Underscore prefix means secret has no word boundary at the key start.",
    ),
    CorpusFile(
        "config/angle-value.txt",
        _synth("secret", " = ", '"', "<SYNTHETIC_PLACEHOLDER>", '"', "\n"),
        (),
        "hard-negative",
        "Angle-bracket placeholder characters are excluded by the regex.",
    ),
    CorpusFile(
        "config/jwt-not-eyj.txt",
        _synth(
            "token = ",
            "eyJ",
            "c3ludGhldGlj",
            ".",
            "cGxhaW5wYXlsb2Fk",
            ".",
            "c3ludGhldGlj",
            "\n",
        ),
        (),
        "hard-negative",
        "JWT-like shape whose second segment does not start with the required prefix.",
    ),
    CorpusFile(
        "docs/key-lower-example.txt",
        _synth("-----BEGIN ", "private key-----\n", "SYNTHETIC_PLACEHOLDER\n"),
        (),
        "hard-negative",
        "Lowercase private-key wording does not match the case-sensitive header pattern.",
    ),
    CorpusFile(
        "docs/pgp-block-example.txt",
        _synth(
            "-----BEGIN ",
            "PGP PRIVATE KEY BLOCK-----\n",
            "SYNTHETIC_PLACEHOLDER\n",
            "-----END ",
            "PGP PRIVATE KEY BLOCK-----\n",
        ),
        (),
        "hard-negative",
        "PGP block header wording does not match the private-key header pattern.",
    ),
    CorpusFile(
        "assets/icon.bin",
        "isPremium\n",
        (),
        "hard-negative",
        "Binary-like .bin is not text-like, so content keywords are not scanned.",
    ),
    CorpusFile(
        "docs/plan-rules.txt",
        "Premium and standard plans are reviewed manually.\n",
        (),
        "hard-negative",
        "Prose mentions premium but not the exact isPremium architecture keyword.",
    ),
)


REAL_WORLD_SCOPE = "repository-derived-real-code-corpus"
REAL_WORLD_CLAIM = (
    "MEASURED on tracked first-party repository files materialized into realistic release paths; "
    "not independent third-party real-world precision/recall or protection evidence."
)
REAL_WORLD_LIMITATIONS: tuple[str, ...] = (
    "MEASURED on real tracked repository source/config/doc/map files copied into a temporary corpus; not an independent third-party or random real-world sample.",
    "Labels encode the intended behavior of the stock standard profile on these repository files; they are not independent ground truth.",
    "Only built-in scanner findings for SCORED_RULES are scored; external adapter findings (for example gitleaks) and NREA-INT-001 are excluded.",
    "This complements the synthetic corpus with real-code regression inputs but does not establish production-wide precision or recall.",
)


def _real(path: str, source_path: str, expected: tuple[str, ...] = (), kind: str = "hard-negative", note: str = "") -> CorpusFile:
    return CorpusFile(path, "", expected, kind, note, source_path)


REAL_WORLD_CORPUS: tuple[CorpusFile, ...] = (
    _real("dist/runtime.js", "integrations/unity/scan-il2cpp.mjs", (), "hard-negative",
          "Real repository JavaScript module at a bundled dist/ path; no architecture keywords."),
    _real("tools/release_metadata.py", "scripts/release_metadata.py", ("NREA-SRC-001",), "positive",
          "Real repository Python source under tools/ matches the denied source glob."),
    _real("src/scanner.rs", "crates/nrea-scan/src/lib.rs", ("NREA-SRC-001",), "positive",
          "Real Rust scanner source under src/ matches denied source extensions."),
    _real("Cargo.toml", "Cargo.toml", (), "hard-negative",
          "Real repository Cargo manifest; benign root manifest."),
    _real("schemas/report.schema.json", "schemas/report.schema.json", (), "negative",
          "Real repository JSON schema; benign JSON document."),
    _real("dist/app.js.map", "fixtures/javascript-demo/app.js.map", ("NREA-MAP-001",), "positive",
          "Real repository source map for the JavaScript fixture."),
    _real("dist/electron-app.js.map", "fixtures/electron-demo/app-src/app.js.map", ("NREA-MAP-001", "NREA-ARCH-001"), "positive",
          "Real Electron fixture source map; contains architecture keyword and source-map fields."),
    _real("dist/generic-app.js.map", "fixtures/generic-release/app.js.map", ("NREA-MAP-001",), "positive",
          "Real generic fixture source map."),
    _real("dist/tauri-app.js.map", "fixtures/tauri-demo/insecure/frontend/assets/app.js.map", ("NREA-MAP-001",), "positive",
          "Real Tauri fixture source map."),
    _real("dist/web-app.js.map", "fixtures/web-demo/release/assets/app.3f9a2c7b.js.map", ("NREA-MAP-001", "NREA-ARCH-001"), "positive",
          "Real web fixture source map; contains architecture keyword and source-map fields."),
    _real("config/settings.Development.json", "fixtures/generic-release/config/settings.Development.json", ("NREA-CFG-001",), "positive",
          "Real generic fixture development config."),
    _real("config/appsettings.Development.json", "fixtures/dotnet-demo/config/appsettings.Development.json", ("NREA-CFG-001",), "positive",
          "Real .NET fixture development appsettings."),
    _real("debug/app.pdb", "fixtures/generic-release/debug/app.pdb", ("NREA-DBG-001",), "positive",
          "Real generic fixture debug symbol placeholder."),
    _real("src/main.c", "fixtures/generic-release/src/main.c", ("NREA-SRC-001",), "positive",
          "Real generic fixture C source under src/."),
    _real("src/pricing.js", "fixtures/electron-demo/app-src/src/pricing.js", ("NREA-SRC-001", "NREA-ARCH-001"), "positive",
          "Real Electron fixture pricing source under src/ with architecture keyword."),
    _real("assets/private-design.dat", "fixtures/generic-release/assets/private-design.dat", ("NREA-ASSET-001",), "positive",
          "Real generic fixture private design asset."),
    _real("docs/design-notes.md", "fixtures/generic-release/docs/design-notes.md", ("NREA-DOC-001",), "positive",
          "Real generic fixture internal design notes."),
    _real("docs/dev-notes.md", "fixtures/electron-demo/app-src/docs/dev-notes.md", ("NREA-DOC-001",), "positive",
          "Real Electron fixture internal dev notes."),
    _real("package.json", "fixtures/electron-demo/app-src/package.json", (), "hard-negative",
          "Real Electron fixture package manifest; benign JSON."),
    _real("docs/security-review.md", "docs/archive/security-review-round56.md", (), "hard-negative",
          "Real repository security review documentation; prose with no secret assignment pattern."),
    _real("web/.gitignore", ".gitignore", ("NREA-META-001",), "positive",
          "Real repository .gitignore at a web/ path matches metadata glob."),
    _real("config/dev.json", "fixtures/electron-demo/app-src/config/dev.json", ("NREA-CFG-001",), "positive",
          "Real Electron fixture development config."),
    _real("src/main.js", "fixtures/electron-demo/app-src/main.js", ("NREA-SRC-001", "NREA-ARCH-001"), "positive",
          "Real Electron fixture main process source under src/ with architecture keyword."),
    _real("src/renderer.js", "fixtures/electron-demo/app-src/renderer.js", ("NREA-SRC-001",), "positive",
          "Real Electron fixture renderer source under src/."),
    _real("src/LicenseValidator.java", "fixtures/electron-demo/app-src/src/legacy/LicenseValidator.java", ("NREA-SRC-001",), "positive",
          "Real Electron fixture Java source under src/."),
    _real("src/plan.rs", "crates/nrea-plan/src/lib.rs", ("NREA-SRC-001", "NREA-ARCH-001"), "positive",
          "Real repository planner Rust source under src/ with architecture keyword."),
    _real("dist/android-app.js.map", "fixtures/android-demo/apk-src/assets/web/app.js.map", ("NREA-MAP-001",), "positive",
          "Real Android fixture source map."),
    _real("dist/ios-app.js.map", "fixtures/ios-demo/ipa-src/Payload/DemoApp.app/www/app.js.map", ("NREA-MAP-001",), "positive",
          "Real iOS fixture source map."),
    _real("dist/unity-addressables.js.map", "fixtures/unity-demo/addressables/leaky/aa/WebGL/Demo.js.map", ("NREA-MAP-001",), "positive",
          "Real Unity Addressables fixture source map."),
    _real("docs/tauri-auditing.md", "docs/tauri-auditing.md", ("NREA-ARCH-001",), "positive",
          "Real repository Tauri auditing documentation with architecture keyword."),
    _real("docs/security-review-round6.md", "docs/archive/security-review-round6.md", ("NREA-ARCH-001",), "positive",
          "Real repository security review document with architecture keyword."),
    _real("tools/unity-addressables-test.js", "integrations/unity/scan-addressables.test.mjs", ("NREA-ARCH-001",), "positive",
          "Real Unity Addressables test source at tools/ path with architecture keyword."),
    _real("tools/web-fixture-self-test.js", "fixtures/web-demo/fixture-self-test.mjs", ("NREA-ARCH-001",), "positive",
          "Real Web fixture self-test at tools/ path with architecture keyword."),
    _real("assets/level1.dat", "fixtures/generic-release/assets/level1.dat", (), "negative",
          "Real generic fixture non-sensitive level data asset."),
    _real("config/settings.json", "fixtures/generic-release/config/settings.json", (), "negative",
          "Real generic fixture production settings."),
    _real("docs/readme.txt", "fixtures/generic-release/README.txt", (), "negative",
          "Real generic fixture release readme."),
    _real("tools/godot-pck-builder.js", "fixtures/godot-demo/build-pck-v4.mjs", (), "hard-negative",
          "Real Godot fixture build script at tools/ path; benign JavaScript without architecture keyword."),
)

def _is_link_like(info: os.stat_result) -> bool:
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & flag)


def _external_regular_file(root: Path, rel: str) -> Path:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or ":" in rel:
        raise ValueError(f"unsafe external corpus path: {rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe external corpus path: {rel!r}")
    current = root
    for index, part in enumerate(parts):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError as exc:
            raise ValueError(f"missing external corpus file: {rel}") from exc
        if _is_link_like(info):
            raise ValueError(f"external corpus path contains a link or reparse point: {rel}")
        if index < len(parts) - 1:
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError(f"external corpus parent is not a directory: {rel}")
        elif not stat.S_ISREG(info.st_mode):
            raise ValueError(f"external corpus entry is not a regular file: {rel}")
    return current


def _load_external_manifest(path: Path) -> tuple[dict[str, Any], str]:
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise ValueError(f"external manifest not found: {path.name}") from exc
    if _is_link_like(info) or not stat.S_ISREG(info.st_mode):
        raise ValueError("external manifest must be a regular file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_EXTERNAL_MANIFEST_BYTES + 1)
    if len(raw) > MAX_EXTERNAL_MANIFEST_BYTES:
        raise ValueError("external manifest exceeds size limit")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("external manifest UTF BOM is not allowed")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("external manifest is not valid UTF-8") from exc

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key in external manifest")
            result[key] = value
        return result

    def reject_constant(token):
        raise ValueError(f"non-finite JSON number in external manifest: {token}")

    try:
        data = json.loads(text, object_pairs_hook=unique, parse_constant=reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid external manifest JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("external manifest must be a JSON object")
    allowed = {"schema", "name", "source", "license", "notes", "files"}
    unknown = set(data) - allowed
    if unknown:
        raise ValueError("external manifest has unknown field(s): " + ", ".join(sorted(unknown)))
    for required in ("schema", "name", "source", "files"):
        if required not in data:
            raise ValueError(f"external manifest is missing field: {required}")
    if data["schema"] != EXTERNAL_MANIFEST_SCHEMA:
        raise ValueError("unsupported external manifest schema")
    if not isinstance(data["name"], str) or not EXTERNAL_NAME_RE.fullmatch(data["name"]):
        raise ValueError("invalid external manifest name")
    if not isinstance(data["source"], str) or not 1 <= len(data["source"]) <= 500:
        raise ValueError("external manifest source must be a non-empty string up to 500 characters")
    if "license" in data and (not isinstance(data["license"], str) or len(data["license"]) > 100):
        raise ValueError("invalid external manifest license")
    if "notes" in data and (not isinstance(data["notes"], str) or len(data["notes"]) > 2000):
        raise ValueError("invalid external manifest notes")
    files = data["files"]
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_EXTERNAL_FILES:
        raise ValueError("external manifest files must be a non-empty bounded list")
    seen = set()
    for index, entry in enumerate(files):
        if not isinstance(entry, dict):
            raise ValueError(f"external manifest file entry {index} must be an object")
        allowed_entry = {"path", "expected", "kind", "note", "sha256"}
        unknown = set(entry) - allowed_entry
        if unknown:
            raise ValueError(f"external manifest file entry {index} has unknown field(s): " + ", ".join(sorted(unknown)))
        for required in ("path", "expected", "kind"):
            if required not in entry:
                raise ValueError(f"external manifest file entry {index} is missing field: {required}")
        rel = entry["path"]
        if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or ":" in rel:
            raise ValueError(f"unsafe external corpus path: {rel!r}")
        if any(part in ("", ".", "..") for part in rel.split("/")):
            raise ValueError(f"unsafe external corpus path: {rel!r}")
        if rel in seen:
            raise ValueError(f"duplicate external corpus path: {rel}")
        seen.add(rel)
        kind = entry["kind"]
        if kind not in ("positive", "negative", "hard-negative"):
            raise ValueError(f"invalid external corpus kind for {rel}: {kind!r}")
        expected = entry["expected"]
        if not isinstance(expected, list) or not all(isinstance(rule, str) for rule in expected):
            raise ValueError(f"external corpus expected must be a list of rule IDs: {rel}")
        if len(set(expected)) != len(expected):
            raise ValueError(f"duplicate expected rule in external manifest: {rel}")
        for rule in expected:
            if rule not in SCORED_RULES:
                raise ValueError(f"external corpus label {rule} on {rel} is not in SCORED_RULES")
        if kind == "positive" and not expected:
            raise ValueError(f"positive external corpus file has no expected rules: {rel}")
        if kind != "positive" and expected:
            raise ValueError(f"non-positive external corpus file has expected rules: {rel}")
        if "note" in entry and (not isinstance(entry["note"], str) or len(entry["note"]) > 500):
            raise ValueError(f"invalid external corpus note for {rel}")
        if "sha256" in entry:
            if not isinstance(entry["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]):
                raise ValueError(f"invalid external corpus sha256 for {rel}")
    return data, hashlib.sha256(raw).hexdigest()


def _materialize_external_corpus(manifest_path: Path, root_path: Path, dest: Path) -> tuple[tuple[CorpusFile, ...], dict[str, bytes], dict[str, Any]]:
    manifest, manifest_sha = _load_external_manifest(manifest_path)
    root = Path(root_path)
    try:
        root_info = root.lstat()
    except FileNotFoundError as exc:
        raise ValueError("external corpus root not found") from exc
    if _is_link_like(root_info) or not stat.S_ISDIR(root_info.st_mode):
        raise ValueError("external corpus root must be a real directory")
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    corpus: list[CorpusFile] = []
    written: dict[str, bytes] = {}
    total = 0
    for entry in manifest["files"]:
        rel = entry["path"]
        source = _external_regular_file(root, rel)
        size = source.lstat().st_size
        if size > MAX_EXTERNAL_TOTAL_BYTES or total + size > MAX_EXTERNAL_TOTAL_BYTES:
            raise ValueError("external corpus exceeds total size limit")
        data = source.read_bytes()
        if len(data) != size:
            raise ValueError(f"external corpus file changed while reading: {rel}")
        if "sha256" in entry and hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise ValueError(f"external corpus file sha256 mismatch: {rel}")
        total += len(data)
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        written[rel] = data
        corpus.append(CorpusFile(rel, "", tuple(entry["expected"]), entry["kind"], entry.get("note", "")))
    info = {
        "schema": EXTERNAL_MANIFEST_SCHEMA,
        "name": manifest["name"],
        "source": manifest["source"],
        "license": manifest.get("license"),
        "notes": manifest.get("notes"),
        "manifest_sha256": manifest_sha,
    }
    return tuple(corpus), written, info


CORPUS_SPECS: dict[str, dict[str, Any]] = {
    "synthetic": {
        "corpus": CORPUS,
        "scope": SCOPE,
        "name": "detection-corpus",
        "claim": "MEASURED on a deterministic synthetic controlled corpus only; not evidence of real-world precision, recall, or protection.",
        "limitations": LIMITATIONS,
    },
    "real-world-derived": {
        "corpus": REAL_WORLD_CORPUS,
        "scope": REAL_WORLD_SCOPE,
        "name": "detection-corpus-real-world-derived",
        "claim": REAL_WORLD_CLAIM,
        "limitations": REAL_WORLD_LIMITATIONS,
    },
}


def _validate_corpus(corpus: Iterable[CorpusFile] = CORPUS) -> None:
    scored = set(SCORED_RULES)
    seen_paths: set[str] = set()
    for item in corpus:
        rel = item.path
        if not rel or rel.startswith("/") or "\\" in rel or ":" in rel:
            raise ValueError(f"unsafe corpus path: {rel!r}")
        parts = rel.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError(f"unsafe corpus path: {rel!r}")
        if rel in seen_paths:
            raise ValueError(f"duplicate corpus path: {rel}")
        seen_paths.add(rel)
        if not isinstance(item.content, str):
            raise ValueError(f"corpus content must be text: {rel}")
        if item.source_path is not None:
            source = item.source_path
            if not source or source.startswith("/") or "\\" in source or ":" in source:
                raise ValueError(f"unsafe corpus source path: {source!r}")
            if any(part in ("", ".", "..") for part in source.split("/")):
                raise ValueError(f"unsafe corpus source path: {source!r}")
            if not (ROOT / source).is_file():
                raise ValueError(f"missing corpus source file: {source}")
            if item.content != "":
                raise ValueError(f"corpus file with source_path must have empty content: {rel}")
        for rule in item.expected:
            if rule not in scored:
                raise ValueError(f"corpus label {rule} on {rel} is not in SCORED_RULES")


def materialize_corpus(root: Path, corpus: Iterable[CorpusFile] = CORPUS) -> dict[str, bytes]:
    """Write the fixed corpus under root with LF line endings and return path->bytes."""
    corpus = tuple(corpus)
    _validate_corpus(corpus)
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    written: dict[str, bytes] = {}
    for item in corpus:
        if item.source_path is not None:
            raw = (ROOT / item.source_path).read_text(encoding="utf-8")
            data = raw.replace("\r\n", "\n").encode("utf-8")
        else:
            data = item.content.encode("utf-8")
        dest = root / item.path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        written[item.path] = data
    return written


def expected_findings(corpus: Iterable[CorpusFile] = CORPUS) -> set[tuple[str, str]]:
    return {(rule, item.path) for item in corpus for rule in item.expected}


def corpus_fingerprint(files: dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for rel in sorted(files):
        data = files[rel]
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(len(data)).encode("ascii"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(data).hexdigest().encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return numerator / denominator


def _f1(tp: int, fp: int, fn: int) -> float | None:
    denominator = 2 * tp + fp + fn
    if denominator == 0:
        return None
    return (2 * tp) / denominator


def score_findings(
    expected: Iterable[tuple[str, str]],
    emitted: Iterable[tuple[str, str]],
    scored_rules: Iterable[str] = SCORED_RULES,
) -> dict[str, Any]:
    """Compute per-rule and micro/macro metrics for (rule_id, path) pairs."""
    rules = tuple(scored_rules)
    rule_set = set(rules)
    expected_set = set(expected)
    emitted_set = set(emitted)
    for rule, path in expected_set:
        if rule not in rule_set:
            raise ValueError(f"expected finding uses unscored rule {rule}: {path}")
    for rule, path in emitted_set:
        if rule not in rule_set:
            raise ValueError(f"emitted finding uses unscored rule {rule}: {path}")

    per_rule: dict[str, dict[str, Any]] = {}
    for rule in sorted(rules):
        exp = {path for r, path in expected_set if r == rule}
        got = {path for r, path in emitted_set if r == rule}
        tp = len(exp & got)
        fp = len(got - exp)
        fn = len(exp - got)
        per_rule[rule] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "support": tp + fn,
            "predicted": tp + fp,
            "precision": _ratio(tp, tp + fp),
            "recall": _ratio(tp, tp + fn),
            "f1": _f1(tp, fp, fn),
        }

    total_tp = sum(row["tp"] for row in per_rule.values())
    total_fp = sum(row["fp"] for row in per_rule.values())
    total_fn = sum(row["fn"] for row in per_rule.values())
    micro = {
        "tp": total_tp,
        "fp": total_fp,
        "fn": total_fn,
        "precision": _ratio(total_tp, total_tp + total_fp),
        "recall": _ratio(total_tp, total_tp + total_fn),
        "f1": _f1(total_tp, total_fp, total_fn),
    }

    def macro_average(metric: str) -> tuple[float | None, int]:
        values = [row[metric] for row in per_rule.values() if row[metric] is not None]
        if not values:
            return None, 0
        return sum(values) / len(values), len(values)

    macro_precision, macro_precision_rules = macro_average("precision")
    macro_recall, macro_recall_rules = macro_average("recall")
    macro_f1, macro_f1_rules = macro_average("f1")
    macro = {
        "precision": macro_precision,
        "recall": macro_recall,
        "f1": macro_f1,
        "rules_with_precision": macro_precision_rules,
        "rules_with_recall": macro_recall_rules,
        "rules_with_f1": macro_f1_rules,
    }

    false_positives = sorted(
        [{"rule_id": rule, "path": path} for rule, path in (emitted_set - expected_set)],
        key=lambda item: (item["rule_id"], item["path"]),
    )
    false_negatives = sorted(
        [{"rule_id": rule, "path": path} for rule, path in (expected_set - emitted_set)],
        key=lambda item: (item["rule_id"], item["path"]),
    )
    return {
        "rules": per_rule,
        "micro": micro,
        "macro": macro,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
    }


class BenchmarkError(RuntimeError):
    """The CLI could not be run or did not produce a usable scan report."""


def default_nrea_path() -> Path | None:
    candidates = (
        ROOT / "target" / "release" / "nrea.exe",
        ROOT / "target" / "debug" / "nrea.exe",
        ROOT / "target" / "release" / "nrea",
        ROOT / "target" / "debug" / "nrea",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def build_scan_command(nrea: Path, corpus_dir: Path, report_path: Path) -> list[str]:
    """Build the scan command. A .py --nrea helper is run with this interpreter (tests)."""
    nrea = Path(nrea)
    if nrea.suffix.lower() == ".py":
        prefix = [sys.executable, str(nrea)]
    else:
        prefix = [str(nrea)]
    return [
        *prefix,
        "scan",
        str(corpus_dir),
        "--no-config",
        "--profile",
        "standard",
        "--json",
        str(report_path),
    ]


def _run_scan(
    nrea: Path,
    corpus_dir: Path,
    report_path: Path,
    timeout_seconds: float,
) -> tuple[int, dict[str, Any]]:
    if not nrea.is_file():
        raise BenchmarkError(f"nrea CLI not found: {nrea}")
    cmd = build_scan_command(nrea, corpus_dir, report_path)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BenchmarkError(f"nrea CLI not found: {nrea}") from exc
    except subprocess.TimeoutExpired as exc:
        raise BenchmarkError(f"nrea scan timed out after {timeout_seconds} seconds") from exc
    except OSError as exc:
        raise BenchmarkError(f"could not run nrea CLI: {exc}") from exc
    # NREA uses exit 0 for clean and 1 for policy-gate findings. Both can carry a
    # complete JSON report; anything else is a usage/IO failure.
    if proc.returncode not in (0, 1):
        detail = (proc.stderr or proc.stdout or "").strip()
        if len(detail) > 400:
            detail = detail[:400] + "..."
        suffix = f": {detail}" if detail else ""
        raise BenchmarkError(f"nrea scan exited with code {proc.returncode}{suffix}")
    if not report_path.is_file():
        raise BenchmarkError("nrea scan did not write the requested JSON report")
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchmarkError(f"could not read nrea scan JSON report: {exc}") from exc
    if not isinstance(report, dict):
        raise BenchmarkError("nrea scan JSON report must be an object")
    if not isinstance(report.get("findings"), list):
        raise BenchmarkError("nrea scan JSON report has no findings list")
    if not isinstance(report.get("completeness"), dict):
        raise BenchmarkError("nrea scan JSON report has no completeness object")
    return proc.returncode, report


def _select_findings(
    report: dict[str, Any],
) -> tuple[set[tuple[str, str]], list[dict[str, str]], list[dict[str, str]], list[dict[str, str]]]:
    scored = set(SCORED_RULES)
    ignored_rules = set(OUT_OF_SCOPE_BUILTIN_RULES)
    emitted: set[tuple[str, str]] = set()
    duplicates: set[tuple[str, str]] = set()
    ignored: set[tuple[str, str]] = set()
    unexpected: set[tuple[str, str]] = set()
    for raw in report.get("findings", []):
        if not isinstance(raw, dict):
            raise BenchmarkError("nrea scan JSON report contains a non-object finding")
        if raw.get("origin") != "builtin-scanner":
            continue
        rule = raw.get("rule_id")
        path = raw.get("path")
        if not isinstance(rule, str) or not isinstance(path, str):
            raise BenchmarkError("nrea scan finding is missing rule_id or path")
        key = (rule, path)
        if rule in scored:
            if key in emitted:
                duplicates.add(key)
            else:
                emitted.add(key)
        elif rule in ignored_rules:
            ignored.add(key)
        else:
            unexpected.add(key)

    def as_rows(items: Iterable[tuple[str, str]]) -> list[dict[str, str]]:
        return [
            {"rule_id": rule, "path": path}
            for rule, path in sorted(items, key=lambda pair: (pair[0], pair[1]))
        ]

    return emitted, as_rows(duplicates), as_rows(ignored), as_rows(unexpected)


def _threshold_failures(
    *,
    rules: dict[str, dict[str, Any]],
    micro: dict[str, Any],
    macro: dict[str, Any],
    thresholds: dict[str, float],
    complete: bool,
    files_scanned_ok: bool,
    unexpected: list[dict[str, str]],
) -> list[str]:
    failures: list[str] = []
    checks = (
        ("micro_precision", micro["precision"], thresholds["micro_precision"]),
        ("micro_recall", micro["recall"], thresholds["micro_recall"]),
        ("macro_precision", macro["precision"], thresholds["macro_precision"]),
        ("macro_recall", macro["recall"], thresholds["macro_recall"]),
    )
    eps = 1e-12
    for name, value, minimum in checks:
        if value is None:
            if minimum > 0.0:
                failures.append(f"{name} is undefined (required >= {minimum:.4f})")
        elif value + eps < minimum:
            failures.append(f"{name} {value:.6f} < {minimum:.4f}")
    for rule, row in rules.items():
        precision = row["precision"]
        recall = row["recall"]
        min_precision = thresholds["rule_precision"]
        min_recall = thresholds["rule_recall"]
        # Rules with no labels and no predictions are not exercised by this corpus.
        if row["support"] == 0 and row["predicted"] == 0:
            continue
        if precision is None:
            if min_precision > 0.0 and row["support"] > 0:
                failures.append(
                    f"{rule} precision is undefined (required >= {min_precision:.4f})"
                )
        elif precision + eps < min_precision:
            failures.append(f"{rule} precision {precision:.6f} < {min_precision:.4f}")
        if recall is None:
            if min_recall > 0.0 and row["support"] > 0:
                failures.append(f"{rule} recall is undefined (required >= {min_recall:.4f})")
        elif recall + eps < min_recall:
            failures.append(f"{rule} recall {recall:.6f} < {min_recall:.4f}")
    if not complete:
        failures.append("scan completeness.complete is false")
    if not files_scanned_ok:
        failures.append("files_scanned does not equal the corpus file count")
    for item in unexpected:
        failures.append(
            f"unexpected built-in finding {item['rule_id']}:{item['path']} is outside SCORED_RULES"
        )
    return failures


def run_benchmark(
    nrea: Path,
    *,
    min_micro_precision: float = DEFAULT_THRESHOLD,
    min_micro_recall: float = DEFAULT_THRESHOLD,
    min_macro_precision: float = DEFAULT_THRESHOLD,
    min_macro_recall: float = DEFAULT_THRESHOLD,
    min_rule_precision: float = DEFAULT_THRESHOLD,
    min_rule_recall: float = DEFAULT_THRESHOLD,
    timeout_seconds: float = 120.0,
    corpus_name: str = "synthetic",
    external_manifest: Path | None = None,
    external_root: Path | None = None,
) -> dict[str, Any]:
    nrea = Path(nrea)
    external_info: dict[str, Any] | None = None
    if corpus_name == "external":
        if external_manifest is None or external_root is None:
            raise ValueError("external corpus requires --external-manifest and --external-root")
        spec = {
            "scope": EXTERNAL_SCOPE,
            "name": None,
            "claim": None,
            "limitations": (
                "MEASURED on a caller-supplied externally labeled corpus; labels, provenance and independence are caller-attested and not independently verified by NREA.",
                "Only built-in scanner findings for SCORED_RULES are scored; external adapter findings and NREA-INT-001 are excluded.",
                "Rules without labels/predictions are skipped by per-rule thresholds; passing thresholds on a small corpus is not evidence of universal 99% precision or recall.",
            ),
        }
    else:
        if external_manifest is not None or external_root is not None:
            raise ValueError("--external-manifest/--external-root require --corpus external")
        if corpus_name not in CORPUS_SPECS:
            raise ValueError(f"unknown corpus: {corpus_name}")
        spec = CORPUS_SPECS[corpus_name]
    thresholds = {
        "micro_precision": float(min_micro_precision),
        "micro_recall": float(min_micro_recall),
        "macro_precision": float(min_macro_precision),
        "macro_recall": float(min_macro_recall),
        "rule_precision": float(min_rule_precision),
        "rule_recall": float(min_rule_recall),
    }
    for name, value in thresholds.items():
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"threshold {name} must be between 0 and 1")

    with tempfile.TemporaryDirectory(prefix="nrea-detection-corpus-") as tmp:
        tmp_path = Path(tmp)
        # Deterministic scan root basename; temp parent stays random and is never reported.
        corpus_dir = tmp_path / "detection-corpus"
        if corpus_name == "external":
            corpus, files, external_info = _materialize_external_corpus(
                Path(external_manifest), Path(external_root), corpus_dir
            )
            _validate_corpus(corpus)
            expected = expected_findings(corpus)
            result_name = external_info["name"]
            result_scope = EXTERNAL_SCOPE
            result_claim = (
                f"MEASURED on caller-supplied externally labeled corpus {result_name!r}; "
                "labels and provenance are caller-attested, not independently verified by NREA."
            )
            result_limitations = list(spec["limitations"])
        else:
            corpus = spec["corpus"]
            _validate_corpus(corpus)
            expected = expected_findings(corpus)
            files = materialize_corpus(corpus_dir, corpus)
            result_name = spec["name"]
            result_scope = spec["scope"]
            result_claim = spec["claim"]
            result_limitations = list(spec["limitations"])
        report_path = tmp_path / "scan-report.json"
        exit_code, report = _run_scan(nrea, corpus_dir, report_path, timeout_seconds)

    emitted, duplicates, ignored, unexpected = _select_findings(report)
    metrics = score_findings(expected, emitted, SCORED_RULES)
    completeness = report.get("completeness", {})
    complete = completeness.get("complete") is True
    files_scanned = report.get("files_scanned")
    files_scanned_ok = files_scanned == len(corpus)
    failures = _threshold_failures(
        rules=metrics["rules"],
        micro=metrics["micro"],
        macro=metrics["macro"],
        thresholds=thresholds,
        complete=complete,
        files_scanned_ok=files_scanned_ok,
        unexpected=unexpected,
    )

    corpus_bytes = sum(len(data) for data in files.values())
    positive_files = sum(1 for item in corpus if item.kind == "positive")
    hard_negative_files = sum(1 for item in corpus if item.kind == "hard-negative")
    negative_files = len(corpus) - positive_files
    tool = report.get("tool") if isinstance(report.get("tool"), dict) else {}
    result: dict[str, Any] = {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "benchmark": "nrea-builtin-detection-metrics",
        "measurement": MEASUREMENT,
        "scope": result_scope,
        "corpus_selection": corpus_name,
        "claim": result_claim,
        "corpus": {
            "name": result_name,
            "files": len(corpus),
            "bytes": corpus_bytes,
            "sha256": corpus_fingerprint(files),
            "expected_findings": len(expected),
            "positive_files": positive_files,
            "negative_files": negative_files,
            "hard_negative_files": hard_negative_files,
            "rules_with_support": sum(1 for row in metrics["rules"].values() if row["support"] > 0),
        },
        "scanner": {
            "name": tool.get("name", "unknown"),
            "version": tool.get("version", "unknown"),
            "profile": report.get("profile", "unknown"),
            "binary": nrea.name,
            "exit_code": exit_code,
            "complete": complete,
            "files_scanned": files_scanned,
        },
        "rules": metrics["rules"],
        "micro": metrics["micro"],
        "macro": metrics["macro"],
        "false_positives": metrics["false_positives"],
        "false_negatives": metrics["false_negatives"],
        "ignored_builtin_findings": ignored,
        "unexpected_builtin_findings": unexpected,
        "duplicate_builtin_findings": duplicates,
        "thresholds": thresholds,
        "threshold_failures": failures,
        "passed": len(failures) == 0,
        "limitations": result_limitations,
    }
    if external_info is not None:
        result["external_manifest"] = external_info
    return result

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run the built NREA CLI on a deterministic synthetic controlled corpus "
            "and report MEASURED per-rule precision/recall (not real-world validity)."
        )
    )
    parser.add_argument(
        "--nrea",
        type=Path,
        default=None,
        help="Path to nrea executable (default: target/release/nrea.exe, then target/debug/nrea.exe).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Also write the JSON result to this file (parent directories are created).",
    )
    parser.add_argument("--min-precision", type=float, default=None, help="Set both micro and macro precision thresholds.")
    parser.add_argument("--min-recall", type=float, default=None, help="Set both micro and macro recall thresholds.")
    parser.add_argument("--min-micro-precision", type=float, default=None, help=f"Default {DEFAULT_THRESHOLD}.")
    parser.add_argument("--min-micro-recall", type=float, default=None, help=f"Default {DEFAULT_THRESHOLD}.")
    parser.add_argument("--min-macro-precision", type=float, default=None, help=f"Default {DEFAULT_THRESHOLD}.")
    parser.add_argument("--min-macro-recall", type=float, default=None, help=f"Default {DEFAULT_THRESHOLD}.")
    parser.add_argument("--min-rule-precision", type=float, default=DEFAULT_THRESHOLD, help=f"Per-rule precision floor; default {DEFAULT_THRESHOLD}.")
    parser.add_argument("--min-rule-recall", type=float, default=DEFAULT_THRESHOLD, help=f"Per-rule recall floor; default {DEFAULT_THRESHOLD}.")
    parser.add_argument("--timeout", type=float, default=120.0, help="Scan timeout in seconds; default 120.")
    parser.add_argument(
        "--corpus",
        choices=[*sorted(CORPUS_SPECS), "external"],
        default="synthetic",
        help="Corpus selection: synthetic (default), real-world-derived (tracked first-party files) or external (caller-supplied manifest/root).",
    )
    parser.add_argument(
        "--external-manifest",
        type=Path,
        default=None,
        help="Path to nrea-detection-external-manifest-v1 JSON (required with --corpus external).",
    )
    parser.add_argument(
        "--external-root",
        type=Path,
        default=None,
        help="Root directory containing files referenced by the external manifest (required with --corpus external).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    nrea = args.nrea if args.nrea is not None else default_nrea_path()
    if nrea is None:
        print(
            "error: no built NREA CLI found at target/release/nrea.exe or target/debug/nrea.exe; "
            "build it or pass --nrea PATH",
            file=sys.stderr,
        )
        return 2
    nrea = Path(nrea)
    if not nrea.is_file():
        print(f"error: nrea CLI not found: {nrea}", file=sys.stderr)
        return 2

    precision_override = args.min_precision
    recall_override = args.min_recall
    min_micro_precision = (
        args.min_micro_precision
        if args.min_micro_precision is not None
        else (precision_override if precision_override is not None else DEFAULT_THRESHOLD)
    )
    min_macro_precision = (
        args.min_macro_precision
        if args.min_macro_precision is not None
        else (precision_override if precision_override is not None else DEFAULT_THRESHOLD)
    )
    min_micro_recall = (
        args.min_micro_recall
        if args.min_micro_recall is not None
        else (recall_override if recall_override is not None else DEFAULT_THRESHOLD)
    )
    min_macro_recall = (
        args.min_macro_recall
        if args.min_macro_recall is not None
        else (recall_override if recall_override is not None else DEFAULT_THRESHOLD)
    )
    threshold_values = {
        "--min-micro-precision": min_micro_precision,
        "--min-micro-recall": min_micro_recall,
        "--min-macro-precision": min_macro_precision,
        "--min-macro-recall": min_macro_recall,
        "--min-rule-precision": args.min_rule_precision,
        "--min-rule-recall": args.min_rule_recall,
    }
    for flag, value in threshold_values.items():
        if not 0.0 <= value <= 1.0:
            parser.error(f"{flag} must be between 0 and 1")

    try:
        result = run_benchmark(
            nrea,
            min_micro_precision=min_micro_precision,
            min_micro_recall=min_micro_recall,
            min_macro_precision=min_macro_precision,
            min_macro_recall=min_macro_recall,
            min_rule_precision=args.min_rule_precision,
            min_rule_recall=args.min_rule_recall,
            timeout_seconds=args.timeout,
            corpus_name=args.corpus,
            external_manifest=args.external_manifest,
            external_root=args.external_root,
        )
    except (BenchmarkError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    text = json.dumps(result, indent=2, sort_keys=True)
    if args.json_out is not None:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(text)
    if not result["passed"]:
        for failure in result["threshold_failures"]:
            print(f"threshold failure: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
