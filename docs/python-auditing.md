# Python release auditing (experimental)

> **Status: Experimental.** The optional Python release adapter was tested on the first-party
> synthetic fixture `fixtures/python-demo/` (Node 24.14.1, Python 3.12.10) and on temporary
> synthetic `.pyc` files in its `node:test` suite. It has **not** been validated against a real
> Python application or packaging toolchain (PyInstaller, cx_Freeze, Nuitka, Cython, zipapp, …).
> The Rust core scanner is unchanged by this work.

## Zipapp inventory verification

**Development only, experimental.** The separate standard-library gate checks exactly which
files a CPython zipapp distributes. It reads the archive without extracting or running it.
Create the inventory from **reviewed staging inputs**, not by enumerating the archive. For
example, from a trusted build directory containing `stage/__main__.py` and `stage/app.py`:

```bash
python -c "import hashlib,json,pathlib; print(json.dumps({name:hashlib.sha256((pathlib.Path('stage')/name).read_bytes()).hexdigest() for name in ['__main__.py','app.py']}))" > approved.json
python -m zipapp stage -o app.pyz -c
python integrations/python/verify_zipapp.py app.pyz --inventory approved.json
python integrations/python/verify_zipapp.py app.pyz --inventory approved.json --sha256 "$TRUSTED_ARCHIVE_SHA256"
```

Keep the UTF-8 JSON map of relative names to lowercase SHA-256 digests independently
authenticated. Without an archive pin, equivalent repackaging is allowed (`pin_matched: null`).
Supply a separately authenticated pin to bind the whole file including metadata and launcher.
Always require `ok: true`; even a matching archive digest does not override inventory failure.
Exit codes: 0 accepted, 1 rejected or unsupported, 2 usage, invalid pin, invalid inventory
format or input I/O error. Reports omit paths and contents. Use immutable inputs under trusted
parents. The gate does not prevent concurrent replacement, check interpreter resolution,
validate Python syntax, audit dependencies, conceal source or establish publisher identity.

Supported subset: a root `__main__.py`, ASCII letters/digits and `_.-` in path components,
no trailing dots, up to 32 components and 512 characters per path. Case aliases, duplicate
keys, linked inputs, special members and unrelated directories are rejected. Empty parent
directory records are optional. Use stored or deflated CPython archives without a launcher or
with exactly `#!/usr/bin/env python3` and LF. No ZIP comments, extra fields, data descriptors
or encrypted members. Limits: 32 MiB archive, 1 MiB each for inventory and central directory,
4,096 entries, 16 MiB per file, 64 MiB expanded. Some valid applications will be rejected.

**MEASURED** — `python scripts/python-zipapp-check.py` on CPython 3.12.16, Linux:
[stored and deflated builds](../benchmarks/raw/python-demo/zipapp-replay.json) of the synthetic
pricing module passed both fixture checks each. Changed bytes, an extra file and a missing
file were separately rejected without launch. The replay only runs its own accepted builds.
Hashes can vary with platform, ordering, file mode, timezone and compressor. Run the offline
regressions with `python -m unittest discover -s integrations/python`.

## Wheel RECORD verification

**Development only, experimental.** A separate Python standard-library command checks the ZIP
inventory of a built wheel before installation. It never installs, imports or extracts the package.
It emits JSON containing counts, the archive digest and fixed reason codes, not member names or
contents. Run on an immutable copy in a trusted directory with Python 3.12:

```bash
python integrations/python/verify_wheel.py dist/example.whl
python integrations/python/verify_wheel.py dist/example.whl --sha256 "$TRUSTED_WHEEL_SHA256"
```

Without a pin, `ok: true` only means that the wheel is internally consistent (`pin_matched: null`).
A replacement can carry a new RECORD. Obtain the lowercase archive SHA-256 independently, for
example from an authenticated build manifest; do not copy it from the download being tested.
A wrong pin stops the check before ZIP parsing. Check `ok` even when `pin_matched` is true.
Exit 0 means accepted, 1 means rejected or unsupported, 2 means invalid CLI/pin or input I/O error.
Source and bytecode counts are inventories, not failures or measures of source secrecy.

Strict subset: a single top-level `.dist-info` with WHEEL, METADATA and a UTF-8 CSV RECORD.
Every other regular file must match exactly one SHA-256 and decimal size. RECORD itself must have
one empty digest/size row. Limits are 32 MiB compressed input, 4,096 entries, 1 MiB each for
central directory and RECORD, 16 MiB per member and 64 MiB total declared expansion. Stored and
deflated entries only. Ambiguous names (including NFC/case-fold duplicates), links, explicit
directory members, archive comments, encrypted members and ZIP64 end records are not supported.
Some valid wheels will be rejected. This checks the inventory exposed by Python `zipfile`, not
all ZIP structure, installer path semantics, package dependencies, metadata contents, signatures
or runtime safety. Input checks do not prevent concurrent changes. For loose files use the Node
adapter below; the two reports have different scopes.

**Reproduce:** run the offline suite, then optionally build the repository's synthetic pricing
module in fresh temporary directories. Only the opt-in replay runs code from its own generated
baseline and matching rebuild, never a supplied wheel. Use a disposable environment outside the
checkout with the versions in [the measured replay](../benchmarks/raw/python-demo/wheel-replay.json):

```bash
python integrations/python/test_verify_wheel.py
python -m pip install build==1.6.1 setuptools==84.2.1 wheel==0.48.0
python scripts/python-wheel-check.py
```

The fixed build timestamp and normalized fixture line endings are test controls. The replay pins
its first build for comparison, not as proof of origin. [Results](benchmark-results.md#wheel-replay-development).

## 1. Python release exposure model

A Python release tree often ships `.py` sources, `__pycache__`/`.pyc` bytecode, test suites,
development configuration, internal notes, packaging metadata and stray build artifacts next to
the runtime entry point. Everything in the release tree is readable by every user:

- shipped `.py` source files reveal business rules, validation logic and implementation details;
- `__pycache__/`, `.pyc` and `.pyo` files are compiled bytecode, **not secrecy**: they can be
  disassembled or decompiled, and they retain docstrings, identifiers and `co_filename` source
  paths from the build machine;
- tests (`tests/`, `test_*.py`, `*_test.py`, `conftest.py`) reveal expected behavior and fixtures;
- development configuration (`.env`, `*.env`, `*.dev.*`, `application-dev.*`, `settings/dev.py`,
  `local_settings.py`, …) can leak internal endpoints, flags or credentials;
- internal documentation (`docs/`, `internal/`, `dev-notes.md`, `design-notes.md`, `*-internal.md`)
  gives human and AI analysts a map of the application;
- accidental keys or credential-like assignments in text files are directly readable;
- build metadata (`setup.py`, `setup.cfg`, `pyproject.toml`, `*.egg-info/`) reveals project layout
  and tooling;
- debug symbols or source maps (`.pdb`, `.debug`, `.dbg`, `.sym`, `.map`) make analysis easier.

Client-side pricing, licensing and entitlement checks can be inspected and modified. Authoritative
decisions and secrets belong on a trusted server you control.

The Rust core scanner (`nrea scan`) walks directories and scans files, but it does not parse CPython
bytecode headers or inspect marshal payloads. The adapter below bridges that gap without changing
the core scanner.

## 2. What the adapter audits

`integrations/python/scan-python.mjs` is an optional Node 22+ adapter using only the Node standard
library. It accepts a release directory or a single `.pyc`/`.pyo` file and never executes, imports,
unmarshals, disassembles or decompiles the files it scans.

1. **Directory scan** (bounded recursion; skips `.git` and symlinks; audits at most `maxDirFiles`
   files):
   - applies path rules to every audited file (sanitized relative forward-slash paths);
   - extracts text-like files **in memory only**, within the limits below, and scans for
     credential/private-key patterns and the synthetic fixture marker; matched secret values are
     redacted and never written to the report;
   - records counts for files, `__pycache__` directories, bytecode files inspected/uninspected,
     bytecode bytes, and text extraction/skips.
2. **Bytecode scan** (`.pyc`/`.pyo` files, bounded by `maxPycFiles` and `maxPycBytes`):
   - parses the CPython header: 4-byte magic number, terminator bytes, and PEP 552 flags for
     Python 3.7+ (16-byte header) or legacy timestamp headers for Python 3.3–3.6 (12 bytes) and
     3.0–3.2 (8 bytes);
   - records magic, detected Python version, header size, invalidation mode
     (`checked-hash` / `unchecked-hash` / `timestamp` / legacy), flags, payload size and SHA-256;
   - extracts printable ASCII strings from the marshal payload with bounded string count/length
     and matches conservative source-path patterns (`/home/…`, `/Users/…`, `/root/…`, Windows
     drive paths, `/workspace|build|repo|src/…`); only pattern labels and counts are reported,
     never the matched path text;
   - validates that the payload is non-empty and starts with a marshal code-object marker byte
     (`byte & 0x7f == 0x63`) before claiming the file was inspected.

### Supported `.pyc` headers and fail-closed behavior

| Magic (LE uint16) | Python | Header bytes | Invalidation modes recorded |
|---|---|---|---|
| 3531 (`0x0dcb`) | 3.12 | 16 | `timestamp`, `unchecked-hash`, `checked-hash` |
| 3571 (`0x0df3`) | 3.13 | 16 | same |
| 3495 (`0x0da7`) | 3.11 | 16 | same |
| 3439 (`0x0d6f`) | 3.10 | 16 | same |
| 3425 (`0x0d61`) | 3.9 | 16 | same |
| 3413 (`0x0d55`) | 3.8 | 16 | same |
| 3394 (`0x0d42`) | 3.7 | 16 | same |
| 3379 (`0x0d33`) | 3.6 | 12 | `timestamp-legacy-12` |
| 3230 / 3310 / 3350 / 3351 | 3.3 / 3.4 / 3.5 | 12 | `timestamp-legacy-12` |
| 3131 / 3151 / 3180 | 3.0 / 3.1 / 3.2 | 8 | `timestamp-legacy-8` |

The adapter is **fail-closed** for bytecode it cannot audit. Unknown magic numbers, invalid magic
terminator bytes, files shorter than the header, invalid PEP 552 flags (reserved bits set, or
`check_source` without `hash_based`), an empty marshal payload, a payload that does not start with
a code-object marker, files above `maxPycBytes`, read errors, and bytecode files skipped because
`maxPycFiles` was reached all produce:

- a `pyc` record with `status: "uninspected"` and an `error` string (no local paths);
- a note in `notes` (`bytecode file could not be audited: …` or the bytecode file budget note);
- a `NREA-PY-009` finding with severity `high` (so the default `--fail-on high` gate exits `1`);
- zero string-scan claims for that file (never a silent clean result).

Files skipped before hashing for `maxPycBytes` have `sha256: null`. Supported files that fail header
validation after being read include their SHA-256 but remain `status: "uninspected"`.

### Rules

| Rule | Severity | Trigger | Evidence |
|---|---|---|---|
| `NREA-PY-001` | `high` | Shipped Python source: `.py` or `.pyw` | File size |
| `NREA-PY-002` | `medium` for files under `__pycache__/` or `.pyo`; `info` for standalone `.pyc` | Python bytecode/cache artifact present | Policy kind and size |
| `NREA-PY-003` | `medium` | `tests/` or `test/` path segment, `test_*.py`, `*_test.py`, or `conftest.py` | Policy kind and size |
| `NREA-PY-004` | `high` for `.env`, `*.env`, `.env.*`; `medium` for dev configs (`*.dev.*`, `application-dev.*`, `config/dev.*`, `settings/dev.py`, `local_settings.py`, …) | Development/environment configuration | Policy kind and size |
| `NREA-PY-005` | `medium` | `.md`/`.txt`/`.rst` under `docs/`, `doc/`, `internal/`, or named `dev-notes.*`, `design-notes.*`, `*-internal.*`, `*.internal.*` | File size |
| `NREA-PY-006` | `high` for `.pdb`; `medium` for `.debug`, `.dbg`, `.sym`, `.map` | Debug symbol or source map shipped | File size |
| `NREA-PY-007` | `low` | `setup.py`, `setup.cfg`, `pyproject.toml`, `MANIFEST.in`, `PKG-INFO`, or any file under `*.egg-info/` | File size |
| `NREA-PY-008` | `critical` for PEM private-key header or cloud access-key pattern; `high` for secret-like assignment | Bounded text extraction matches a credential pattern | Pattern label only; value redacted |
| `NREA-PY-009` | `high` | Bytecode could not be audited (unsupported magic/header, invalid flags, corrupt/empty payload, size limit, read error, `maxPycFiles` budget) | Safe reason string (no local paths) |
| `NREA-PY-010` | `info` | Bounded text extraction finds synthetic placeholder `DEMO_ONLY_NOT_A_REAL_SECRET_####` | Fixture-verification only; not a credential |
| `NREA-PY-011` | `medium` | Bounded printable-string scan of a supported `.pyc` payload matches a source/build path pattern | Pattern labels and count; path value redacted |

`NREA-PY-010` exists only to prove bounded text extraction ran on the synthetic fixture. It is
informational and never fails the default gate.

### CLI and report

```text
node integrations/python/scan-python.mjs <release-dir|module.pyc> [options]

  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: high)
  --max-dir-files <n>            default 5000
  --max-search-depth <n>         default 8
  --max-text-files <n>           default 200
  --max-text-bytes <n>           default 262144 (256 KiB per file)
  --max-total-text-bytes <n>     default 2097152 (2 MiB per tree)
  --max-pyc-files <n>            default 200
  --max-pyc-bytes <n>            default 8388608 (8 MiB per .pyc/.pyo)
  --max-pyc-strings <n>          default 2000 printable strings per .pyc/.pyo
  --max-pyc-string-length <n>    default 512 characters kept per string
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error. The JSON report
is a NREA-style subset with `schema_version`, `tool`, `generated_utc`, `experimental: true`,
`root_label` (basename only), `target_kind` (`release-directory` or `pyc-file`), `limits`, `files`
(file counts, `__pycache__` directory count, bytecode counts, text extraction/skip counters), `pyc`
(per-bytecode metadata/string-scan summary, optional `error`), `findings` (`id`, `rule_id`, `title`,
`severity`, `category`, `path`, `origin`, `evidence`, `remediation`), `summary`, and `notes`.
Reported paths are relative to the target; no absolute local paths or matched secret/path values
are written.

### Bounds and limits

| Limit | Default | Behavior when reached |
|---|---|---|
| Files audited under directory | 5,000 | Extra files skipped; `files_truncated: true` and a note |
| Directory recursion depth | 8 | Deeper files/directories are not discovered |
| Text files scanned | 200 | Extra text-like files counted in `skipped_file_budget` |
| Bytes per text file | 262,144 | Larger files counted in `skipped_size_limit` |
| Total text bytes per tree | 2,097,152 | Further files counted in `skipped_byte_budget` |
| Bytecode files inspected | 200 | Extra `.pyc`/`.pyo` skipped; `pyc_files_truncated: true`, note, and one `NREA-PY-009` high finding |
| Bytes read per bytecode file | 8,388,608 | File not read/hashed; `status: "uninspected"`, `error`, note, `NREA-PY-009` high |
| Printable strings per bytecode file | 2,000 | Extraction stops; `strings.truncated: true` |
| Characters per extracted string | 512 | Longer runs are truncated; `strings.truncated: true` |
| Read error | — | Counted in `skipped_read_error` / `status: "uninspected"`, with notes |

Additional safety properties:

- The adapter never writes extracted text or bytecode contents to disk and never executes or
  imports scanned files.
- Printable-string extraction is linear over the bounded bytecode buffer and caps both string
  count and string length.
- Entry paths are sanitized before reporting: backslashes become `/`, drive prefixes are stripped,
  control characters become `?`, `..`/`.` segments are dropped, and `:` becomes `_`.
- Findings never echo matched secret values or path-string values; evidence contains only pattern
  labels and counts.
- All temp directories created by adapter tests and the e2e script are removed after use
  (asserted); the e2e script checks every evidence file for local user-profile/drive/temp/repo
  paths and for the synthetic placeholder value.

## 3. Integration with NREA core

The adapter is separate from the Rust core scanner and is not required to build or use NREA.
Recommended CI flow for a Python release:

1. Run the adapter gate on the release directory:
   `node integrations/python/scan-python.mjs dist/python-release --json python-report.json --fail-on high`
2. Optionally run the real core scanner on the same release tree and render a dashboard:
   `nrea scan dist/python-release --json scan-release.json`, then
   `nrea report --input scan-release.json --format html --output dashboard.html`.
3. Remove `__pycache__`, stray `.pyc`/`.pyo`, sources, tests, dev config, internal docs and build
   metadata from the release staging output, and rebuild bytecode with normalized relative source
   paths if bytecode must ship.

`scripts/python-e2e.ps1` performs this flow on the synthetic fixture and adds a single-`.pyc` scan
and a corrupt-`.pyc` fail-closed scan in a temporary directory.

## 4. Measured fixture results (MEASURED)

All numbers below were measured on the first-party synthetic fixture on 2026-12-16 UTC (Python
3.12.10, Node 24.14.1, `nrea` 0.2.0). No real Python application, packaging toolchain, network or
paid service was involved; the adapter never executes scanned files. Raw evidence is under
`benchmarks/raw/python-demo/`.

- `fixtures/python-demo/build_fixture.py` builds `fixtures/python-demo/release/` deterministically
  (LF-normalized text, PEP 552 checked-hash pyc, synthetic `co_filename`). Rebuilding produced the
  same release tree SHA-256
  `94471cdd0fbefe0c66901f37ba289fc81c6d4db26d4901f85a8d368af188501d` (`rebuild_idempotent: true`).
  The generated `.env` and `__pycache__/` are git-ignored and never committed.
- `release/pricing_engine.pyc`: **1,621 bytes**, SHA-256
  `712459c5003317745d1a64a0e5cd78460e0478ae34dbb60c9cc5e9bc06909a34`; magic `0x0dcb` (Python 3.12),
  16-byte header, flags `3` (`checked-hash`), 1,605-byte payload, 29 printable strings extracted
  (not truncated), 1 path-like string matching `posix-home` + `workspace-build` (the synthetic
  `/home/ci/build/pricing_engine.py` path; value redacted in the report).
- `release/__pycache__/pricing_engine.cpython-312.pyc`: **1,610 bytes**, SHA-256
  `a25e298845f9e1485c7b1525411574c8ed58469f7089dda26c2a624b9870c3e0`; same magic/checked-hash
  header, 0 path-pattern matches (relative `dfile` `src/pricing_engine.py`).
- Fixture self-test (`python fixtures/python-demo/release/app.py --self-test`): **10/10 checks
  passed**; the synthetic app imported the sourceless `pricing_engine.pyc` and printed no paths.
- Adapter tests: **13 passed** (`benchmarks/raw/python-demo/adapter-test.txt`), covering
  classifiers, fixture findings, clean release, single `.pyc` header/path detection, timestamp/
  legacy 12/8-byte headers and invalid flags, unsupported/corrupt fail-closed behavior, bytecode
  size and printable-string bounds, credential redaction, text/directory/depth bounds, bytecode
  budget, CLI exit codes and bounds flags, hostile path sanitization, report path hygiene, and
  temp cleanup.
- Adapter on `fixtures/python-demo/release`: 12 files, 2/2 bytecode files inspected (3,231 bytes),
  9 text files scanned (4,324 bytes), **18 findings** — high 6 (`NREA-PY-001` ×3,
  `NREA-PY-004` ×2, `NREA-PY-008` ×1), medium 5 (`NREA-PY-002` ×1, `NREA-PY-003` ×1,
  `NREA-PY-004` ×1, `NREA-PY-005` ×1, `NREA-PY-011` ×1), low 2 (`NREA-PY-007` ×2), info 5
  (`NREA-PY-002` ×1, `NREA-PY-010` ×4); exit code 1 at `--fail-on high`.
- Adapter on the single `pricing_engine.pyc`: **2 findings** — medium 1 (`NREA-PY-011` ×1), info 1
  (`NREA-PY-002` ×1); exit code 1 at `--fail-on medium` (and 0 at the default `high`).
- Adapter on a corrupt 4-byte `broken.pyc` in a temp directory: **2 findings** — high 1
  (`NREA-PY-009` ×1), info 1 (`NREA-PY-002` ×1); bytecode `status: "uninspected"`, fail-closed exit
  code 1 at `--fail-on high`.
- Core `nrea scan` on `fixtures/python-demo/release`: 12 files (7,676 bytes), **9 findings** — high
  7 (`NREA-CFG-001` ×3, `NREA-SEC-004` ×1, `NREA-SRC-001` ×3), medium 1 (`NREA-DOC-001` ×1), low 1
  (`NREA-INT-001` ×1); exit code 1 at the default policy gate.
- Dashboard: `benchmarks/results/python-demo-dashboard.html` (34,468 bytes), generated by
  `nrea report` from the core scan report.
- Summary: `benchmarks/raw/python-demo/summary.json` (labeled `MEASURED`).
- Path/value hygiene: the e2e script checked all 14 evidence files (13 raw files + dashboard) for
  local user-profile/drive/temp/repo paths and the synthetic placeholder value and found none; the
  temp directory was removed.

## 5. Limitations

- **`.pyc` is not secrecy.** CPython bytecode can be disassembled with `dis` and decompiled with
  third-party tools. The adapter does **not** disassemble bytecode or decompile code; it only parses
  the header and performs a bounded static printable-string scan of the marshal payload. Bytecode
  remains fully recoverable, and docstrings, identifiers and other constants are not removed.
- **Static string scan only.** `NREA-PY-011` looks for printable ASCII path patterns in the payload.
  Paths split across marshal objects, encoded/obfuscated, non-ASCII, or longer than the string cap
  can be missed; `NREA-PY-011` is an exposure advisory, not proof that no path exists. Standard
  library paths are generally not matched unless they contain the listed path segments.
- **No execution or unmarshalling.** Untrusted bytecode is never loaded or executed by the adapter.
  The fixture self-test executes only the first-party synthetic fixture app to verify the compiled
  module works; it is not part of the adapter's scan.
- **Version coverage.** Header parsing recognizes the CPython magic numbers listed above
  (3.0–3.13). Newer or non-CPython bytecode is reported as uninspected (`NREA-PY-009` high), not
  clean. Legacy 8/12-byte headers are only length/terminator checked; their timestamp fields are not
  interpreted.
- **The Node adapter does not unpack packaging formats.** `.pyc` files inside zipapp/pex archives, PyInstaller
  bundles, wheels, eggs, or installers are not extracted or inspected unless they are present as
  loose files in the scanned directory. Scan an extracted release tree or add a dedicated step.
- **Heuristic path rules.** `NREA-PY-001`–`NREA-PY-007` are path/extension heuristics and can
  produce false positives (for example a `pyproject.toml` intentionally shipped or a doc under
  `docs/`) and false negatives (renamed/embedded sources, files above budgets, symlinks, nested
  archives). Bounded skips are reported in counters and notes; files skipped by `maxDirFiles` or
  text budgets are not claimed clean.
- **Synthetic testing only.** The adapter was tested on the synthetic fixture and temporary
  synthetic bytecode; it has not been validated on a real Python application, frozen executable or
  obfuscation toolchain.
- **External options (not provided by NREA).** Teams that want to reduce plaintext source exposure
  may consider external build tools, with caveats: Nuitka compiles Python to C/native extensions,
  Cython compiles modules to native extensions, and PyInstaller bundles `.pyc` plus a runtime that
  extracts them. None of these is secrecy or DRM; native output can still be reverse engineered and
  bundled bytecode can still be extracted. NREA does not rewrite, obfuscate or encrypt Python
  code. Keep authoritative logic, license decisions and secrets on a server you control.
- **Root notices.** This adapter adds no third-party dependency (Node stdlib only; fixture build
  uses Python stdlib `py_compile`).

## 6. Reproduction

From the repository root (Windows PowerShell):

```powershell
python fixtures/python-demo/build_fixture.py
python fixtures/python-demo/release/app.py --self-test
node --test integrations/python/scan-python.test.mjs
node integrations/python/scan-python.mjs fixtures/python-demo/release --json benchmarks/raw/python-demo/adapter-scan.json --fail-on high
node integrations/python/scan-python.mjs fixtures/python-demo/release/pricing_engine.pyc --fail-on medium
powershell -ExecutionPolicy Bypass -File scripts/python-e2e.ps1
```

The adapter command exits `1` on the fixture because it contains high-severity findings. To run the
core scan and dashboard manually:

```powershell
target\release\nrea.exe scan fixtures/python-demo/release --json benchmarks/raw/python-demo/scan-release.json
target\release\nrea.exe report --input benchmarks/raw/python-demo/scan-release.json --format html --output benchmarks/results/python-demo-dashboard.html
```

## 7. Evidence

Raw evidence under `benchmarks/raw/python-demo/`:

- `build-idempotence.txt` — deterministic rebuild and tree hash;
- `fixture-self-test.txt` — 10/10 synthetic app self-test output;
- `adapter-test.txt` — 13/13 `node:test` adapter tests;
- `adapter-scan.json` / `adapter-scan-output.txt` — fixture release adapter report (18 findings);
- `pyc-scan.json` / `pyc-scan-output.txt` — single `.pyc` report (2 findings);
- `corrupt-pyc-scan.json` / `corrupt-pyc-scan-output.txt` — corrupt `.pyc` fail-closed report;
- `scan-release.json` / `core-scan-output.txt` — core `nrea scan` report (9 findings);
- `report-output.txt` — `nrea report` output;
- `summary.json` — measured summary (`MEASURED`);
- `benchmarks/results/python-demo-dashboard.html` — HTML dashboard from the core scan.
