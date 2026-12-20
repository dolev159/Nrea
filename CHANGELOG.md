# Changelog

All notable changes to NREA are documented here. The format follows Keep a Changelog; versions use
SemVer once 1.0 ships.

## [Unreleased]

## [2.1.1] - 2026-12-20

Stability release: Windows build and test fixes, docs case-collision fixes, and the post-2.1.0 work merged to main.

### Added
- PR #266: synthetic before/after AI evaluation suite and measured local-model results.
- PR #268: HTML dashboard redesigned as a dark Bento report.
- README section on the Fireworks Ultra-fast Buildathon entry and its remaining steps.

### Changed
- Workspace version and internal crate dependency versions bumped from `2.1.0` to `2.1.1`. `nrea --version` now prints `nrea 2.1.1`.
- Installer and release-verifier defaults now point at `v2.1.1`.
- Renamed `docs/ARCHITECTURE.md`, `docs/BENCHMARK-METHODOLOGY.md`, `docs/THREAT-MODEL.md`, and `docs/COMPETITOR-COMPARISON.md` so they no longer collide with their lowercase siblings on case-insensitive Windows and macOS checkouts. Content is unchanged; links updated.

### Fixed
- Real-world OSS completeness: inspect ZIP/WHL members, nested archives, gzip/bzip2 tar archives, and POSIX PAX tar headers; stop classifying text `.out` fixtures and Git/Mercurial `.bundle` files as native binaries (PRs #265, #267).
- Windows MSVC: the `nrea` binary now links with an 8 MiB main-thread stack, fixing stack overflows in debug builds during asset inspection.
- Tests that call Python now fall back from `python3` to `python`, so the full suite passes on a plain Windows checkout where `python3` is the Microsoft Store stub.

## [2.1.0] - 2026-12-20

Preparation release consolidating the v2.1 Wave 1 streams and this Wave 2 independent internal review. This changelog entry does not itself tag or publish a GitHub Release.

### Added
- PR #259: tag CI and release preflight guards, plus installer compatibility fixes for the published `v2.0.0` assets.
- PR #260: polished self-contained HTML dashboard, regenerated charts from committed `benchmarks/results/`, and refreshed competition demo materials.
- PR #261: closed 37 scanner-corpus false negatives and hardened defensive, archive, and runtime coverage.
- PR #262: MEASURED scans of 70 real public licensed GitHub repositories, plus a refreshed competitor comparison.
- Wave 2: independent internal review, unified README/charts/docs reconciliation, and `v2.1.0` release preparation.

### Changed
- Workspace version and internal crate dependency versions bumped from `2.0.0` to `2.1.0`. `nrea --version` now prints `nrea 2.1.0`.
- Default `install.sh`, `scripts/install.sh`, `install.ps1`, `scripts/install.ps1`, `scripts/verify-release.sh`, and `scripts/verify-release.ps1` tags now point at `v2.1.0`.
- README, charts, and competition docs now cite the unified committed results: scanner corpus TP 817 / FP 0 / FN 0 / TN 602, F1 1.0, 59/60 complete scans; 70-repository public OSS benchmark with 349,961 files, 0 failures, and 52/70 complete scans; scalability 100,000 files in 1.382973 s and 500 MiB in 0.722155 s.

### Fixed
- README no longer warns that `docs/charts/` still plots earlier 100-program / BLA 3.10.15 measurements.
- Chart generation now reads `scanner-corpus-summary.json`, `scalability-summary.json`, `competitors-summary.json`, and `real-world-oss-results.json`, matching the unified committed evidence.

### Security
- Honest limitation statements remain: client-side protection is not absolute secrecy; frontier LLMs on the held-out split are **NOT_MEASURED**; unlicensed commercial protectors are **NOT_MEASURED (no license)**.
- This changelog entry does not itself tag or publish a GitHub Release.

## [2.0.0] - 2026-12-20

Stable release of the v2.0 campaign merged in PRs #251–#255 and prepared as `v2.0.0-rc.1`. Owner authorization on 2026-12-20 promotes NREA to `v2.0.0` as the latest stable release. Tagging `v2.0.0` must run the release signing step and publish a GitHub Latest release. `--prerelease` must not be set for `v2.0.0`. This changelog entry does not itself tag or publish a GitHub Release.

### Added
- Wave 1A (#254): native/release integrity checks, ZIP/JAR archive preflight and policy limits, dedicated CLI JSON schemas, SARIF 2.1.0 stability, CLI DX (`--color`, `--dry-run`, templates), and an offline HTML dashboard.
- Wave 1B (#251): fail-closed version-consistency guard, atomic POSIX/Windows installers, and CI supply-chain hardening.
- Wave 1C (#252): original real-world lab with 12 compiled or exported sample applications.
- Wave 1D (#253): 1,423-case scanner corpus, three-seed scientific evaluation, competitor matrix, and scalability lab.
- Wave 2 (#255): independent review artifacts, schema CI coverage for dedicated CLI schemas and `schemas/examples/`, and v2.0 RC preparation docs.

### Changed
- Workspace version and internal crate dependency versions bumped from `2.0.0-rc.1` to `2.0.0`. `nrea --version` now prints `nrea 2.0.0`.
- Default `install.sh`, `scripts/install.sh`, `install.ps1`, `scripts/install.ps1`, `scripts/verify-release.sh`, and `scripts/verify-release.ps1` tags now point at `v2.0.0`. Installers still accept canonical prerelease tags as well as stable `vMAJOR.MINOR.PATCH` tags.
- README and `docs/installation.md` name `v2.0.0` as the latest stable release.
- `.github/workflows/release.yml` still marks any tag containing `-` as a GitHub prerelease and sets `--latest=false`. Stable tag `v2.0.0` runs the signing step and publishes as Latest.

### Fixed
- Python schema validation previously matched only a narrow set of committed filenames, so dedicated scan/verify/doctor/SARIF schemas were not exercised by the default CI command.
- Current-facing docs no longer present 1.2.0, 444 tests, or missing verify/compare/benchmark/doctor schemas as the live workspace status.

### Security
- Documentation restates that client-side scanning, stripping, VM modules, and signed manifests are tamper evidence and exposure reduction. Secrets, licensing authority, and economy rules stay on a trusted server.
- Owner authorization on 2026-12-20 covers this `v2.0.0` promotion. This changelog entry does not itself tag or publish a GitHub Release.

## [2.0.0-rc.1] - 2026-12-20

Release candidate for the v2.0 campaign. The stable `2.0.0` entry above consolidates these changes. This candidate was a prerelease: tagging `v2.0.0-rc.1` was required to publish a GitHub prerelease and not replace `v1.3.1` as Latest.

## [1.3.1] - 2026-12-20

Patch release so the published binaries report the release version. `v1.3.0` was tagged without bumping the workspace version, so its binaries print `nrea 1.2.0` and the release verifier smoke check rejects them with `Unexpected CLI version`.

### Changed
- Workspace version and internal crate dependency versions bumped from `1.2.0` to `1.3.1`. `nrea --version` now prints `nrea 1.3.1`.
- Default `install.sh`, `scripts/install.sh`, `install.ps1`, `scripts/install.ps1`, `scripts/verify-release.sh`, and `scripts/verify-release.ps1` tags now point at `v1.3.1`.
- README, `docs/installation.md`, `docs/FAQ.md`, `docs/first-run.md`, and `docs/PLATFORMS.md` name `v1.3.1` as the current release. The v1.3.0 version-mismatch notes added after that release are removed.
- No feature or behavior changes beyond the version string. The v1.3.0 docs polish (#249) is included: README, install docs, and installers were updated to name the then-current `v1.3.0`.

## [1.3.0] - 2026-12-20

Published as [NREA v1.3.0 — Buildathon Release](https://github.com/dolev159/Nrea/releases/tag/v1.3.0) from PRs #245–#248. The workspace version in `Cargo.toml` remained `1.2.0`.

### Added
- Original synthetic release-validation samples and guides for Unity, Unreal Engine, Godot, Electron, WebAssembly, Rust, .NET, JavaScript/TypeScript, Android, and Windows/Linux/macOS natives (`examples/`, PR #245).
- 60-second demo (`scripts/demo_60s.sh`), competition walkthrough, architecture, threat model, platforms, limitations, and charts generated from committed measurements (PR #245).
- 100-program functional-equivalence reverse-engineering suite with seed `20261220`, held-out split, Wilson intervals, and separate static versus runtime scores (PR #246).
- Fair labeled comparison against BLA 3.10.15, including precision, recall, F1, and public-corpus completeness notes (PR #246).
- Engineering audit, fail-closed P1 fixes, performance suite, SARIF/HTML `--format` flags, deterministic SBOM timestamps, `cargo audit`, and workspace SBOM (PR #247).
- Phase 9 independent validation record in `docs/INDEPENDENT-VALIDATION.md`.

### Fixed
- Chart generation now plots 100-program static logic-equivalence rates instead of parsing the historical five-target wording table.
- Default `install.sh`, `install.ps1`, and `verify-release` tags now point at published `v1.2.0`.
- `verify-all` secret scanning now uses the CI scope (`--worktree` and `--rev HEAD`). `--all` still reports a historical demo-license assignment on a closed remote branch.
- CLI reference now documents `scan --format` / `--output` and `protect --format` / `--format-output`.

### Changed
- README badges pin `?branch=main`. Headline results now use the merged measurements: 444 workspace tests, clean `cargo audit`, 100-program VM static recovery 0/100 versus runtime oracle 100/100, and BLA 3.10.15 labeled F1 1.00 versus 0.857.
- Native ELF/PE/Mach-O handling remains documented as debug/symbol stripping plus a signed integrity manifest, not native virtualization.
- Historical 70% / 70% / 0% LLM scores remain documented as a wording-match artifact. Current headline scoring is functional equivalence.

## [1.2.0] - 2026-12-19

### Added
- `crates/nrea-vm`: custom bytecode virtualizer with per-build opcode maps, AES-256-GCM payloads, encrypted constant pools, opaque predicates, control-flow flattening, Ed25519 module signatures, runtime self-checksums, and Linux/macOS/Windows debugger checks.
- i64 arithmetic/bitwise/comparison, linear scratch memory, and multi-function call frames in the `.nrea` DSL and the documented WASM i32/i64 subset.
- `nrea protect --vm` and `nrea vm compile|run|eval|inspect` for `.nrea`, marked JavaScript, and supported WASM logic.
- Native ELF/PE/Mach-O release hardening under `nrea protect --vm`: debug/symbol stripping where safe, plus an Ed25519-signed integrity manifest. This is not native instruction lifting.
- `scripts/benchmark_vm_resistance.py` and MEASURED results in `benchmarks/vm-resistance.md`.
- Blind LLM reverse-engineering suite under `benchmarks/llm-re-benchmark/` with a deterministic scorer. MEASURED static recovery on the 2026-12-20 blind run: tier0 70.00%, tier1 70.00%, tier2 0.00%.
- Public OSS corpus comparison (`scripts/compare_public_corpus.py`) and compact results in `benchmarks/results/public-corpus.{json,md}`.
- Linux aarch64 and macOS Apple Silicon release assets, plus root `install.sh` / `install.ps1`.
- Cross-platform 60-second CLI quickstart on `fixtures/sample-game`.

### Fixed
- `.env.example` and other env templates are hard negatives for `NREA-CFG-001`. MEASURED BLA comparison: NREA 19/19 exposures, 0 false positives.
- CI `scan` now checks the current branch history, `origin/main..HEAD`, and the working tree, so stale closed-PR remote branches cannot fail an otherwise clean checkout.

### Changed
- `nrea ai scan` is documented everywhere as a deterministic exposure oracle; it does not run an LLM.
- Internal worklogs and security-review rounds moved to `docs/archive/`. Regenerable `benchmarks/raw/` dumps are no longer tracked.

## [1.1.0] - 2026-12-19

### Added
- Scan reads private key files (`.pem`, `.key`, `.ppk`, `id_rsa`, `id_ed25519`, ...) so
  `NREA-SEC-001` reports shipped PEM/OpenSSH private keys, treats `.envrc` as a development
  config (`NREA-CFG-001`, and `--inspect` there as `NREA-DBG-002`), and the default
  internal-doc globs cover writeups, solutions and walkthroughs (`NREA-DOC-001`). Key files
  over the 1 MiB read limit now mark the scan incomplete, like other text files.
- `scripts/compare_bla.py`: free, local NREA vs BLA exposure-detection comparison on one
  labelled corpus (raw results in `benchmarks/raw/nrea-vs-bla/`).
- `nrea scan --fail-on-incomplete`, config `fail_on_incomplete` and policy
  `verification.fail_on_incomplete`: an incomplete scan exits `3` instead of passing. The
  `hardened` profile turns it on; `nrea protect` honors the policy field.
- `NREA-MAP-002`: JavaScript and CSS bundles that embed an inline `data:` source map. `nrea
  protect` strips the comment from the staged copy (`strip_inline_map`) and archives the original
  privately; deleting `.map` files never removed this exposure.
- `NREA-DBG-002`: shipped production debug posture (`get-task-allow` entitlement,
  `android:debuggable="true"`, Node `--inspect`, Chromium `remote-debugging-port`).

### Fixed
- An unreadable entry (stat or read failure) or a text-like file larger than
  `max_file_read_bytes` no longer leaves the scan marked complete. Manifest, asset manifest,
  harden, SBOM and benchmark walks now refuse partially unreadable trees as they already refused
  truncated ones.
- `NREA-SEC-001` now needs key material after a PEM private-key header, so code that only
  compares a string against the bare header is no longer reported. Keys split across string
  literals or written with escaped line breaks are still reported. MEASURED on one local npm
  tree (25,750 files, development build, 2026-12-19): SEC-001 hits 3 -> 0. The synthetic
  corpus `.envrc` fixture is now a `NREA-CFG-001` positive (TP 54 / FP 0 / FN 0).

### Changed
- Release workflow: stable `vMAJOR.MINOR.PATCH` tags now fail closed without the release metadata
  signing key (`--require-signing-for-stable`). Pre-release tags may publish unsigned, marked as a
  GitHub pre-release with an "UNSIGNED DEVELOPMENT BUILD" note. v1.0.0 and earlier are unsigned.
- Scan completeness: a text-like file (for example a minified `.js` bundle or `package-lock.json`)
  larger than `max_file_read_bytes` (default 1 MiB) now makes the scan incomplete, because its
  content was never inspected. Raise `limits.max_file_read_bytes` in a policy file to inspect it.
- `nrea ai report` without `--scan` no longer marks its placeholder scan as complete.
- `nrea protect --fail-on-incomplete` and config `fail_on_incomplete` apply to protect too.
- `hardened` profile scans exit `3` when the scan is incomplete. Other profiles keep the previous
  exit codes unless strict completeness is requested.

## [1.0.0] - 2026-12-18

First stable release. Consolidates every open development branch (signed release provenance,
revocation and keyring rotation, transparency-ledger gates, signed desktop installation for
Windows x64 and Intel macOS, native checkout receipts, SDK verifier hardening, Unreal/Godot/Unity
coverage and the offline evaluation path) into one tree that passes the full CI gate set.

### Fixed
- Windows: accept canonical verbatim (`\\?\C:\...`) paths in the link-component check, and stop the
  Python manifest verifier, signed installer and native checkout from reporting an unchanged file as
  "changed" because a path `lstat` and a handle `fstat` disagree on ctime or mode bits.

### Added
- Add offline signed release provenance primitive `nrea-release-provenance-v1` (`scripts/release_provenance.py`, `scripts/test_release_provenance.py`, 5 tests, `schemas/release-provenance.schema.json`, `docs/release-provenance.md`): binds repo/tag/commit/run_id/metadata SHA-256/signer key_id with Ed25519, verifies metadata+assets+signature with `--public-key` or `--keyring`, fails closed on tamper/wrong key/trust anchors/requirements; owner-key-gated release workflow now optionally generates, verifies and uploads provenance alongside metadata (no owner key exists; published releases remain unsigned; not OIDC/SLSA or a transparency log; 20 workflow tests).
- Validate built-in Unreal `.pak` auditing against 10 third-party PAK fixtures generated by the independent Apache-2.0 `repak` implementation (`trumank/repak@355b5f6`; files not vendored): v8a/v8b/v9/v11 unencrypted archives parsed cleanly, compressed/encrypted-data archives produced path-only notes, and encrypted-index archives failed closed with `NREA-PAK-009` high (2 findings, completeness false); committed provenance manifest/per-file SHA-256/result under `benchmarks/raw/unreal-pak-thirdparty/` and reproducible `scripts/unreal-repak-evidence.py`; real Unreal Editor/UAT/UnrealPak validation remains NOT MEASURED.
- Wire optional local transparency-ledger membership gates into release installation and verification: `install_signed.py --metadata-ledger` (with `--metadata-ledger-public-key` or `--metadata-ledger-keyring`, optional `--metadata-ledger-require-latest`), `verify-release.sh --metadata-ledger`/`--metadata-ledger-public-key`/`--metadata-ledger-keyring`/`--metadata-ledger-require-latest`, and `verify-release.ps1 -MetadataLedger`/`-MetadataLedgerPublicKey`/`-MetadataLedgerKeyring`/`-MetadataLedgerRequireLatest`; incomplete ledger options, untrusted ledger signer and unrecorded metadata fail closed before activation/smoke (46 desktop tests including Windows PowerShell parity, 18 verify-release tests in CI).
- Add local revocation-signer keyring rotation for signed `nrea-revocation-list-v2`: `release_metadata.py verify --revocation-keyring`, `install_signed.py --revocation-keyring`, `verify-release.sh --revocation-keyring` and `verify-release.ps1 -RevocationKeyring` accept a trusted `nrea-release-keyring-v1` keyring (exclusive with `--revocation-public-key`/`-RevocationPublicKey`); revoked key IDs/tags, freshness, both/neither trust anchors and keyring-without-list fail closed (31 metadata tests, 43 desktop tests including Windows PowerShell parity).
- Add optional signed metadata/revocation/freshness-floor/keyring gate to `scripts/verify-release.ps1` (Windows PowerShell parity with `verify-release.sh`): `-Metadata` with `-MetadataPublicKey` or `-MetadataKeyring` (exactly one), `-MetadataNow`, `-RevocationList`, `-RevocationPublicKey`, `-MetadataFloor`, `-UpdateMetadataFloor`; incomplete combinations fail before network and verification runs before smoke; two Windows-only fake-`gh` tests added in `scripts/test_signed_desktop.py` (41 desktop tests, 17 skipped on Windows).
- Add `release_metadata.py keyring --key ... --out ...` to build a canonical strict `nrea-release-keyring-v1` JSON from PEM/JSON Ed25519 public keys for manual metadata signing-key rotation overlap (sorted unique key IDs, duplicate/existing-output rejection; 30 metadata tests).
- Add local keyring verification and manual signer rotation to the signed release transparency ledger: `release_ledger.py verify --keyring` accepts entries signed by any trusted `nrea-release-keyring-v1` key and reports `ledger_signer_key_ids`; `append --previous-public-key`/`--previous-keyring` verifies the existing chain under previous signer trust before appending with a rotated `--key`, with both/neither/previous-without-ledger combinations failing closed (7 ledger tests).
- Extend Unity IL2CPP v108 metadata-only tests (28 adapter tests) to isolate raw `attribute_data`/`field_and_parameter_default_value_data` section-size caps, `attribute_data` record-count cap and derived-width layout rejection; raw payloads remain SHA-256 hashed without interpretation and native code undecoded.
- Add local metadata trusted-key ring `nrea-release-keyring-v1` (`schemas/release-keyring.schema.json`, strict JSON with 1-32 sorted unique Ed25519 public keys by `key_id`) for manual metadata signing-key rotation overlap: `release_metadata.py verify --keyring`, `install_signed.py --metadata-keyring` and `verify-release.sh --metadata-keyring` accept any trusted key while revocation lists still block revoked key IDs and incomplete/both/neither trust-anchor options fail closed; local-only, no network key distribution or automatic rotation (29 metadata tests, 39 desktop tests, 17 verify-release tests in CI).
- Record bounded header diagnostics (`bytes_read`, `prefix_sha256`, up to 64 `u32_le` words) for
  unsupported Unity IL2CPP metadata versions, keeping fail-closed `NREA-IL2CPP-004` behavior and
  adding version-108 fixture/tests.
- Integrate AgentRun desktop path-replay evidence (#36) and extend signed offline installation to
  Windows x64 and Intel macOS (#38); run desktop signed-install tests in CI and skip duplicate
  macOS smoke pushes for `nexus/*` branches.
- Add built-in `nrea scan` auditing of Unreal `.pak` path/metadata/content entries
  (`NREA-PAK-001..010`; layouts 8A/8B/9/10/11) with SHA-1 index/FDI checks and magic-gated
  dispatch, plus IoStore `.utoc` metadata auditing (`NREA-IOSTORE-001..003`), experimental Unity
  Addressables scanner and synthetic detection precision/recall benchmark.
- Integrate AgentRun verification additions: native checkout proposal (#40), Rust Wasm V8/Wasmtime replay (#41), Unity build-receipt cross-checks (#43), actionable config diagnostics (#44), fixed archive inventory corpus (#45), Java runtime replay (#47), and Android D8 metadata replay (#48).
- Add a local read-only stdio MCP server (`integrations/mcp/nrea-mcp.mjs`) exposing bounded `nrea_scan`, `nrea_verify`, `nrea_plan` and `nrea_doctor` tools with root-confined real paths, `--no-config`, no shell, timeout/16 MiB child bounds, bounded pre-delimiter framing and temp cleanup (15 Node tests; docs `docs/mcp-server.md`, `docs/mcp-integration-examples.md`).
- Add experimental post-quantum integrations (Node >= 24 stdlib only): ML-DSA-65 manifest signing/verification over canonical manifest bytes (`integrations/pq/nrea-pq.mjs`, 25 Node tests, docs `docs/post-quantum-signing.md`) and a bounded ML-KEM-768 + HKDF-SHA256 + AES-256-GCM `.nreapq` file envelope (`integrations/pq-envelope/nrea-pq-envelope.mjs`, 9 Node tests, docs `docs/post-quantum-envelope.md`); both are separate from the Rust core and clearly experimental.
- Expand the synthetic controlled detection corpus to 135 files / 53 expected findings / 67 hard negatives with 10 unit tests; measured TP 53, FP 0, FN 0, micro/macro 1.0 across 13 rules (synthetic corpus only).
- Add 128 MiB through 10 GiB deterministic release-tree benchmark evidence (`-OutDir`, `-TotalMB` up to 10240, optional `-PolicyPath`, file-count layout capped at 4 GiB scale for larger trees; 8 GiB clean `2046404` and 10 GiB clean `e511317`, single runs: 10 GiB scan 71,235.682 ms, protect 266,115.906 ms, verify 9,622.424 ms; peak memory 81,988/115,080/86,544 KiB); real applications/file mixes remain NOT MEASURED.
- Merge AgentRun PR #42 (first-run signed staging walkthrough CLI integration test) after green CI; record the 2026-12-17 BLA/counter-tool public update, fair comparison protocol (`docs/competitive-validation.md`), AI Shield gap analysis and release security audit.
- Bounded partial Unity IL2CPP metadata version 108 observation in `integrations/unity/scan-il2cpp.mjs`: validates the 500-byte header/41-section table, bounded NUL-terminated string table, string-literal offset table/data sample, image definitions (variable-width record size validated; real 52-byte records; names, assembly indexes and type ranges; real `image_type_count_total` 2,929 matching declared types), and bounded records for types, methods, fields, parameters, events, properties, generic containers/parameters/constraints, nested types, interfaces, interface offsets, vtable methods, assemblies, referenced assemblies, field/parameter default values, field marshaled sizes, field refs, type inline arrays, attribute data ranges, unresolved virtual-call types/ranges, exported types, static-constructor type indices, invoker indices, method specs on generic type, generic method specs on type, method specs, generic method functions (plain and with adjustor) and rgctx ranges/values using Cpp2IL v108 layouts and derived 1/2/4-byte variable index widths (real record sizes include 61/28/10/10/16/16/9/14/68/8/6/8 bytes; validated string indexes, generic/range/declaring-type/parameter/field-type/default-value/vtable/assembly/attribute-range/method-spec/rgctx bounds and exact section sizes); real Unity 6000.6.11f1 build parsed 21,515 strings (14 invalid UTF-8 counted/skipped), 3,538 literals/92,201 data bytes, 49 images, 2,929 types, 13,454 methods, 11,444 fields, 16,318 parameters, 26 events, 2,130 properties, 487 generic containers, 648 generic parameters, 161 generic constraints, 823 nested types, 725 interfaces, 2,313 interface offsets, 19,431 vtable methods, 49 assemblies, 245 referenced assemblies, 4,159 field defaults, 165 parameter defaults, 184 field refs, 648 field marshaled sizes, 0 type inline arrays, 3,318 attribute data ranges, 1,755 unresolved virtual-call types, 575 unresolved virtual-call ranges, 1,666 exported types, 13,778 method specs on generic type, 3,808 generic method specs on type, 45 method specs, 10,959 generic method functions, 1,670 generic method functions with adjustor, 376 rgctx ranges, 1,960 rgctx values, 21 static-constructor indices and 13,454 invoker indices with sanitized samples and `partial_version: true`/`complete: false`; all parsed counts matched declared counts; corrupt/truncated v108 and malformed records fail closed; 26 adapter tests and refreshed real-build evidence (`benchmarks/raw/unity-il2cpp-real/`); raw attribute_data/default-value bytes are read and SHA-256 hashed without interpretation, non-empty windows-runtime tables fail closed, and native code remains undecoded.
- Add Godot PCK format 4 support and validate it on a real Godot 4.7.2 export (format 4, 12 entries, 7 PCK findings, `complete=true`; metadata-only, no extraction/decryption/rewriting); deterministic synthetic format4 fixture and 23 Godot unit tests.
- Validate Unity Addressables 4.2.0 on a real offline Unity 6000.7.0f1 build (runtime `settings.json` schema 4.x; 4/4 artifacts, 4 info findings, 0 high, `complete=true`; binary catalog and `.bundle` contents not parsed; 18 adapter tests).
- Add offline signed release metadata primitive (`scripts/release_metadata.py`, `schemas/release-metadata.schema.json`, `docs/release-metadata.md`; 21 tests including local `nrea-revocation-list-v1`) and signed-installer last-known-good backup/`--rollback` recovery (`scripts/install_signed.py`; docs `docs/installation.md`, `docs/release-verification.md`); default installers still do not consume signed metadata.
- Wire owner-key-gated release metadata signing into `.github/workflows/release.yml`: `cargo build --locked`, explicit six-asset allowlist and checksum verification (`scripts/prepare_release_assets.py`), `environment: release-signing`, optional signing/verification helper (`scripts/release_workflow_sign.py`; skips unsigned when key absent, fails closed when configured incorrectly), upload without `--clobber`, and 19 workflow/signing tests (`scripts/test_release_workflow.py`); no owner key is provisioned, so published releases remain unsigned until the owner configures environment secrets.
- Add a preliminary reproducible BLA artifact comparison on two first-party JS fixtures (`scripts/bla_local_comparison.py`, `benchmarks/raw/bla-local-comparison/summary.json`, `docs/bla-local-comparison.md`): BLA v3.10.13 preserved 11/11 and 23/23 functional checks, increased `app.js` size 14.7x-89.2x, and optional gitleaks reported 14/38 findings on BLA shield content; no LLM/human comparison was run.
- Add `nrea benchmark --timeout-secs` (default 30, range 1-3600) for long-running smoke commands; fix the large-build benchmark generator to emit valid bounded WASM custom-section modules and refresh 64 MiB raw evidence.

- Add local signed append-only release transparency ledger (`scripts/release_ledger.py`, `scripts/test_release_ledger.py`, 4 tests, `docs/release-ledger.md`): strict JSONL hash-chained entries with Ed25519 signatures binding sequence/prev-hash/recorded time/metadata hash/tag/freshness/optional revocation-list digest; `append` verifies existing chain and writes atomically, `verify` checks chain/signatures plus metadata/revocation membership and `--require-latest`; local-only, no gossip/witness/network transparency log.
- Expand detection benchmark with a reproducible repository-derived real-code corpus (`--corpus real-world-derived`, 37 tracked first-party files / 33 expected findings / 8 exercised rules, TP 33 / FP 0 / FN 0, micro/macro 1.0; 5 hard negatives + 4 negatives) and commit raw evidence under `benchmarks/raw/detection-metrics/`; test suite now 12 tests. Still first-party only, not independent real-world ground truth.
- Add caller-supplied independent detection corpus ingestion (`--corpus external --external-manifest --external-root`, strict `nrea-detection-external-manifest-v1`, path/link/size/label validation, manifest SHA-256/source/license provenance, temporary byte-exact materialization) with 2 new tests (14 total); no third-party corpus is vendored and independent real-world precision/recall remains NOT MEASURED.
- Add optional per-file `sha256` verification to external detection manifests and commit four third-party provenance samples from MIT packages (third-party files not vendored; relative paths/hashes and result JSON only): `openclaw@2026.4.2` (29 files, 19 expected findings across 9 rules, TP 19), `firebase-tools@15.9.1` (14 files, 13 expected findings across 6 rules, TP 13), `litellm@1.91.0` (1 file, 1 expected `NREA-META-001`, TP 1) and `anthropics/claude-code-action@1fc5034` (1 file, 2 expected `NREA-SEC-003` + `NREA-SRC-001`, TP 2); combined 45 files / 35 expected / all 13 scored rules, FP 0 / FN 0, micro/macro 1.0. Labels remain caller-attested; independent human-labeled real-world precision/recall remains NOT MEASURED.
- Extend Unity IL2CPP v108 tests (27 adapter tests) for raw payload SHA-256 tamper sensitivity, exact attribute-range boundary acceptance and per-field windows-runtime fail-closed behavior (size/count for type names and strings); payloads remain hashed without interpretation and native code undecoded.
### Fixed
- Fail closed on incomplete release-transparency-ledger option combinations: `release_ledger.py verify` rejects `--require-latest` without `--metadata` (including JSON mode) and `append` rejects `--revocations-public-key` without `--revocations`; tests added (5 ledger tests).
- Fail closed on incomplete release-security option combinations: `release_metadata.py verify` rejects `--revocation-public-key` without `--revocation-list` and `--update-floor` without `--floor-file` (including JSON mode), and `install_signed.py` rejects metadata/revocation/floor options without `--metadata` or `--revocation-public-key` without `--revocation-list` before activation; tests added (26 metadata tests, 37 desktop tests).
- Require a trusted `--public-key` when authenticity is requested: `nrea verify --require-signature`, `nrea verify --provenance` and `nrea assets verify --require-signature` now fail closed (`signature_untrusted` / `provenance_untrusted`) on embedded-key-only signatures; integrity-only optional verification remains available.
- Security review round 55 remediation: Addressables mixed URL/path/secret redaction, IoStore magic-gated core dispatch, Node Unreal v10/v11 declared-count/PHI validation, core PHI reconciliation/container-limit enforcement, documentation alignment and additional tests.
- Security review round 56 remediation: broaden IL2CPP v108 literal path/secret redaction, bound MCP pre-delimiter framing and reject `__proto__` prototype pollution in strict JSON normalization, harden PQ/envelope final-component symlink checks and envelope keygen rollback, align v108 docs and test counts; R56-6 128 MiB clean-commit rerun tracked separately.
- Make simulated macOS signed-installer tests host-independent (mock xattr subprocess instead of requiring `/usr/bin/xattr` on Linux CI).

## [0.9.0] — 2026-12-17 (released)

### Added — integrated protection and verification batch
- Integrated AgentRun PRs #2–#27 (OpenAI Codex / GPT-6.3 Astra, separate from Fireworks Nexus):
  release metadata verification, offline AI Shield inventory controls, manifest invariants,
  SDK interoperability checks, inline source-map audit and esbuild replay, Python wheel RECORD
  verification, Rust ABI replay, partial/inconclusive AI Shield outcomes, WASM metadata scan,
  extensionless Mach-O app executable discovery, Go manifest verifier and build metadata gate,
  AAB manifest/AAPT2 replay, Electron ASAR integrity pin, Hermes release gate, npm pack gate,
  SARIF artifact URI encoding, ELF linker policy replay, JAR signer policy, Web SRI build helper,
  Windows DLL export contracts, checkout reproducibility/executable modes, and submission/private
  proof documentation updates.
- Fixed Windows portability of the Python wheel backslash-path test.
- Added CPython zipapp inventory verification and packaging replay (#28), reconciled platform
  evidence boundaries (#30), publisher-signed release metadata with a version floor (#31),
  native source/staging path-remapping replay (#32), offline client-exposure regression gating
  with `--require-match` (#33), offline signed Linux installation with persistent rollback
  protection (#34), and submission cutoff/published-asset clarifications (#35).
- Added the AgentRun macOS CI concurrency proposal and applied the offline-eval and signed
  download/installer test steps to CI; removed merged development branches.

### Release verification and exposure evidence
- Restore executable modes on the existing Linux native-audit fixtures. Binary contents are unchanged.
- Add a paired offline AI Shield task suite with scope controls, plus Linux ELF and CPython path-remapping [measurements](EVIDENCE-INDEX.md). No change to the Rust CLI or release assets.
- Separate source-only configuration and baseline flags from the v0.8.0 quick start and clarify AI attribution.


### Fixed — reproducible checkouts (unreleased)
- Stabilize fixture and benchmark input bytes across Git line-ending settings. Preserve
  executable modes and LF shebangs for shell scripts and the existing opt-in secret-scan
  hooks. [Replay the offline comparison](docs/checkout-replay.md).

### Added — protection cycle 55 (development branch)
- `schemas/protect.schema.json` and `schemas/harden.schema.json` now reject unknown extra fields
  at root/tool/action-or-change/findings levels (`additionalProperties: false`), with negative
  self-checks; all 39 protect and 14 harden reports still validate (`checked=174 failed=0`).
- Security review round 52 (`docs/security-review-round52.md`) remediation: R52-1 shared provenance
  classifier + verification-result name coverage; R52-2 protection-audit harden manifest/signing
  wording; R52-3 provenance-verify/provenance negative self-checks; docs index round 52.

### Added — protection cycle 54 (development branch)
- Added `schemas/provenance-verify.schema.json` and wired committed `verify-provenance.json`
  reports into `scripts/validate-schemas.py` (3 additional reports; `checked=174 failed=0`); docs
  updated.
- Security review round 51 (`docs/security-review-round51.md`) remediation: R51-1 provenance
  matcher broadened + self-check; R51-2 provenance schema metadata/negative self-check hardened;
  R51-3 protection-audit manifest wording qualified; docs index round 51.

### Added — protection cycle 53 (development branch)
- `scripts/validate-schemas.py` now validates committed provenance envelope reports
  (`provenance.json` / `provenance-file.json` / `nrea-provenance.json`) against
  `schemas/provenance.schema.json` (6 additional reports; `checked=171 failed=0`); docs updated.
- Security review round 50 (`docs/security-review-round50.md`) remediation: R50-1 protection-audit
  field list split; R50-2 protect destination/private_archive_dir canonical path patterns +
  independent self-check cases; docs index round 50.

### Added — protection cycle 52 (development branch)
- Added `schemas/protect.schema.json` and wired committed `protect*.json` reports (including
  dry-run and historical snapshots) into `scripts/validate-schemas.py` (39 additional reports;
  `checked=165 failed=0`); path self-check for protect schema; docs updated.
- Security review round 49 (`docs/security-review-round49.md`) remediation: R49-1 independent
  harden path-field self-checks; R49-2 exact assertion attribution in `benchmarks/raw/README.md` +
  protect stdout/HTML caveat assertions; docs index round 49.

### Added — protection cycle 51 (development branch)
- `validate-schemas.py` now runs the canonical-path self-check against `harden.schema.json`
  as well (targets/changes paths); expected `checked=126 failed=0`.
- Security review round 48 (`docs/security-review-round48.md`) remediation: R48-1 harden schema
  path self-check; R48-2 historical raw dry-run snapshot annotation (`benchmarks/raw/README.md`,
  G07); R48-3 HTML/JSON dry-run wording regression assertions; docs index round 48.

### Added — protection cycle 50 (development branch)
- Added `schemas/harden.schema.json` and wired committed `harden-*.json` / `nrea-harden.json` reports
  into `scripts/validate-schemas.py` (14 additional reports; `checked=126 failed=0`); canonical path
  patterns enforced for targets/changes/mapping archive; docs updated (F13).
- Security review round 47 (`docs/security-review-round47.md`) remediation: R47-1 HTML/CLI/doc
  dry-run wording completed (HTML zero output/archive writes; harden CLI temp-file caveat + test;
  SUBMISSION/protection-audit/RELEASE-GATES/TASKS/demo wording); docs index round 47.

### Changed — protection cycle 49 (development branch)
- Protect dry-run CLI wording now matches the report: "zero output/archive writes; optional external
  adapters may use OS temp files" instead of "zero filesystem writes"; integration test asserts the
  wording; docs updated.
- Security review round 46 (`docs/security-review-round46.md`) remediation: R46-1 release-candidate
  cycle history includes cycle 48 and 49; docs index round 46.

### Added — Go verifier (unreleased)
- Verify a signed staging directory from Go with a required public-key pin, strict metadata and streaming file hashes. Includes Node and Rust compatibility tests.

### Added — protection cycle 48 (development branch)
- Security review round 45 (`docs/security-review-round45.md`) of cycle 47 found no High/Medium/Low
  findings; R44-1 verified fixed; docs index round 45.

### Added — protection cycle 47 (development branch)
- Factored Syft stdout handling into `syft_output_result` and added a unit test asserting valid
  CycloneDX output produces `supported` + `ExternalSbomSummary` while malformed output yields
  `unknown` + no summary.
- Security review round 44 (`docs/security-review-round44.md`) remediation: R44-1 release-candidate
  cycle history includes cycles 46-47; docs index round 44.

### Added — Android bundles (unreleased)
- Read base-module protobuf manifests under existing ZIP budgets and report explicit flags, exported components and inspection gaps. Added a paired AAPT2 replay.

### Added — protection cycle 46 (development branch)
- Schema canonical path patterns now reject Windows reserved device names with spaces before an
  extension (`con .txt`, `COM1 .txt`), matching runtime verification; `validate-schemas.py` path
  self-check expanded.
- Security review round 43 (`docs/security-review-round43.md`) remediation: R43-1 schema
  reserved-space forms; R43-2 documentation mention of optional `external_sbom` report field;
  docs index round 43.

### Added — protection cycle 45 (development branch)
- Scan reports now include an optional `external_sbom` summary object (`tool`, `spec_version`,
  `component_count`) when Syft returns a validated CycloneDX SBOM; omitted when Syft is absent or
  invalid. HTML dashboard renders the summary with escaping; schema and tests updated; the SBOM
  itself remains not embedded.
- Security review round 42 (`docs/security-review-round42.md`) remediation: R42-1 release-candidate
  Syft wording/cycle history; R42-2 canonical path patterns in assets/manifest schemas with
  validate-schemas self-check for non-canonical paths; docs index round 42.

### Added — Go build hygiene (unreleased)
- Standalone redacted Go build-info gate and cross-directory replay for Linux, Windows and macOS targets. Stripping alone retained the fixture source-path marker.

### Added — protection cycle 44 (development branch)
- Asset manifest verification now requires canonical relative asset paths
  (forward slashes, no interior `.`/empty segments/trailing slash/backslash aliases) and rejects
  non-canonical paths and normalized-path duplicate assets as `manifest_invalid`; tests added.
- Security review round 41 (`docs/security-review-round41.md`) remediation: R41-1 Syft
  `specVersion` dotted numeric validation + malformed-input tests; R41-2 residual Syft summary
  wording in README/roadmap/architecture/protection-audit; docs index round 41.

### Added — protection cycle 43 (development branch)
- Syft adapter now strictly validates CycloneDX JSON output (duplicate-key rejection,
  `bomFormat == CycloneDX`, `specVersion` token, optional `components` array of objects capped at
  20,000) and reports component count/spec in the capability detail; invalid output is UNKNOWN,
  not clean. SBOM remains not embedded; unit tests added.
- Security review round 40 (`docs/security-review-round40.md`) remediation: R40-1 Java/Python C1
  tests made discriminating (consistent counts/totals + path-detail assertions); R40-2 residual
  macOS/supply-chain docs updated (G24, 16 pinned uses, installation caveat); docs index round 40.

### Added — protection cycle 42 (development branch)
- CI `macos-smoke` now runs the full `cargo test --workspace` suite with canonical `TMPDIR` and
  cross-compiles the x86_64 macOS release binary with a `lipo -archs == x86_64` assertion; run
  `49988798017` passed (Tests, Build release, cross-build, CLI smoke).
- Release workflow builds the macOS `nrea-macos-x86_64` asset by cross-compiling
  `x86_64-apple-darwin` on `macos-latest`, asserts `lipo -archs == x86_64` before and after
  packaging, and uses `shasum -a 256`; no new release was published.
- SDK path parity: JS/.NET/Java/Python verifiers reject Unicode C1 control characters
  (U+0080-U+009F) in manifest paths like Rust `validate_rel`; tests added, SDK evidence refreshed.
- Security review round 39 (`docs/security-review-round39.md`) remediation: R39-1 macOS artifact
  architecture/labeling, R39-2 SDK C1 path parity, R39-3 stale macOS status docs and supply-chain
  job inventory; docs index round 39.

### Added — macOS app discovery (unreleased)
- Scan extensionless Mach-O files in app executable directories without treating shell launchers as corrupt binaries. Add cross-compiled object evidence and a macOS-only Clang staging test.

### Added — protection cycle 41 (development branch)
- CI `macos-smoke` job added to `.github/workflows/ci.yml`: builds the release binary and runs
  `doctor`, `scan fixtures/generic-release`, `keygen`, `protect` and signed `verify` on
  `macos-26-arm64` (macOS 26.7.3, Rust 1.100.1). Run `49986917131` passed; `docs/macos-verification.md`
  records MEASURED output and scope (x86_64 binary and full macOS test suite NOT MEASURED).
- Support matrix/roadmap/release-candidate macOS status updated; stale SDK/provenance test counts
  corrected.

### Added — WebAssembly metadata checks (unreleased)
- Inspect core module headers and custom section names during `nrea scan`. Report debug metadata and map references without opening sidecars. Incomplete framing is not a clean result.

### Added — protection cycle 40 (development branch)
- Manifest semantic validation now rejects unsafe and non-canonical paths (interior `./`, repeated
  separators, trailing slash, Windows backslash aliases) consistently in `verify` (`manifest_invalid`)
  and `attest` (pre-sign error, no provenance); single-alias integration tests added.
- Closed remaining test-precision residuals: BOM+malformed source-map severity/evidence assertion,
  gitleaks duplicate-key error detail assertions (parser now preserves strict JSON error detail),
  PCK map finding severity/evidence assertions, `//` alias and unsafe-path attest integration cases.
- Security review round 38 (`docs/security-review-round38.md`) remediation: R38-1 docs
  classification precision (verify `manifest_invalid`, attest error message) and R38-2 canonical
  manifest path validation; docs index round 38.

### Added — protection cycle 39 (development branch)
- Shared manifest semantic validator now detects duplicate file paths after path normalization
  (`bin/app.dat` vs `bin//app.dat` / `./bin/app.dat`), closing the alias-duplicate residual in both
  verify and attest; integration test covers alias duplicate.
- Manifest/asset byte totals use checked `u64` arithmetic; overflow is reported as
  `manifest_invalid` / `total_bytes overflow` by verify, attest and asset verification instead of
  wrapping in release or panicking in debug; integration and asset tests cover overflow.
- Unreleased CLI: reject file digests that do not match the SHA-256 schema before attesting or accepting a manifest.
- CLI/SDK parity: JavaScript, .NET, Java and Python manifest verifiers now reject mismatched
  `file_count` / `total_bytes` as `manifest_invalid` like `nrea verify`; SDK tests/demo updated,
  `docs/sdk-verifiers.md` and READMEs refreshed, and the JS verifier test is now in the default
  `verify-all` Node suite (44 steps: 43 pass, 1 opt-in e2e skip).
- Development: portable signed SDK regression with Unicode paths and independent signature generation. Keep aggregate counts valid in signature-tamper tests and clean up Java test fixtures before process exit.
- Fixed `scripts/verifier-sdk-tests.ps1` PowerShell comparison precedence so optional .NET failures
  cannot be reported as overall PASS; re-ran SDK matrix with `nrea 0.8.0` (all suites pass).
- Security review round 37 (`docs/security-review-round37.md`) remediation: R37-1 (SDK parity and
  stale docs/tests), R37-2 (checked totals) and R37-3 (total_bytes/overflow/no-provenance tests,
  duplicate asset path `valid`/counts assertions, root/stream/keyring parent-junction cases,
  accurate wording, CLI reference count/total rule); docs index round 37.

### Added — Web Shield inline maps (unreleased)
- Report bounded source counts and UTF-8 bytes for inline JS/CSS maps, distinguishing unreadable maps from zero embedded source. Add a real esbuild replay and controls.

### Added — protection cycle 38 (development branch)
- Shared manifest semantic validator (`manifest_semantic_issues`) used by both `verify` and
  `nrea attest`: checks schema_version, algorithm, duplicate paths, and adds `file_count` /
  `total_bytes` consistency checks; integration test covers tampered `file_count` for verify and
  attest.
- Security review round 36 (`docs/security-review-round36.md`) remediation: R36-1 Low fixed by
  adding envelope invalid-UTF-8, duplicate asset path, extended asset parent-junction cases
  (manifest/signature/keyring/decrypt/rotate), repeated no-provenance assertions for schema/
  algorithm failures, and aligned round-35/34 test-coverage wording; docs index round 36.

### Added — Python wheel integrity (unreleased)
- Check a bounded wheel inventory offline, optionally pin the whole archive, and distinguish payload counts from publisher trust. Include a real build replay and negative controls.

### Added — protection cycle 37 (development branch)
- `nrea attest` now validates the manifest before attesting: schema_version `1.0`, algorithm
  `sha256`, safe relative paths, and no duplicate file paths (integration test covers duplicate
  paths and unsupported schema_version).
- Security review round 35 (`docs/security-review-round35.md`) remediation: R35-1 fixed by the
  attest validation above (test also covers unsupported algorithm and asserts no provenance file
  written); R35-2 fixed with asset manifest/signature/stream-header duplicate/invalid-UTF-8 tests,
  BOM map severity/evidence and BOM+malformed integration assertions; docs/index round 35.

### Added — Rust shared-library replay (unreleased)
- Test real versioned Linux libraries against the native scanner. Show what stripping alone leaves public, then verify a narrower ABI with a Python caller.

### Added — protection cycle 36 (development branch)
- Manifest verification rejects duplicate file paths in `manifest.files` fail-closed
  (`manifest_invalid` issue) instead of last-wins map insertion; integration test covers duplicate
  file entry. Added `docs/cli-reference.md` provenance attestation section (`attest`,
  `verify --provenance`/`--provenance-json`, opt-in gating and duplicate-path rejection).
- Security review round 34 (`docs/security-review-round34.md`) remediation: R34-1 Medium Godot
  PCK duplicate-key/malformed/BOM maps flagged fail-closed with PCK test; R34-2 Medium BOM-prefixed
  directory source maps stripped and classified (integration test); R34-3 Low asset stream/plain
  inputs reject ancestor symlink/reparse points (`open_regular_input`); R34-4 docs/test precision
  updated, added gitleaks invalid-UTF-8 test and asset parent-junction test; docs index round 34.

### Added — AI Shield functional outcomes (unreleased)
- Separate partially correct answers from inconclusive attempts. Reject malformed scoring flags rather than treating nonempty strings as passes. Use `--fail-on-skipped` to withhold partial summaries.

### Added — protection cycle 35 (development branch)
- Godot PCK source-map JSON detection uses `parse_unique_json` with fail-closed JSON-like
  classification and duplicate/BOM/malformed map tests; directory source-map detection keeps the
  guarded lenient duplicate-key shape fallback.
- Security review round 33 (`docs/security-review-round33.md`) remediation: R33-1 source-map
  detection now flags duplicate-key or unparseable JSON-like `.map` files fail-closed (lenient
  shape fallback for duplicate keys; integration test for top-level/nested duplicate and
  malformed maps); R33-2 asset manifest/signature/key/keyring/envelope readers reject ancestor
  symlink/reparse points; R33-3 docs/test precision updated with invalid-UTF-8 manifest/signature/
  provenance/public-key cases, nested duplicate manifest case and asset key/envelope tests.

### Added — protection cycle 34 (development branch)
- Extended strict UTF-8/duplicate-key JSON handling to remaining asset and scanner surfaces:
  `nrea-assets` manifest/signature/key/encrypted-envelope/stream-header loaders use
  `parse_unique_json`/`parse_unique_json_bytes`; gitleaks report parsing rejects invalid UTF-8 and
  duplicate keys; source-map JSON detection uses the duplicate-key parser. Added helper tests and
  gitleaks duplicate-key regression test.
- Security review round 32 (`docs/security-review-round32.md`) remediation: R32-1 integrity key/
  metadata readers reject symlink/reparse points in every existing path component (parent-junction
  test for `--sign-key`/`--public-key`); R32-2 committed duplicate-key/invalid-UTF-8 regression
  tests for manifest, signature, provenance and signing key; docs index round 32.

### Fixed — Bash release verification (unreleased)
- Validate the entire release against structured metadata, exact checksums and optional API digests before smoke checks. Support an independent Linux digest pin. Requires Python 3 alongside curl. [Offline evidence](docs/release-verification.md#offline-regression).

### Added — protection cycle 33 (development branch)
- Hardened manifest, signature, provenance, and Ed25519 key JSON loaders: strict UTF-8 and
  duplicate JSON object key rejection via `nrea_core::json::parse_unique_json` (previously
  `from_slice`/lossy text accepted duplicate keys/last-wins); docs remain aligned.
- Security review round 31 (`docs/security-review-round31.md`) remediation: R31-1 config/policy
  reject symlink/reparse points on every existing path component with opened-handle metadata
  re-check (parent junction integration test); R31-2 `nrea plan` scan-report input uses
  `parse_unique_json` (duplicate-key test); R31-3 config checks metadata/regular-file before open
  and propagates explicit-path metadata errors; docs index round 31.

### Fixed — offline verdict coverage (unreleased)
- Bind literal and path verdicts to one bounded release inventory. Reject incomplete inputs instead of scoring absence. [Scope and regression cases](docs/tool-assisted-evaluation.md#exact-byte-regression).

### Added — protection cycle 32 (development branch)
- Config and policy loaders now reject symlink/reparse-point files fail-closed (auto-discovered
  `nrea.config.json`, explicit `--config`, and policy files; policy also requires a regular file);
  integration test creates symlinks where supported and asserts exit 2 with a clear message;
  CLI reference updated.
- Security review round 30 (`docs/security-review-round30.md`) remediation: R30-1 duplicate JSON
  object keys rejected at any depth via new `nrea-core::json::parse_unique_json`/`UniqueValue`
  for policy, config, CLI JSON and AI task loaders (tests); R30-2 schema drift test strengthened to
  check root/section object types, field types, enums, `schema_version` const and exact suffix
  pattern; docs index round 30.

### Added — protection cycle 31 (development branch)
- Added automated policy schema/loader drift test in `nrea-core`: reads
  `schemas/policy.schema.json` and asserts top-level/nested field names match serialized `Policy`,
  `additionalProperties: false` on root and all sections, top-level required fields, limit bounds,
  `metadata_prefix` const, and suffix pattern control-character/ECMA classes.
- Security review round 29 (`docs/security-review-round29.md`) remediation: R29-1 explicit `null`
  policy sections rejected (present-section deserializer + object check; test); R29-2 partial
  policy sections merge missing fields from the declared profile defaults via JSON merge (core +
  CLI tests for hardened signature requirement and audit partial protect); CLI reference updated;
  docs index round 29.

### Added — protection cycle 30 (development branch)
- Strict UTF-8 JSON loading: policy files, CLI JSON inputs (`--baseline`, report inputs, planner
  scan reports), and AI task files now reject invalid UTF-8 bytes instead of lossy replacement;
  policy core unit test + CLI integration tests for invalid-UTF-8 policy and baseline; CLI
  reference notes UTF-8 requirement.
- Security review round 28 (`docs/security-review-round28.md`) remediation: R28-1 suffix schema
  pattern covers C0/C1/DEL controls and avoids ECMA line-separator mismatch (`[\s\S]`), with
  parity docs for integer/fractional JSON numbers; R28-2 omitted policy sections now inherit the
  declared `profile` defaults (`audit`/`standard`/`hardened`) instead of always standard, with
  core + CLI tests; docs index round 28.

### Added — protection cycle 29 (development branch)
- Added CLI integration test combining policy `scan.ignore_globs` with `--baseline` on the native
  audit fixture, asserting the embedded native capability count is corrected to
  `0 native metadata finding(s) (3 suppressed by baseline)` with no stale pre-ignore count; added
  unit test for the gitleaks exit-code-0 contained-count branch.
- Security review round 27 (`docs/security-review-round27.md`) remediation: R27-1 schema/loader
  parity fixed (top-level policy fields required; `limits.max_total_bytes`/`max_file_read_bytes`
  bounds, `metadata_prefix` const `nrea-`, `private_dir_suffix` pattern in schema; loader tests
  for partial top-level policies and limit ceilings; CLI reference updated; docs index round 27).

### Added — protection cycle 28 (development branch)
- Policy files now reject unknown fields fail-closed at the top level and in `limits`, `scan`,
  `protect`, `assets`, `architecture`, and `verification` (serde `deny_unknown_fields`), matching
  config strictness; `schemas/policy.schema.json` tightened with full nested properties and
  `additionalProperties: false`; core unit test + CLI integration test; CLI reference documents
  the validation.
- Security review round 26 (`docs/security-review-round26.md`): no new Low/Medium/High/Critical
  findings; R25-1 and docs-link hardening verified fixed; docs index round 26.

### Added — protection cycle 27 (development branch)
- Docs-link checker now fails closed when a listed documentation path is not a regular file
  (`not a regular file`), closing the non-regular listed-file residual; regression test added
  (7 tests).
- Added FAQ guidance for adopting NREA on an existing release with incremental baselines
  (`scan` and `ai scan`), trusted-baseline caveats, and links to CLI/CI docs.
- Security review round 25 (`docs/security-review-round25.md`) remediation: R25-1 baseline
  capability updates now replace the embedded count parsed from the detail (robust when
  `scan.ignore_globs` pre-filtered native/gitleaks findings), with unit test for pre-filtered
  counts; docs index round 25.

### Added — protection cycle 26 (development branch)
- Refined baseline capability details: `native-binary-metadata` and `external-gitleaks` embedded
  finding counts are replaced with post-baseline counts plus suppression counts (global note
  fallback remains for other finding-count capabilities); unit test covers precise replacements.
- CI incremental baseline smoke test now also runs `nrea ai scan --baseline` with tasks on
  `fixtures/generic-release` and asserts 0 findings, 8/8 exposed logic markers, and the
  marker-aware recommendation; docs/testing CI mapping and test-layout list updated.
- Security review round 24 (`docs/security-review-round24.md`) remediation: R24-1 documentation
  accuracy fixed (review-round counts, untagged cycle range, and scan-vs-AI baseline wiring in
  roadmap/changelog/build-log); docs index round 24.

### Added — protection cycle 25 (development branch)
- Refreshed `docs/roadmap.md` to match current verified state: incremental baselines (scan + AI
  scan), CI docs/baseline checks, current adapters/verifiers, regression suite 16/44/405,
  twenty-three security review rounds, current v0.8.0 release status, and updated research gaps
  (removed stale v0.2.0/v0.3.0 and working-tree-only Android/Python notes).
- Security review round 23 (`docs/security-review-round23.md`) remediation: R23-1 restored AI
  Shield HTML title em dash (no U+FFFD, test assertion); R23-2 marker-aware recommendation when
  findings are suppressed but logic markers remain exposed (task-based integration test);
  R23-3 docs-link checker uses `Path.stat()`/`stat.S_ISREG` so missing/stat-error listed files and
  anchor targets fail closed (7 tests with Path.stat mocks); docs index round 23.

### Added — protection cycle 24 (development branch)
- `nrea ai scan --baseline <REPORT.json>` now supports incremental baselines too: findings are
  filtered by stable id, AI summary counts and policy recommendations are recomputed from the
  remaining findings, logic-marker counts stay task-derived, and `--html` dashboard scans are
  filtered with the same baseline; shared `ai_scan_summary`/`ai_scan_recommendations` helpers in
  `nrea-benchmark` keep output consistent; integration test covers suppression, recomputation and
  new-finding gating.
- Security review round 22 (`docs/security-review-round22.md`) remediation: R22-1 baseline
  suppression annotates every capability detail mentioning findings (native/gitleaks included);
  R22-2 docs-link checker reports `cannot stat file`/`cannot stat target` on OSError instead of
  skipping (7 tests with OSError mocks); R22-3 docs/testing CI mapping/checklist corrected.

### Added — protection cycle 23 (development branch)
- CI workflow integration: `.github/workflows/ci.yml` now runs the docs link checker and its unit
  tests in `schemas-and-secrets`, and an incremental baseline smoke test in `rust`
  (`nrea scan --baseline` suppresses all known findings on `fixtures/generic-release`); docs/testing
  CI mapping updated.
- Hardened `scripts/check-docs-links.py` against unreadable in-root files (`is_file`/`read_text`/
  `open` OSError guards report clean broken-link failures or fail-closed empty anchors instead of
  a traceback; cycle 24 extends stat errors to `cannot stat file`/`cannot stat target`).
- Security review round 21 (`docs/security-review-round21.md`) remediation: R21-1 baseline
  suppression now updates the `exposure-scan` capability detail to remaining/suppressed counts
  (unit + integration JSON/HTML assertions); R21-2 HTML anchor scanning avoids whole-line
  lowercasing so Unicode length changes cannot shift indices (6 checker tests); docs index round 21.

### Added — protection cycle 22 (development branch)
- Incremental scan baselines: `nrea scan --baseline <REPORT.json>` suppresses findings whose stable
  id appears in a previous scan report, recomputes the summary, records the suppressed count and
  baseline basename in completeness notes, and gates only on new findings across JSON/SARIF/HTML;
  fail-closed on unsupported schema/missing file; 3 unit + 2 integration tests.
- Wired `--baseline` through the GitHub composite action (`baseline` input), pre-commit scripts
  (`--baseline` / `NREA_PRECOMMIT_BASELINE`), shell completions coverage, README, CLI reference and
  CI integration docs.
- Security review round 20 (`docs/security-review-round20.md`) remediation: R20-1 anchor scanner
  recognizes uppercase `<A>` tags and collects all `name`/`id` attributes (plus early exit for
  unclosed Markdown brackets and hostile-line scanner tests); R20-2 `docs/testing.md` optional-test
  prose matches both harnesses; docs index round 20.

### Added — protection cycle 13
- Regression benchmark suite expanded to 15 scenarios / 41 variants / 375 measured functional runs
  (40 measured variants + 1 NOT MEASURED) with `web-shield` and `secure-architecture` adapter
  scenarios; partial `-Scenario` runs remain non-destructive.
- CLI policy presets: `nrea init --preset game|app|agent|strict` and `--list-presets`, preserving
  default behavior; core unit tests + 6 preset integration tests and `docs/cli-reference.md`.
- Java reconstruction artifact hygiene: 6 new tests in `scripts/test_java_reconstruct_prep.py`
  (18 total) assert expected files, hashes/sizes, no provenance/personal paths, deterministic
  rebuild, and explicitly document the self-test literal overlap (R9-4 residual).
- Security review round 11 (`docs/security-review-round11.md`) and any remediation recorded there.

### Added — protection cycle 21 (development branch)
- Unit tests for the docs link/anchor checker: `scripts/test_check_docs_links.py` (stdlib
  unittest, 4 tests covering valid links/anchors/code-fence skipping, missing/escape/UNC/NUL
  targets, Markdown link/image slug normalization, linear hostile-line handling, external-anchor
  no-read); `check-docs-links.py` refactored with testable `check_files(files, root)`; added to
  both verify-all harnesses (43 steps: 42 pass, 1 opt-in e2e skip).
- Security review round 19 (`docs/security-review-round19.md`) remediation: R19-1 link/HTML/slug
  regexes replaced with linear scanners (hostile 8000x `<a ` line ~0.000 s); R19-2
  `--config`/`--no-config` trust docs clarified; R19-3 TASKS counts/T26 refs/unsourced 17.64 s
  removed/anchor read bound wording clarified; docs index round 19.

### Added — protection cycle 20 (development branch)
- Unity AssetBundle (`unity-assetbundle`) regression benchmark scenario added to
  `scripts/regression-benchmarks.ps1` with `fixture-release`, `single-uncompressed` and
  `single-lz4-placeholder` variants; fixture self-test 7/7; full suite raw evidence/dashboard
  refreshed: 16 scenarios / 44 variants / 405 measured functional runs passed (43 measured +
  1 NOT MEASURED `python/protected`), new variants 6/6 checks and 10/10 runs each with expected
  findings 7 (2x001, 4x002, 1x004) / 1 medium (001) / 1 info (002).
- Security review round 18 (`docs/security-review-round18.md`) remediation: R18-1 docs-link
  checker rejects NUL-byte targets/anchors, catches `ValueError` and bounds anchor reads
  (2,097,152-char text-mode bound);
  R18-2 `--config`/`--no-config` conflict enforced for split/nested global-flag placements (exit
  2, integration tests); R18-3 `slugify` restores bounded Markdown link/image text normalization.

### Added — protection cycle 19 (development branch)
- Global `--no-config` opt-out for the optional `nrea.config.json` auto-discovery: guarantees
  built-in defaults in CI/trusted workflows; conflicts with explicit `--config` as a usage error
  (exit 2); docs/cli-reference + README trust-boundary guidance updated; config integration tests
  now 6 (4 unit + 6 integration).
- Security review round 17 (`docs/security-review-round17.md`) remediation: R17-1 link checker
  confines resolved targets to repo root, rejects UNC/network targets and resolution errors;
  R17-2 linear inline-code stripping/slug input cap (hostile 100k-char line ~0.001 s);
  R17-3 removed hardcoded commit-count claims from SUBMISSION/leaderboard (refer to
  `docs/evidence/COMMITS.md`), docs/testing fast-mode table mentions link check, docs/index links
  round 17.

### Added — protection cycle 18 (development branch)
- Automated local documentation link/anchor checker `scripts/check-docs-links.py` (stdlib-only):
  scans `README.md`, `CONTRIBUTING.md`, `SECURITY.md` and `docs/**/*.md`, checks relative file
  links and GitHub-style heading/HTML anchors, skips external URLs/code blocks/inline code, and
  exits 1 on broken links. Integrated into `scripts/verify-all.ps1` and `scripts/verify-all.sh`
  (mandatory step when Python is present); current tree checks 413 local links / 22 anchors with
  0 broken. `docs/index.md` now links security review rounds 11-16; `docs/testing.md` documents
  the new step.
- Security review round 16 (`docs/security-review-round16.md`) remediation: R16-1 doc/evidence
  drift fixed (`docs/unity-assetbundle-auditing.md` 0.8.0 measurement + punctuation; evidence
  regenerated on cycle 18 so commit/session counts reflect snapshot `58b6e80`).

### Added — protection cycle 17 (development branch)
- Bounded LZ4/LZ4HC blocks-info decompression in the experimental UnityFS adapter
  (`integrations/unity/scan-unityfs.mjs`): pure-JS LZ4 block decoder capped at the header-declared
  uncompressed size and `maxBlocksInfoBytes` (malformed streams -> partial/uninspected
  `blocks-info-decompression-failed`, never clean); LZMA/LZHAM remain partial; data blocks are
  never read, decompressed, decrypted or extracted. Unity 6 `unity_version: "5.x.x"` now falls
  back to numeric `unity_revision` for version-era archive-flag semantics (real `0x243` flags are
  modern padding + compression + directory = unencrypted). `NREA-UNITYFS-001` wording updated to
  unencrypted readable metadata; planner UnityFS mappings updated.
- Real Unity 6000.6.11f1 `BuildPipeline.BuildAssetBundles` validation upgraded: all 3 real
  bundles (uncompressed 643,024 B, default 67,477 B, LZ4 156,524 B) parsed completely via bounded
  LZ4HC blocks-info decompression (block counts 1/1/5, 2 nodes each: `BuildPlayer-Demo.sharedAssets`,
  `BuildPlayer-Demo`), 3 `NREA-UNITYFS-001` medium findings, exit 0 at `--fail-on high`; synthetic
  LZ4 placeholder fixtures remain partial with `blocks-info-decompression-failed`; adapter tests
  20 + fixture tests 7; docs/evidence updated.
- Security review round 15 (`docs/security-review-round15.md`) remediation: R15-1 config
  scope/validation alignment (config `profile` scoped to profile commands/plan, explicit
  `--config` validated globally, strict lowercase/non-null fields, `symlink_metadata`
  auto-discovery; 5 integration + 4 unit tests), R15-2 trust-boundary/CI guidance in
  cli-reference/README, R15-3 .NET whitespace path redaction + self-test cases, R15-4 staged
  evidence publication and dynamic rule/field assertions in both Unity real e2e scripts
  (IL2CPP/AssetBundle rerun exit 0 with clean hygiene).

### Added — protection cycle 16 (development branch)
- Optional project CLI config `nrea.config.json` or global `--config <PATH>`:
  `schema_version` (`1.0`), `profile` (`audit|standard|hardened`), `policy` (relative to the
  config file directory), and `fail_on`; explicit CLI flags always override config values.
  Auto-discovered from the current directory when present; validated fail-closed (regular
  UTF-8 file <= 64 KiB, unknown fields rejected, valid profile/severity, non-empty policy
  path); applies to `scan`, `plan`, `protect`, `harden`, `assets manifest`, `attest`,
  `verify`, `compare`, `benchmark`, `sbom`, and `ai scan`/`ai benchmark`/`ai compare`.
  Schema `schemas/config.schema.json`; 4 unit + 4 integration tests; documented in
  `docs/cli-reference.md`.
- Security review round 14 (`docs/security-review-round14.md`) remediation: R14-1 doc/raw
  numeric alignment (AssetBundle wall clock/hashes, offline demo 294 bytes/aggregate hash),
  R14-2 remaining leaderboard/index/benchmark-results/test-count doc drift fixed, R14-3
  AssetBundle real e2e dynamic status/notes + exit/header/finding assertions + async pipe drain +
  hygiene-failure cleanup, R14-4 parallel scan uses fallible scoped thread spawn with sequential
  fallback, R14-5 .NET issue-detail POSIX path redaction broadened + self-test (22 passed /
  1 skipped), R14-6 offline unlistable-dir test restore checks + simulated entry-error test
  (offline eval 11 tests).

### Added — protection cycle 15 (development branch)
- Bounded deterministic parallel per-file scanning in `nrea-scan` (`std::thread::scope` pool,
  default `min(available_parallelism, 8, files)`, max 8 workers, index-addressed deterministic
  result assembly, panic-safe workers, sequential path for 0/1-file trees; directory walking,
  hashing and external adapters stay sequential). Large-build benchmark refreshed on the 64 MiB
  synthetic tree: same-machine fresh pre-change vs post-change scan median 2,249.202 ->
  1,778.275 ms (-20.9%), protect 4,072.125 -> 3,520.289 ms (-13.6%), verify noise; sampled peak
  scan memory 9,908 -> 11,212 KiB; single-machine timings are noisy (see docs).
- Real Unity `6000.6.11f1` `BuildPipeline.BuildAssetBundles` validation of the UnityFS adapter
  (`scripts/unity-assetbundle-real-e2e.ps1`, `benchmarks/raw/unity-assetbundle-real/`,
  `docs/unity-assetbundle-auditing.md`): 3 real bundles (uncompressed 643,024 B, default
  67,477 B, LZ4 156,524 B) all declare format 8, flags `0x243` and LZ4HC-compressed blocks-info
  even with `UncompressedAssetBundle`; adapter reports header facts only, 0 complete / 3
  partial-uninspected, 3 `NREA-UNITYFS-002` info findings (exit 0), no block/node metadata
  parsed, no decompression/decryption/extraction.
- Security review round 13 (`docs/security-review-round13.md`) remediation: R13-1 .NET issue
  detail path redaction and self-test cleanup/restore checks (self-test 21 passed / 1 skipped),
  R13-2 offline demo raw/default metadata regenerated with `listing_errors`/`entry_errors`/
  `max_entries`, R13-3 per-entry stat errors tracked and unlistable-directory test added
  (offline eval 10 tests), R13-4 Unity real e2e scripts copy the package into temp, clear
  evidence, scope leftover checks and add UNC/email hygiene, R13-5 remaining release-state/doc
  drift fixed.

### Added — protection cycle 14 (development branch)
- Real Unity `6000.6.11f1` Windows IL2CPP Release build validation of the IL2CPP metadata
  adapter (`scripts/unity-il2cpp-real-e2e.ps1`, `benchmarks/raw/unity-il2cpp-real/`,
  `docs/unity-il2cpp-auditing.md`): the real 2,168,570-byte `global-metadata.dat` reports
  metadata version `108`, outside supported versions `27/29/31`, so the adapter fails closed
  with `NREA-IL2CPP-004` (high) and parses no real metadata counts/samples; layout inspection
  reports 2 high findings (`NREA-IL2CPP-004` and backup-folder/PDB/generated-source
  `NREA-IL2CPP-005`, 159 generated sources, 244 layout entries). Metadata-only, no
  disassembly/decryption/rewriting or player execution.
- Deterministic synthetic offline/tool-assisted evaluation demo
  (`benchmarks/tasks/offline-eval-demo-answers.json`, `benchmarks/raw/offline-eval-demo/`,
  `docs/tool-assisted-evaluation.md`): 1/3 tasks, 7/12 cases, failure classes `none=1`,
  `wrong_answer=1`, `parse_error=1`, provider `offline`, cost `$0.0`, MEASURED on synthetic
  precomputed answers (not an LLM/provider run, not proof of protection).
- Security review round 12 (`docs/security-review-round12.md`) remediation: .NET verifier
  fail-closed on unreadable directories with new unreadable-subdirectory self-test (21 passed /
  1 skipped), offline evaluator linked-root rejection and bounded `os.scandir` traversal with
  `listing_errors`, release-state docs corrected to 13/36/325 for v0.8.0 vs cycle-13 15/41/375,
  planner/offline-eval test counts and bounds table updated, large-build missing-`functional`
  assertion tightened.

## [0.8.0] — 2026-12-16 (released)

### Added — protection cycle 12
- CLI shell completions: `nrea completions <bash|zsh|fish|powershell>` generated from the clap
  command tree (5 integration tests, `docs/cli-reference.md`).
- Developer/CI packaging: multi-stage `Dockerfile` + `.dockerignore`, `.pre-commit-hooks.yaml`
  with read-only bash/PowerShell hook scripts, and optional SARIF emission/upload in the GitHub
  composite action (`sarif`, `sarif-output`); `docs/ci-integration.md` documents honest limits
  (Docker image and GitHub SARIF upload NOT TESTED locally).
- Judge/user docs: `docs/index.md`, `docs/FAQ.md`, evidence-linked `docs/leaderboard.md`, and
  complete draft submission write-up `docs/SUBMISSION.md`.
- AI Shield offline/tool-assisted evaluation mode: `scripts/evaluate-offline.py` evaluates
  precomputed reconstruction text/artifacts locally against existing tasks with the same
  scoring/failure-class logic and summarizer-compatible raw JSON (no network/LLM calls; 8 tests;
  `docs/tool-assisted-evaluation.md`).
- Large-build performance benchmark: `scripts/large-build-benchmark.ps1` generates a bounded
  synthetic release tree and measures scan/protect/verify wall-clock and sampled memory with raw
  evidence under `benchmarks/raw/large-build-benchmark/` and `docs/large-build-benchmark.md`;
  64 MiB/873-file synthetic tree medians: scan 2,714.582 ms, protect 4,859.616 ms, verify
  83.987 ms; sampled memory 10,712 / 11,872 / 7,088 KiB (synthetic, single-machine, noisy).

### Added — protection cycle 11
- Web Shield advisories: HTML link SRI (`NREA-WEB-017`), integrity-without-crossorigin
  (`NREA-WEB-018`), weak CSP meta (`NREA-WEB-019`), large-bundle size/obfuscation-cost reporting
  (`NREA-WEB-020`) and security-header guidance; 18 adapter tests and refreshed web e2e evidence.
- Android DEX Kotlin metadata marker advisory (`NREA-DEX-005`): bounded fixed-label marker
  detection in the existing string/type-table scan (no payload decoding); 16 DEX tests, fixture
  findings 18 -> 19, refreshed Android e2e evidence.
- Planner cycle-10 adapter integration: `Platform::Tauri`, `NREA-TAURI-*` and `NREA-IL2CPP-*`
  truthful advisory mappings/commands, secret-category handling, schema enum and docs; 21 unit +
  9 CLI tests.
- Regression benchmark suite expanded to 13 scenarios / 36 variants / 325 measured functional
  runs (35 measured variants + 1 NOT MEASURED) with Tauri v2 and Unity IL2CPP scenarios;
  partial `-Scenario` runs are non-destructive (`summary.partial.json` only).
- Security review round 10 (`docs/security-review-round10.md`) and remediation: R10-1 IL2CPP
  fixture text EOL pinned LF; R10-2 .NET verifier bounded reads/walk and symlink/reparse
  rejection; R10-3 planner Tauri/IL2CPP mappings/secret category; R10-4 Tauri config-count
  (`--max-configs` 64) and aggregate config-byte (`--max-total-config-bytes` 1 MiB) fail-closed
  caps; R10-5 IL2CPP string-table entry cap (`--max-strings` 100,000) with hostile all-NUL test;
  R10-6 stale test counts corrected in docs.

## [0.7.0] — 2026-12-16 (released)

### Added — protection cycle 10
- Tauri v2 release auditing (Experimental): bounded config/capabilities/frontend scanner
  (`NREA-TAURI-001..060`), 16 adapter + 6 fixture tests, insecure fixture 35 findings vs hardened
  0; `integrations/tauri/`, `docs/tauri-auditing.md`.
- Unity IL2CPP metadata auditing (Experimental): bounded `global-metadata.dat` parser versions
  27/29/31 (`NREA-IL2CPP-001..006`), 20 adapter + 5 fixture tests, clean 3 info vs exposed 5
  findings (1 high/1 medium/3 info), fail-closed corrupt/unsupported; `integrations/unity/scan-il2cpp.mjs`,
  `docs/unity-il2cpp-auditing.md`.
- Higher-budget Java reconstruction sweep at 32,768 tokens: 18/18 tasks and 84/84 cases passed,
  F3 6/6 (16k failures were budget-limited), total cost $0.23624984; `scripts/higher-budget-sweep.ps1`,
  `docs/higher-budget-sweep.md`.
- .NET app-side verifier canonicalization: canonical manifest bytes matching nrea/JS/Java/Python,
  strict parsing, demo 6 tests + self-test 15 tests, real nrea keygen/protect cross-checks; SDK
  verifier suite PASS (JS 18 passed/1 skipped on Windows file-symlink privilege, .NET demo 6,
  .NET self-test 15, Java 19, Python 16, cross-check 3/3).
- CI supply-chain hardening: all GitHub Actions pinned to full commit SHAs with tag comments,
  `persist-credentials: false` on checkouts, least-privilege permissions verified;
  `docs/supply-chain-hardening.md`.
- Security review round 9 remediation (R9-2..R9-7): planner `NREA-UNITYFS-001..005` mappings and
  tests; JS verifier manifest/signature/file/issue bounds, streaming hashing, symlink fail-closed
  handling and tests; corrected Java artifact disclosure; summarizer finite aggregate costs and
  strict JSON (`allow_nan=False`); `verify-all` native-audit/native-exports self-tests and docs;
  UnityFS bundle discovery candidate cap before sorting with bounded-discovery test.
- R9-1 release verification refresh: v0.6.0 release workflow 49877182599 succeeded and live assets
  were verified with `scripts/verify-release.ps1` (Windows smoke `nrea 0.6.0`; sizes/hashes in
  `docs/release-verification.md`); release-state docs updated to the live tag/CI/release records.

## [0.6.0] — 2026-12-16 (released)

### Added — protection cycle 9
- Unity AssetBundle (UnityFS) auditing (Experimental): bounded header/blocks-info metadata parser
  (`NREA-UNITYFS-001..005`), 17 adapter + 7 fixture tests, 6 synthetic bundles, 7 findings on
  fixture, fail-closed corrupt/unsupported; `integrations/unity/`, `docs/unity-assetbundle-auditing.md`.
- Java source vs `javap` functional reconstruction benchmark: 3 tasks/14 cases, 3 runs each,
  source 2/3 tasks (10/14 cases) and javap 2/3 tasks (10/14 cases), F3 budget-exhausted on both,
  total cost $0.17060089; `scripts/java-reconstruct-prep.py` (12 tests),
  `benchmarks/raw/java-reconstruction/`, `docs/java-reconstruction.md`.
- Planner cycle-8 integration: mappings for `NREA-EFUSE-*`, `NREA-DEX-*`, `NREA-IOSTORE-*`,
  `NREA-NATIVE-006/007`, `NREA-ARCHA-*`, `NREA-UNITYFS-*` and platform detection; 17 unit + 7 CLI
  tests; refreshed plan-demo evidence.
- Regression benchmark suite expanded to 11 scenarios/31 variants/275 functional runs (Electron
  fuses, Android DEX, Unreal IoStore, Asset Vault streaming/keyring/rotation, AI statistics);
  adapter evidence renamed to avoid core scan schema collisions; validate-schemas 110/0.
- App-side manifest verifier SDK expanded: Java (JDK 21 stdlib Ed25519, 19 tests) and Python
  (`cryptography` Ed25519, 16 tests) verifiers, JS verifier canonicalization fix (15 tests,
  reformatted manifests verify, canonical tampering fails), cross-language verifier test script
  and evidence; `docs/sdk-verifiers.md`.
- Security review round 8 remediation: verify-release API digest gate, Unreal clean-checkout
  fixture tracking/line-ending attrs, ELF `.dynsym` per-symbol scan bound, DEX cumulative
  budgets/duplicate offset guard, AI harness response shape guards/catch, release docs v0.5.0
  hashes, verify-all fixture/coverage additions, summarizer finite-number validation.

## [0.5.0] — 2026-12-16 (released)

### Added — protection cycle 8
- Electron fuse-state auditing: bounded `integrations/electron/scan-fuses.mjs` (`NREA-EFUSE-001..014`),
  12 tests + synthetic default-insecure/hardened binaries, 8 findings vs 0, `docs/electron-auditing.md`.
- Android DEX debug/source metadata auditing: bounded `integrations/android/scan-dex.mjs`
  (`NREA-DEX-001..004`), 15 tests, real synthetic DEX in APK fixture (5,830 bytes, 14 entries,
  2 DEX files, 18 findings), `docs/android-auditing.md`.
- Unreal IoStore metadata auditing: bounded `integrations/unreal/scan-iostore.mjs` (`.utoc`
  versions 1–11, `NREA-IOSTORE-001..003`), 19 adapter + 7 fixture tests, synthetic `.utoc`/`.ucas`
  fixture, 20 findings, `docs/unreal-auditing.md`.
- Asset Vault key IDs/keyring/rotation: `key_id` in key files and authenticated stream headers,
  `load_keyring` (64 keys), `nrea assets rotate` chunk-to-chunk without plaintext temp, 19 unit +
  14 CLI tests, streaming evidence in `benchmarks/raw/asset-demo/`, `docs/asset-protection.md`.
- Native export metadata auditing: PE export directory (`NREA-NATIVE-006`, Low) and ELF `.dynsym`
  defined exports (`NREA-NATIVE-007`, Low), 27 native unit + 12 integration tests, synthetic
  `fixtures/native-exports-demo/` (self-test 13/13), e2e evidence, `docs/native-auditing.md`.
- AI Shield statistical methods: exact Clopper-Pearson two-sided/one-sided CIs, task/case
  denominators, failure classes/costs, required-trials table, 13 summarizer + 27 harness tests,
  `docs/statistical-methods.md`.

## [0.4.0] — 2026-12-16 (released)

### Added — protection cycle 7
- Mach-O metadata auditing: bounded thin/fat 32/64-bit Mach-O parser with debug sections
  (`NREA-NATIVE-001`), symbol table (`NREA-NATIVE-005`), fail-closed bounds; 21 native unit tests,
  9 native_audit integration tests, synthetic fixtures (`fixtures/macho-audit-demo/`), e2e evidence
  and `docs/native-auditing.md` update.
- Policy protection planner (`nrea plan`): new `nrea-plan` crate, CLI command with JSON/Markdown
  output, platform detection, rule-to-action mapping, deterministic plan schema
  (`schemas/plan.schema.json`), 14 unit + 5 CLI tests, `docs/protection-planner.md`.
- Secure Architecture analyzer adapter (`integrations/architecture/scan-architecture.mjs`):
  multi-language client-side pricing/licensing/secret/gating heuristics and server-authority
  evidence; 13 adapter tests + 9 fixture checks, `docs/architecture-assessment.md`.
- Regression benchmark suite (`scripts/regression-benchmarks.ps1`): 6 scenarios/18 variants/170
  functional runs, peak memory + timing evidence, dashboard and `docs/regression-benchmarks.md`.
- Multi-model AI Shield research (`scripts/multi-model-research.ps1`, `docs/multi-model-research.md`):
  12 `auto` runs (35 completed task calls, reported cost $0.48150577); explicit model IDs returned
  HTTP 403 (key restricted to `auto`), so cross-model generalization is NOT MEASURED.
- Firecrawl deep research (`docs/research/firecrawl-deep-research.md`): verified 2026 LLM
  reverse-engineering papers (frontier LLM + decompiler MCP up to 91.7% functional reconstruction;
  virtualization 78.8%), competitor notes (Obfuz/BitMono/DexGuard/iXGuard/BLA), platform gaps
  (Electron fuses, Android DEX debug info, Unreal IoStore) and prioritized next steps.
- Security review round 7 (`docs/security-review-round7.md`) and fixes: verify-release refuses to
  execute binaries before checksum verification, native debug-size overflow fixed, linear scanners
  for Android/iOS/Web manifest/plist/HTML/comment parsing, defensive provider response parsing in
  AI harness, docs/QA coverage/BOM normalization.

### Added — protection cycle 6
- Native PE/ELF metadata auditing (Supported): built-in bounded parser for PE debug sections/CodeView
  PDB references (basename only)/COFF symbols and ELF `.debug*`/`.symtab`/`.gnu_debuglink`, fail-closed
  corrupt/unsupported; 15 unit + 5 integration tests; real MSVC/GCC fixtures baseline 5 native
  findings vs stripped 0; `docs/native-auditing.md`.
- iOS IPA auditing (Experimental): bounded ZIP + XML/binary plist + provisioning-profile parser,
  20 adapter + 6 fixture tests, 18 findings on synthetic 4,046-byte IPA; `integrations/ios/`,
  `fixtures/ios-demo/`, `docs/ios-auditing.md`.
- Web Shield bundle auditing (Experimental): source maps/`sourcesContent`/dev markers/shipped
  sources/redacted secrets/client-side pricing advisory, 15 adapter + 12 fixture tests, 21 findings
  on synthetic bundle; `integrations/web/`, `fixtures/web-demo/`, `docs/web-auditing.md`.
- Research literature review (`docs/research/software-protection-literature.md`, 63 verified sources)
  with 9 concrete engineering opportunities and honest 99%-challenge measurement methodology.
- QA and release verification tooling: `scripts/verify-all.ps1`/`verify-all.sh` (one-command gates),
  `scripts/verify-release.ps1`/`verify-release.sh` (download + SHA-256 + smoke-test published
  assets), `docs/testing.md`, `docs/release-verification.md`.
- Android APK auditing (Experimental): bounded ZIP + binary AXML manifest inspection, 20 adapter +
  6 fixture tests, 15 findings on synthetic fixture, fail-closed limits; `integrations/android/`,
  `fixtures/android-demo/`, `docs/android-auditing.md`.
- Python release auditing (Experimental): `.py`/`.pyc` inventory and bounded `.pyc` source-path
  inspection (redacted), 13 adapter tests, fixture self-test 10/10, 18 findings; `integrations/python/`,
  `fixtures/python-demo/`, `docs/python-auditing.md`.
- Chunked streaming AES-256-GCM asset encryption: 1 MiB chunks with per-chunk random nonce,
  authenticated header/stream-id/index/final AAD binding, O(chunk) memory, no whole-file 256 MiB cap;
  backward-compatible legacy envelope decrypt; tamper/truncate/reorder/splice/wrong-key fail closed;
  CLI `--json` output; 15 unit + 12 CLI tests; `docs/asset-protection.md`.
- AI Shield failure classification: `finish_reason`/`failure_class`/token usage/`failure_summary` in
  `scripts/run-ai-benchmark.py` (27 tests) and deterministic raw-run summarizer
  `scripts/summarize-ai-runs.py` (4 tests); methodology docs updated.

## [0.3.0] — 2026-12-16 (released)

### Added — protection cycle 5
- Unreal Engine release auditing (Experimental): directory + bounded `.pak` layouts 8A/8B/9/10/11,
  15 adapter + 5 fixture tests, fail-closed corrupt/encrypted/frozen/unknown; `integrations/unreal/`,
  `fixtures/unreal-demo/`, `scripts/unreal-e2e.ps1`, `docs/unreal-auditing.md`.
- Godot PCK auditing: built-in bounded parser format v1/v2 (`crates/nrea-scan/src/godot.rs`),
  5 integration + 42 nrea-scan unit tests, synthetic PCK v2 fixture self-test 15/15, fail-closed
  corrupt/oversized/duplicate; `fixtures/godot-demo/`, `docs/godot-auditing.md`.
- Server-isolation demo expanded to 28/28 tests: license `jti`/revocation, clock-skew/expiry,
  server-computed feature entitlements and per-license quota; `docs/server-isolation.md`.
- LLM reasoning-budget research: 7 Nexus Auto runs at 32768 tokens ($0.82763174) showing default
  obfuscation 10/12 vs strong2 0/12 strict (mostly case/format mismatches, not semantic block);
  `scripts/llm-budget-research.ps1`, `docs/llm-budget-research.md`.
- Honest competitor comparison: `docs/competitor-comparison.md` (42 external sources).
- Security review round 6 remediation (R6-1..R6-8): stale paid-LLM docs corrected, JAR read-error
  budget accounting, asset key `create_new` exclusive creation + schema tests, comma-joined linker
  flag sanitizer, e2e hygiene extensions, release workflow least-privilege + green-CI preflight
  gate, release-state docs.

## [0.2.0] — 2026-12-16 (released)

### Added — release round 5 / README branding
- README hero branding with supplied scorpion banner/emblem (`docs/assets/nrea-banner.webp`,
  `docs/assets/nrea-emblem.webp`), updated verified capability/benchmark/platform sections and
  honest reconstruction limitations (PR #1, merged into `main` for v0.2.0).
- Security review round 5 fixes: Electron e2e scrub guard + clean regenerated evidence, WASM docs
  aligned with 6 measured runs, JAR overflow budget exhaustion, asset schema `..` rejection,
  required key `schema_version`, flag-attached path sanitizer, Java/WASM e2e drive-path hygiene,
  `build-hardened.ps1` output-dir restriction.

### Added — executable protection (round 4)
- Java hardened build evidence (`javac -g:none`): JAR −12.0%, debug-attribute finding cleared,
  17/17 self-test + 10/10 benchmark both; `docs/java-hardening.md`.
- WebAssembly protection benchmark (AssemblyScript 0.28.21 + wabt 1.0.39 Apache-2.0):
  393-byte WASM + loader, 19/19 functional both, Nexus Auto WAT reconstruction 3/3,3/3,2/3 vs
  baseline 3/3 — honest limitation; `docs/wasm-protection.md`.
- Asset encryption at rest: AES-256-GCM (`aes-gcm` 0.11.1 Apache-2.0/MIT), `nrea assets
  keygen/encrypt/decrypt`, authenticated envelope + AAD, key permissions, tamper/wrong-key fail
  closed; docs/asset-protection.md.
- JAR scanner hardening: fail-closed corrupt/empty/oversized archives, compression-ratio cap,
  encrypted/duplicate entry handling, clippy fix, jar_security tests.
- Electron/server/dotnet-prep regression tests and fixes (ASAR hash-before-size fix, CRLF-normalized
  deterministic rebuild, stricter token claims).

### Added — executable protection (round 3)
- Java/JAR auditing (`crates/nrea-scan/src/jar.rs`, zip 9.5.1 MIT): shipped `.java` inside JARs,
  class debug attributes, dev configs/docs; `fixtures/java-demo`, `java_audit.rs`, `docs/java-auditing.md`.
- Electron/ASAR adapter (Experimental): `integrations/electron/scan-asar.mjs` (@electron/asar 4.3.4 MIT),
  `fixtures/electron-demo` real ASAR, 12 adapter tests + 5 fixture tests, `scripts/electron-e2e.ps1`, `docs/electron-auditing.md`.
- Signed asset distribution metadata: `crates/nrea-assets`, `nrea assets manifest/verify`, schema,
  11 unit + 10 CLI tests (incl. AES-256-GCM encryption at rest), `fixtures/asset-demo`, `docs/asset-protection.md`.
- Unity IL2CPP verification on Unity 6000.6.11f1 (6000.7.0f1 lacks module): real Release IL2CPP build,
  self-test 5/5 both, shipping size −29.54%, benchmark 5/5 both; `scripts/unity-il2cpp-e2e.ps1`,
  `docs/unity-il2cpp.md`.
- Larger JS reconstruction fixture + 3-run Nexus Auto benchmark (`fixtures/js-protect-demo-large`,
  `benchmarks/tasks/js-protect-demo-large.json`, `docs/js-large-benchmark.md`).
- Security review round 4 fixes (strip_root_prefix traversal, JS `__proto__` profile guard,
  Electron evidence/bounds, server-isolation strict media type/claims/limiter, asset CLI key order/
  stale signature/schema, dotnet prep scrubbing, IL2CPP evidence scrub, benchmark sanitizer).

### Added — executable protection (round 2)
- .NET deployment hardening evidence: single-file FDD, trimmed self-contained, Native AOT (verified
  with MSVC Build Tools): AOT 1.04 MB / 35 ms / 5.4 MB peak vs baseline 190 KB / 65 ms / 16.4 MB;
  all variants self-test 24/24; `scripts/dotnet-hardening-e2e.ps1`, `docs/dotnet-hardening.md`.
- .NET decompiler-assisted functional reconstruction benchmark via ILSpy CLI (MIT):
  `scripts/dotnet-reconstruct-prep.py`, `benchmarks/tasks/dotnet-demo-reconstruction.json`, 3 runs
  each: protected 2/2, obfuscated 2/2 (honest limitation); `docs/dotnet-reconstruction.md`.
- Stronger JS obfuscation profiles (`NREA_JS_OBFUSCATOR_PROFILE=strong1..4`): all 11/11 functional,
  verify OK; strong2 reconstruction 2/3, 3/3, 2/3; `docs/js-hardening-research.md`.
- Server-side isolation reference demo (Node stdlib server + thin client, Ed25519 license tokens,
  rate limiting, body limits; 28/28 tests after cycle-5 revocation/entitlement/quota expansion):
  `fixtures/server-isolation-demo/`, `docs/server-isolation.md`.
- Harden security regression tests (`crates/nrea-cli/tests/harden_security.rs`, 8 tests).
- Security review round 3 fixes: case-insensitive/`..` mapping-dir bypass; protect private archive
  permissions and failure cleanup; bounded pipe drainer on normal exit; version sanitization;
  bounded tasks read; write_atomic cleanup + private key mode; harden honors write_manifest=false and
  rejects excluded-dir targets; dry-run wording clarified.

### Added — executable protection
- New crate `nrea-harden` + CLI `nrea harden` with adapters: `js-terser` (Terser 5.51.4,
  BSD-2-Clause), `js-obfuscator` (javascript-obfuscator 5.12.0, BSD-2-Clause; debugProtection,
  selfDefending, deadCodeInjection disabled), `dotnet-obfuscar` (Obfuscar 3.0.2, MIT; private
  Mapping.txt archive; SuppressIldasm disabled). Explicit tool setup; missing tool fails; manifest +
  optional signature; dry-run; boundary checks; failure cleanup.
- Fixture `fixtures/js-protect-demo/` with functional test; harden benchmark script
  `scripts/run-harden-benchmarks.ps1`; metadata analyzer `scripts/analyze-dotnet-metadata.py`.
- Unity hardened build (`BuildWindows64Hardened`): ManagedStrippingLevel.High + stripEngineCode,
  verified on Unity 6000.7.0f1 Mono2x (IL2CPP module absent): player −25.0%, managed DLLs 118→54,
  self-test 5/5 both; `scripts/unity-hardened-e2e.ps1`, `docs/unity-hardening.md`.
- Native C fixture `fixtures/native-demo/` + `scripts/native-e2e.sh` + `docs/native-hardening.md`:
  gcc hardened flags, size −52.0%, symbols 37→0, debug sections 8→0, identical outputs.
- AI Shield `function_io` functional reconstruction tasks (`scripts/run-ai-benchmark.py`),
  `benchmarks/tasks/js-protect-demo.json`, 22 unit tests, 9 measured Nexus Auto runs.
  Honest finding: minification/obfuscation did not stop functional reconstruction of small synthetic
  JS functions (baseline/Terser 3/3; obfuscated 3/3, 3/3, 2/3).
- Docs: `docs/protection-audit.md`, `docs/protection-research.md`, `docs/ai-shield-reconstruction.md`,
  `docs/security-review-round2.md`.
- Security review round 2 fixes: verify truncated walk fail-closed; relative-path boundary bypass
  fixed; mapping/key/temp permissions & exclusive creation; tool path sanitization; bounded readers
  open-once; secret redaction full; entry cap; Unix permission preservation; harden cleanup; clippy.

### Added
- Peak-memory measurement in `nrea benchmark` functional runs (`sysinfo` 0.40.5, 5 ms sampling,
  labelled MEASURED; honest NOT MEASURED when no command/sampling unavailable).
- LLM benchmark results integrated into the HTML dashboard (`report --llm-dir`, `--llm-baseline`,
  `--llm-protected`) with per-task verdict/answer/error tables and cost/models.
- Three independent LLM benchmark runs per variant (Nexus Auto): baseline 22/22 every run;
  protected 19/22 every run (zero variance in pass counts), total reported cost $0.14214.
- Human benchmark harness (`scripts/human-benchmark.py`, offline facilitator guide, 11 tests,
  self-test mode, aggregation); no fabricated human results; status remains NOT MEASURED.
- Install scripts for Windows/Linux/macOS with SHA-256 verification (`scripts/install.ps1`,
  `scripts/install.sh`) and `docs/installation.md`; tested against real v0.1.0 release assets.
- CI dogfooding workflow (`.github/workflows/dogfood.yml`) running NREA on fixtures and uploading
  dashboards/JSON artifacts.
- Unity 6000.6.11f1 second-version verification (batchmode Windows Standalone player, separate
  evidence under `benchmarks/raw/unity-demo-6000.6/`); `scripts/unity-e2e.ps1` now supports
  `-EvidenceName` and `-CopyToTemp`.
- Public roadmap, code of conduct, security self-review record, issue templates, release workflow.
- Core robustness: iterative DP glob matcher (no exponential `**`), overflow-safe walk/compare math,
  cross-platform strict path validation (colon/backslash/trailing dot-space/reserved names),
  atomic-write collision resistance, bounded manifest/provenance/tasks/JSON reads, concurrent pipe
  draining in external tool runner, private temp dir for gitleaks reports, `..`-safe report paths,
  reject private archive inside source, reject custom metadata prefix (fixed metadata names).

### Fixed
- External tool runner could deadlock on >64 KiB stdout/stderr; now drains concurrently with 4 MiB cap.
- `protect --private-dir` inside source artifact is now refused before any write.
- Empty/oversized manifests now produce explicit `manifest_invalid` issues.
- Path traversal segments from untrusted gitleaks output are stripped to safe basenames.
- `compare` byte delta overflow hardened.
- Linux clippy `needless_bool` on `is_link_or_reparse`; CI green on Windows and Linux.

## [0.1.0] — 2026-12-16

### Added
- Rust workspace: `nrea-core`, `nrea-scan`, `nrea-integrity`, `nrea-protect`, `nrea-report`,
  `nrea-benchmark`, `nrea-cli`.
- CLI: `init`, `keygen`, `doctor`, `scan`, `protect` (dry-run/staging), `verify`, `attest`, `compare`,
  `benchmark`, `sbom`, `report`, and `ai scan|benchmark|compare|report`.
- Exposure scanner: source files, debug symbols, JSON source maps (with `sourcesContent` detection;
  XML/non-JSON `.map` runtime files not false-flagged), dev configs, internal docs, sensitive metadata,
  built-in secret patterns, asset inventory and classification, architecture advisory.
- Optional external adapters: bounded gitleaks secret scan (redacted, relative paths, temp report
  deleted), syft CycloneDX check when installed, honest UNKNOWN/SKIPPED when missing.
- Protection pipeline: profiles (audit/standard/hardened/custom), policy JSON schema with
  `ignore_globs`, bounded symlink/junction-safe traversal, staging boundary checks, private archive
  for symbols/maps/sensitive assets, deterministic action log, deterministic SHA-256 manifest,
  Ed25519 signing.
- Verification: manifest + file integrity (missing/modified/unexpected), signature verification with
  trusted public key (malformed key fails closed), clear tamper reports and exit codes.
- Provenance: `nrea attest` emits signed in-toto Statement v1 / SLSA-style provenance;
  `nrea verify --provenance` checks statement, manifest digest binding, signature and trusted key.
- Reporting: canonical JSON schemas, SARIF 2.1.0, polished self-contained escaped HTML dashboard with
  severity chart, sticky navigation, and client-side finding filters.
- AI Shield: deterministic baseline-vs-protected information-exposure benchmark, task suites, human
  task pack, and LLM harness with ground-truth verdict scoring. Real Nexus Auto run recorded:
  baseline 22/22 recovered, protected 19/22 classifications, 0/17 removed sensitive items recovered,
  5/5 residual runtime items recovered, $0.0555 reported cost; raw answers committed.
- Fixtures: synthetic generic release, JavaScript demo, .NET 10 console demo with real publish output
  and `--self-test`, and a real Unity 6000.7.0f1 project with batchmode Windows Standalone player build.
- Integrations: Unity UPM Editor package + build hook (verified on Unity 6000.7.0f1), .NET MSBuild
  targets + app-side verifier, JavaScript wrapper + Ed25519 verifier, GitHub composite action.
- Benchmark runner + raw evidence (`benchmarks/raw/`) and dashboards (`benchmarks/results/`), plus
  Windows and Linux clean-PATH end-to-end scripts.
- CI workflow, release workflow, issue templates, security tests, provenance tests, schema validation.
- Docs: threat model, competitive analysis, architecture, support matrix, benchmark methodology and
  results, provenance, external tools, build log, Nexus log, AI disclosure, launch drafts, demo video
  script, release gates, Linux verification record.

### Fixed
- `verify --public-key <malformed>` failed open; now fails closed with exit 1.
- `protect` no longer creates an empty output directory before refusing a truncated walk.
- Raw reports no longer include absolute tool/temp/command paths.
- Scanner no longer flags non-JSON `.map` runtime files (e.g. Mono `settings.map`).

### Known limitations
- Human reconstruction benchmark is NOT MEASURED (protocol ready).
- Peak memory is NOT MEASURED.
- macOS not verified; Unity GUI window not clicked interactively and other Unity versions untested.
- No binary rewriting/virtualization/packing; defensive boundaries exclude anti-debug/anti-VM.
- External tools other than gitleaks not installed here => UNKNOWN/SKIPPED.
- Provenance is local signed JSON, not a transparency-log service.
