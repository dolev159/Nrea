# Java build hardening — measured on a first-party fixture

This document records real, measured build-level hardening of the synthetic
Java fixture in `fixtures/java-demo/`, compared with the committed baseline
release. All numbers below are **MEASURED** on the recorded toolchain
(2026-12-16, UTC); wall-clock timings vary with machine load. Raw evidence is
under `benchmarks/raw/java-hardening/` and the rendered dashboard is
`benchmarks/results/java-hardening-dashboard.html`.

The fixture sources and the committed `fixtures/java-demo/release/app.jar`
were **not modified** (baseline JAR SHA-256 before and after:
`6b4c79d409b5fb3b86906e60c20072c34f1c99af4cd2c95ab2d8e03812a32802`). The
hardened release tree and JAR are built in a temporary directory outside the
repository.

## Toolchain

| Component | Value |
| --- | --- |
| JDK | Eclipse Temurin / OpenJDK 21.0.10 LTS (`java` / `javac` / `jar` 21.0.10) |
| NREA CLI | `nrea 0.2.0` |
| OS | Microsoft Windows 10.0.19045 |
| Date | 2026-12-16 (UTC) |

## Build commands and flags

### Baseline (committed `release/app.jar`)

Produced by the existing `fixtures/java-demo/build.ps1`:

```powershell
javac -g -encoding UTF-8 -d <classes> src\demo\Entitlements.java src\demo\Main.java src\demo\PricingEngine.java
jar cfm release\app.jar MANIFEST.MF -C <classes> .
```

`-g` intentionally emits `SourceFile`, `LineNumberTable`, and
`LocalVariableTable` debug attributes (NREA `NREA-JAR-002`).

### Hardened (`javac -g:none`)

Produced by `fixtures/java-demo/build-hardened.ps1`:

```powershell
javac -g:none -encoding UTF-8 -d <classes> src\demo\Entitlements.java src\demo\Main.java src\demo\PricingEngine.java
jar cfm <hardened>\app.jar MANIFEST.MF -C <stage> .
```

| Flag | Rationale |
| --- | --- |
| `-g:none` | Emits no debug information: no `SourceFile`, `LineNumberTable`, or `LocalVariableTable` attributes in the class constant pool. |
| `-encoding UTF-8` | Same source encoding as the baseline build. |
| `jar cfm` | Packages the compiled classes with the same manifest (`Manifest-Version: 1.0`, `Main-Class: demo.Main`, `Created-By: NREA Java Demo Fixture`). |

The hardened build isolates the JAR debug delta:

- The same three Java sources are compiled with `javac -g:none`.
- The three `.class` entries are replaced with the `-g:none` classes.
- The intentional non-class archive exposures (`source/demo/PricingEngine.java`,
  `config/application-dev.properties`, `docs/design-notes.md`) are carried
  over byte-for-byte from the baseline JAR, so archive entries other than the
  class files are identical (same 1,946 / 260 / 1,262 uncompressed bytes).
- The release tree layout is copied as-is (`release/src`, `release/config`,
  `release/docs`, `release/app.jar`); only `app.jar` is replaced. Non-runtime
  exposures are therefore identical in both trees so that the measured delta is
  only the JAR debug attributes. NREA `protect` handles the loose exposures
  separately.

## Measured results

| Metric | Baseline (`javac -g`) | Hardened (`javac -g:none`) |
| --- | ---: | ---: |
| `app.jar` bytes | 8,192 | 7,207 (−985 bytes, −12.02%) |
| Release tree bytes (4 files) | 11,750 | 10,765 |
| JAR entries / class entries | 13 / 3 | 13 / 3 |
| Self-test (`java -cp app.jar demo.Main --self-test`) | PASS 17/17 checks (exit 0) | PASS 17/17 checks (exit 0) |
| Benchmark runs passed | 10/10 | 10/10 |
| Benchmark median ms (min–max) | 186 (158–201) | 157 (141–182) |
| Peak memory (kB) | 40,000 | 39,976 |
| Raw scan findings | 9 (high 4, medium 3, low 2) | 8 (high 4, medium 2, low 2) |
| `NREA-JAR-002` (class debug attributes) | **present** — 3 of 3 classes (`SourceFile: 3`, `LineNumberTable: 3`, `LocalVariableTable: 3`) | **absent** — 0 findings |
| Protected scan findings | 4 (high 2, medium 2) | 3 (high 2, medium 1) |
| `nrea protect` copied / removed / archived | 1 / 3 / 0 | 1 / 3 / 0 |
| `nrea verify` | `ok: true` (1 expected / 1 verified) | `ok: true` (1 expected / 1 verified) |

The median timing difference (186 ms vs 157 ms) is JVM startup noise on a
single machine, not evidence that `-g:none` makes the code faster; peak memory
is effectively unchanged (the JVM dominates it). Both variants run the same
17-check functional self-test and pass 10/10 benchmark runs.

### Scan findings by rule (raw release tree)

| Rule | Baseline | Hardened |
| --- | ---: | ---: |
| `NREA-SRC-001` (loose `.java` source) | 1 | 1 |
| `NREA-CFG-001` (loose dev config) | 1 | 1 |
| `NREA-DOC-001` (loose internal docs) | 1 | 1 |
| `NREA-ARCH-001` (architecture advisory) | 1 | 1 |
| `NREA-JAR-001` (source inside JAR) | 1 | 1 |
| `NREA-JAR-002` (debug attributes in classes) | **1** | **0** |
| `NREA-JAR-003` (dev config inside JAR) | 1 | 1 |
| `NREA-JAR-004` (internal docs inside JAR) | 1 | 1 |
| `NREA-INT-001` (no integrity manifest) | 1 | 1 |
| **Total** | **9** | **8** |

### After `nrea protect` (staged protected copy)

`nrea protect` removes the loose `src/`, `config/dev.properties`, and
`docs/design-notes.md` from the staged output and writes `nrea-manifest.json`;
it copies `app.jar` unchanged and does not rewrite archives.

| Rule | Baseline protected | Hardened protected |
| --- | ---: | ---: |
| `NREA-JAR-001` | 1 | 1 |
| `NREA-JAR-002` | **1** | **0** |
| `NREA-JAR-003` | 1 | 1 |
| `NREA-JAR-004` | 1 | 1 |
| **Total** | **4** | **3** |

`nrea compare baseline hardened` reports: files 4 → 4, bytes 11,750 → 10,765
(delta −985), `changed_files: ["app.jar"]`, no added/removed files, findings
9 → 8 (1 resolved, 8 remaining). The policy gate exit code is 1 for both raw
and protected scans because the high-severity archive exposures intentionally
remain inside `app.jar`.

## Honest limits

- **`-g:none` removes debug attributes only.** The compiled `.class` files
  still contain class, method, and field names, string constants, and full
  bytecode logic; they remain inspectable with `javap` or a Java decompiler.
  Clearing `NREA-JAR-002` means the standard debug constant-pool markers are
  gone, not that the logic is hidden or protected from reconstruction.
- **This comparison keeps the intentional archive exposures** (packaged
  source, dev config, internal design notes) in both JARs to isolate the debug
  delta. `NREA-JAR-001`, `NREA-JAR-003`, and `NREA-JAR-004` therefore remain
  in the hardened output. A real release should also exclude those entries
  from the JAR/WAR build (package only compiled classes and production
  resources).
- **NREA does not rewrite JARs.** `nrea protect` only stages a copy, removes
  loose source/config/docs per policy, and writes an integrity manifest; the
  archive findings stay in the after-scan and the policy gate stays red while
  high archive findings remain. The manifest here is unsigned (integrity, not
  authenticity).
- **Consider ProGuard or R8** for shrinking and identifier
  renaming/obfuscation when code must ship to clients; keep mapping files in a
  private archive outside the release. That was not run or measured here, and
  it still is not absolute protection. Keep secrets and authoritative pricing
  or entitlement decisions server-side, and verify hardened builds with your
  own framework tests (reflection, serialization, resource names, and manifest
  entry points can break under shrinking/renaming).
- **Measurements are environment-specific.** Both trees were copied from the
  working checkout (loose files use CRLF sizes 2,001 / 266 / 1,291 bytes,
  while the committed baseline JAR's non-class entries are 1,946 / 260 / 1,262
  bytes and were carried over byte-for-byte). Timings and sampled peak working
  set (5 ms interval) vary with machine load and JVM warm-up; spikes shorter
  than the sampling interval may be missed.

## Evidence files

Under `benchmarks/raw/java-hardening/`:

- `measurements.json` — summary of both variants, comparison, and toolchain.
- `build-hardened.json` — hardened build flags, sources, JAR entries, self-test.
- `functional-{baseline,hardened}.txt` — `PASS 17/17 checks`.
- `jar-contents-{baseline,hardened}.txt` — archive entry lists.
- `benchmark-{baseline,hardened}.json` — 10-run timing and peak memory.
- `scan-{baseline,hardened}.json` — raw release scans.
- `protect-{baseline,hardened}.json`, `verify-{baseline,hardened}.json`,
  `scan-protected-{baseline,hardened}.json` — protection pipeline evidence.
- `compare-hardened.json` — baseline vs hardened comparison.

All raw JSON/text and the dashboard were scrubbed of personal/absolute paths
(no user-profile or repository paths). Dashboard:
`benchmarks/results/java-hardening-dashboard.html` (rendered with
`nrea report`, featuring the hardened variant).

## Reproduction

From the repository root (PowerShell 5.1+, JDK 21 on `PATH`, release
`target\release\nrea.exe` built):

```powershell
# Full end-to-end: temp baseline + hardened builds, self-tests,
# scan/protect/verify/compare/benchmark (10 runs), report, scrub, raw evidence
powershell -ExecutionPolicy Bypass -File scripts\java-hardening-e2e.ps1
```

Standalone hardened build (default output is git-ignored
`fixtures/java-demo/build/hardened`; use `-OutputDir` for a temp directory):

```powershell
cd fixtures\java-demo
powershell -ExecutionPolicy Bypass -File build-hardened.ps1
java -cp build\hardened\app.jar demo.Main --self-test
```

Manual checks on a hardened tree:

```powershell
target\release\nrea.exe scan fixtures\java-demo\build\hardened --json "$env:TEMP\scan-hardened.json"
target\release\nrea.exe protect fixtures\java-demo\build\hardened --output "$env:TEMP\hardened-protected" --json "$env:TEMP\protect-hardened.json"
target\release\nrea.exe verify "$env:TEMP\hardened-protected" --json "$env:TEMP\verify-hardened.json"
target\release\nrea.exe benchmark fixtures\java-demo\build\hardened `
  --command "java -cp fixtures\java-demo\build\hardened\app.jar demo.Main --self-test" `
  --runs 10 --json "$env:TEMP\benchmark-hardened.json"
```
