# Three-minute demonstration

Sample: original MIT app `examples/real-world/10-typescript-web-app` (Atlas Board).  
Binary: `nrea 1.3.1` built from this repository.  
Host: Linux x86_64, 2026-12-20.  
All excerpts below were captured from that run. Temporary signing keys stayed in a scratch directory and were not committed.

NREA does not make the client secret. This demo shows exposure detection, staged hygiene, signed integrity, and a working app after protection.

## 1. Release prep

```text
built /agent/repos/Nrea/examples/real-world/10-typescript-web-app/dist/release (real_compiled_build)
ATLAS_BOARD_PASS checksum=32
```

The leaky release still contained `src/app.ts`, `src/board.ts`, `js/app.js.map`, `js/board.js.map`, `config/dev.json`, and `docs/design-notes.md`.

## 2. NREA inspect

```text
scanned 10 files (4862 bytes) in 'release': 7 findings (critical 0, high 3, medium 3, low 1, info 0)
policy gate: 3 finding(s) at or above 'high'
```

Scan exit code: `1`. Completeness: `true`.

## 3. Genuine exposure findings

```text
high     NREA-CFG-001   config/dev.json  Development configuration shipped in release artifact
high     NREA-SRC-001   src/app.ts  Source code file shipped in release artifact
high     NREA-SRC-001   src/board.ts  Source code file shipped in release artifact
medium   NREA-DOC-001   docs/design-notes.md  Internal design or developer notes shipped in release artifact
medium   NREA-MAP-001   js/app.js.map  Source map shipped in release artifact
medium   NREA-MAP-001   js/board.js.map  Source map shipped in release artifact
low      NREA-INT-001   .  No NREA integrity manifest found in release root
```

## 4. Remediation plan

```text
plan 7b0072af985c: 'release' (platform web, policy standard): risk high, 7 findings, 11 actions (P0 3, P1 5, P2 3, P3 0; automated 9)
```

Excerpt from the Markdown plan:

```text
- Planner: `nrea-plan 1.3.1` (advisory only; nothing is executed or modified)
Findings: 7 (critical 0, high 3, medium 3, low 1, info 0)
Actions: 11 (P0 3, P1 5, P2 3, P3 0; automated by NREA: 9)
P0 — remove — Remove development configuration from the release
  Targets: `config/dev.json`
P0 — remove — Remove shipped source files from the release
  Targets: `src/app.ts`
```

## 5. Hygiene improvements applied

```text
virtualized 1 logic file(s) into signed bytecode modules
  logic/lane.nrea -> logic/lane.nrea.nreavm
native hardening: stripped debug/symbol metadata where safe and wrote a signed integrity manifest (not native lifting)
protected 'release' -> 'protected': copied 4 files (1705 bytes), removed 4, archived 2, manifest written: true, signed: true
findings: 7 -> 0 (critical 0, high 0, medium 0, low 0, info 0)
scanned 10 files (274561 bytes) in 'protected': 0 findings (critical 0, high 0, medium 0, low 0, info 0)
compare 'release' vs 'protected': files 10 -> 4, bytes 4862 -> 268293 (delta 263431), findings 7 -> 0 (resolved 6, remaining 0)
```

The protected tree is larger because it includes the signed VM runtime module. Finding count, not byte size, is the exposure measure.

## 6. Verified release

```text
verify 'protected': OK (expected 4, verified 4, missing 0, modified 0, unexpected 0, signature: valid, trusted)
native integrity: OK (0 artifact(s); stripping + signed seal, not native lifting)
```

One-byte tamper of `js/app.js`:

```text
verify 'tamper': FAILED (expected 4, verified 3, missing 0, modified 1, unexpected 0, signature: valid, trusted)
  [modified] js/app.js: expected sha256 8322b41b11f4e19f74fb85150972eb4c472cb6ebc3980124e77d7c1f4891003b (893 bytes), found 36e539c56910841a84c9d2c6c5d928332c944551fae93c943457bd794c7913aa (893 bytes)
```

Tamper exit code: `1`.

## 7. App still works

```text
ATLAS_BOARD_PASS checksum=32
```

## 8. HTML dashboard explains measured improvement

Before report excerpt, generated locally with no CDN:

```text
NREA exposure report — release generated 2026-12-20T01:49:05Z nrea 1.3.1 profile standard
Executive summary Artifact summary for this local scan. Counts come from the scan report; NREA does not invent a protection percentage.
Artifact release Files scanned 10 Bytes scanned 4862 Findings 7 Completeness complete
Findings by severity Critical 0 High 3 Medium 3 Low 1 Info 0
Findings by category config-exposure 1 documentation-exposure 1 integrity-missing 1 source-exposure 2 source-map-exposure 2
NREA does not invent a universal security score.
```

After report excerpt:

```text
NREA exposure report — protected generated 2026-12-20T01:49:05Z nrea 1.3.1 profile standard
Artifact protected Files scanned 10 Bytes scanned 274561 Findings 0 Completeness complete
Findings by category No finding categories in this scan.
```

The HTML file includes Summary, Inventory, Severity, Findings, Remediation, Export JSON, Export CSV, theme toggle, and file search. Footer: no telemetry, no cloud upload.

## 9. CI prevents regressions

A leaky Atlas Board tree fails the high gate. The protected tree passes:

```text
scanned 10 files (4862 bytes) in 'release': 7 findings (critical 0, high 3, medium 3, low 1, info 0)
policy gate: 3 finding(s) at or above 'high'
# exit 1

scanned 10 files (274561 bytes) in 'protected': 0 findings (critical 0, high 0, medium 0, low 0, info 0)
# exit 0
```

Consumers can call the reusable workflow, which never requests publishing credentials:

```text
uses: dolev159/Nrea/.github/workflows/nrea-reusable-scan.yml@main
  path: dist/release
  fail-on: high
  profile: standard
```

Repository CI also runs `cargo fmt`, Clippy `-D warnings`, `cargo test --workspace --locked`, and `scripts/check-version-consistency.py`.

Reproduce:

```bash
cargo build --release -p nrea-cli
bash examples/real-world/10-typescript-web-app/build.sh
bash examples/real-world/10-typescript-web-app/smoke.sh examples/real-world/10-typescript-web-app/dist/release
./target/release/nrea --no-config scan examples/real-world/10-typescript-web-app/dist/release
```
