# Three-minute demonstration

Sample: original MIT app `examples/real-world/10-typescript-web-app` (Atlas Board).  
Binary: `nrea 2.1.0` built from this repository.  
Host: Linux x86_64, 2026-12-20.  
All excerpts below were captured from that run. Temporary signing keys stayed in a scratch directory and were not committed.

NREA does not make the client secret. This demo shows exposure detection, staged hygiene, signed integrity, and a working app after protection.

## 1. Release prep

```bash
bash examples/real-world/10-typescript-web-app/build.sh
bash examples/real-world/10-typescript-web-app/smoke.sh examples/real-world/10-typescript-web-app/dist/release
```

```text
built /agent/repos/Nrea/examples/real-world/10-typescript-web-app/dist/release (real_compiled_build)
ATLAS_BOARD_PASS checksum=32
```

The leaky release still contained `src/app.ts`, `src/board.ts`, readable `js/app.js`, readable `js/board.js`, `js/app.js.map`, `js/board.js.map`, `config/dev.json`, and `docs/design-notes.md`.

## 2. NREA inspect

```bash
./target/release/nrea --no-config scan examples/real-world/10-typescript-web-app/dist/release --json /tmp/atlas-before.json --html /tmp/atlas-before.html --fail-on high
```

```text
scanned 10 files (4862 bytes) in 'release': 9 findings (critical 0, high 5, medium 3, low 1, info 0)
policy gate: 5 finding(s) at or above 'high'
```

Scan exit code: `1`. Completeness: `true`.

## 3. Genuine exposure findings

```text
high     NREA-CFG-001   config/dev.json  Development configuration shipped in release artifact
high     NREA-SRC-001   js/app.js  Source code file shipped in release artifact
high     NREA-SRC-001   js/board.js  Source code file shipped in release artifact
high     NREA-SRC-001   src/app.ts  Source code file shipped in release artifact
high     NREA-SRC-001   src/board.ts  Source code file shipped in release artifact
medium   NREA-DOC-001   docs/design-notes.md  Internal design or developer notes shipped in release artifact
medium   NREA-MAP-001   js/app.js.map  Source map shipped in release artifact
medium   NREA-MAP-001   js/board.js.map  Source map shipped in release artifact
low      NREA-INT-001   .  No NREA integrity manifest found in release root
```

## 4. Remediation plan

```bash
./target/release/nrea --no-config plan /tmp/atlas-before.json --markdown /tmp/atlas-plan.md --json /tmp/atlas-plan.json
```

```text
plan 7360f35128ce: 'release' (platform web, policy standard): risk high, 9 findings, 13 actions (P0 5, P1 5, P2 3, P3 0; automated 11)
```

Excerpt from the Markdown plan:

```text
- Planner: `nrea-plan 2.1.0` (advisory only; nothing is executed or modified)
Findings: 9 (critical 0, high 5, medium 3, low 1, info 0)
Actions: 13 (P0 5, P1 5, P2 3, P3 0; automated by NREA: 11)
P0 — remove — Remove development configuration from the release
  Targets: `config/dev.json`
P0 — remove — Remove shipped source files from the release
  Targets: `src/app.ts`
```

The planner also lists `js/app.js` and `js/board.js`. Protect keeps those runtime entry points so the app can still run; they remain scan findings after staging.

## 5. Hygiene improvements applied

```bash
./target/release/nrea --no-config keygen --out /tmp/atlas-private.json --public-out /tmp/atlas-public.json
./target/release/nrea --no-config protect examples/real-world/10-typescript-web-app/dist/release --output /tmp/atlas-protected --vm --sign-key /tmp/atlas-private.json
./target/release/nrea --no-config scan /tmp/atlas-protected --html /tmp/atlas-after.html
./target/release/nrea --no-config compare examples/real-world/10-typescript-web-app/dist/release /tmp/atlas-protected
```

```text
virtualized 1 logic file(s) into signed bytecode modules
  logic/lane.nrea -> logic/lane.nrea.nreavm
native hardening: stripped debug/symbol metadata where safe and wrote a signed integrity manifest (not native lifting)
protected 'release' -> 'atlas-protected': copied 4 files (1705 bytes), removed 4, archived 2, manifest written: true, signed: true
findings: 9 -> 2 (critical 0, high 2, medium 0, low 0, info 0)
policy gate: 2 finding(s) at or above 'high' remain in staged output
scanned 10 files (274829 bytes) in 'atlas-protected': 2 findings (critical 0, high 2, medium 0, low 0, info 0)
compare 'release' vs 'atlas-protected': files 10 -> 4, bytes 4862 -> 268297 (delta 263435), findings 9 -> 2 (resolved 6, remaining 2)
```

The remaining findings are `NREA-SRC-001` on readable `js/app.js` and `js/board.js`. Protect does not auto-remove shipped JavaScript runtime entry points. The protected tree is larger because it includes the signed VM runtime module. Finding count, not byte size, is the exposure measure.

## 6. Verified release

```bash
./target/release/nrea --no-config verify /tmp/atlas-protected --public-key /tmp/atlas-public.json --require-signature
```

```text
verify 'atlas-protected': OK (expected 4, verified 4, missing 0, modified 0, unexpected 0, signature: valid, trusted)
native integrity: OK (0 artifact(s); stripping + signed seal, not native lifting)
```

One-byte tamper of `js/app.js`:

```text
verify 'tamper': FAILED (expected 4, verified 3, missing 0, modified 1, unexpected 0, signature: valid, trusted)
  [modified] js/app.js: expected sha256 8322b41b11f4e19f74fb85150972eb4c472cb6ebc3980124e77d7c1f4891003b (893 bytes), found 36e539c56910841a84c9d2c6c5d928332c944551fae93c943457bd794c7913aa (893 bytes)
```

Tamper exit code: `1`.

## 7. App still works

```bash
bash examples/real-world/10-typescript-web-app/smoke.sh /tmp/atlas-protected
```

```text
ATLAS_BOARD_PASS checksum=32
```

## 8. HTML dashboard explains measured improvement

The self-contained HTML report is generated locally with no CDN. Open `/tmp/atlas-before.html` in a browser. Preview: [`docs/assets/dashboard-preview.png`](../assets/dashboard-preview.png).

Before report, MEASURED:

```text
NREA exposure report — release
generated 2026-12-20T13:33:54Z  nrea 2.1.0  profile standard  target release
Verdict: HIGH RISK
Executive summary: Artifact release · Files scanned 10 · Findings 9 · Completeness complete
Findings by severity: Critical 0 · High 5 · Medium 3 · Low 1 · Info 0
Findings by category: config-exposure 1 · documentation-exposure 1 · integrity-missing 1 · source-exposure 4 · source-map-exposure 2
```

After report:

```text
Verdict: HIGH RISK
Findings 2 · Completeness complete
Remaining findings: NREA-SRC-001 on js/app.js and js/board.js
```

The HTML file includes a verdict badge, KPI cards, severity donut and stacked bar, search, severity and category filters, sort, collapsible finding cards with remediation, export JSON/CSV, and a theme toggle. Footer: no telemetry, no cloud upload.

## 9. CI prevents regressions

A leaky Atlas Board tree fails the high gate. After this scanner change, the protected tree also fails `--fail-on high` because readable runtime JavaScript remains:

```text
scanned 10 files (4862 bytes) in 'release': 9 findings (critical 0, high 5, medium 3, low 1, info 0)
policy gate: 5 finding(s) at or above 'high'
# exit 1

scanned 10 files (274829 bytes) in 'atlas-protected': 2 findings (critical 0, high 2, medium 0, low 0, info 0)
policy gate: 2 finding(s) at or above 'high'
# exit 1
```

Consumers can call the reusable workflow, which never requests publishing credentials:

```text
uses: dolev159/Nrea/.github/workflows/nrea-reusable-scan.yml@main
  path: dist/release
  fail-on: high
  profile: standard
```

A high gate on a web release that must ship readable JavaScript will fail until those files are minified, hardened, or otherwise brought under policy. Repository CI also runs `cargo fmt`, Clippy `-D warnings`, `cargo test --workspace --locked`, and `scripts/check-version-consistency.py`.

Reproduce:

```bash
cargo build --release -p nrea-cli
bash examples/real-world/10-typescript-web-app/build.sh
bash examples/real-world/10-typescript-web-app/smoke.sh examples/real-world/10-typescript-web-app/dist/release
./target/release/nrea --no-config scan examples/real-world/10-typescript-web-app/dist/release
```
