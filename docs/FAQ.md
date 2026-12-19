# NREA FAQ

Practical answers grounded in the repository's existing documentation and committed evidence. Status
labels follow the [capability and platform support matrix](support-matrix.md). For navigation, see the
[documentation index](index.md).

## What NREA is and does

### What is NREA?

NREA is open-source Anti-Reverse-Engineering & AI-Reconstruction Resistance for games, apps, and
software. It is a local-first, MIT-licensed Rust CLI that scans release artifacts, stages cleaner
copies without modifying originals, hardens selected code, virtualizes documented logic into a
custom bytecode VM, verifies integrity and provenance, and measures reconstruction exposure with a
deterministic oracle. See the [README](../README.md) and [architecture](architecture.md).

### What does NREA do?

- **Release exposure scanning:** finds shipped source, JSON source maps, debug symbols, development
  configs, internal docs, metadata, built-in secret patterns, sensitive asset inventory, and
  architecture advisories; optional external tools are detected only when present. See the
  [support matrix](support-matrix.md) and [external tools](external-tools.md).
- **Reversible staged protection:** `nrea protect` plans actions with `--dry-run`, copies runtime
  files into a new output directory, archives selected artifacts to a private directory outside the
  public output, removes prohibited files from the staged copy, writes an action log, and creates a
  deterministic SHA-256 manifest. See [architecture](architecture.md) and the
  [support matrix](support-matrix.md).
- **Integrity, signatures, and provenance:** verifies file hashes, detects missing/modified/unexpected
  files, supports Ed25519 manifest signatures and trusted public keys, and emits/verifies local signed
  in-toto/SLSA-style provenance. See [provenance](provenance.md).
- **Reports:** JSON, SARIF 2.1.0, and self-contained HTML reports with escaped dynamic content. See
  the [support matrix](support-matrix.md) and [architecture](architecture.md).
- **AI Shield measurement:** deterministic exposure oracle, opt-in LLM exposure harness, functional
  reconstruction (`function_io`) benchmark, and a human benchmark harness. See
  [benchmark methodology](benchmark-methodology.md) and [AI Shield reconstruction](ai-shield-reconstruction.md).
- **Optional hardening and build guidance:** JavaScript Terser/javascript-obfuscator and .NET
  Obfuscar adapters, plus documented Unity Mono/IL2CPP, .NET single-file/trimmed/Native AOT, Java
  `-g:none`, and native GCC hardening evidence. See the [support matrix](support-matrix.md) and the
  [README](../README.md).
- **App-side verifiers:** JavaScript, .NET, Java, and Python verifiers check the same canonical
  manifest format as `nrea verify`. See the [verifier SDK documentation](sdk-verifiers.md).

### What does NREA not do?

- It does **not** guarantee protection against decompilation, reverse engineering, or AI
  reconstruction, and it does **not** rewrite or virtualize arbitrary native binaries. Selected
  `.nrea`, marked JavaScript, and documented WASM i32/i64 logic can be virtualized with
  `nrea protect --vm`. Native binaries are stripped and sealed, not lifted. See the
  [README](../README.md), [VM docs](vm.md), and [benchmark results](benchmark-results.md).
- It does **not** hide secrets on an untrusted client; client-side protection is tamper evidence, not
  an unbypassable trust boundary. See [server isolation](server-isolation.md) and the
  [security review](security-review.md).
- It does **not** implement malware concealment, antivirus/EDR evasion, anti-VM/sandbox
  detection, analyzer interference/exhaustion, hidden prompt injection, deceptive embedded
  instructions, credential theft, DRM/access-control bypass, exploit/cheat development, or
  kernel/rootkit components. `nrea-vm` can fail closed on debugger presence and integrity
  mismatch. See the [support matrix](support-matrix.md), [architecture](architecture.md),
  [VM docs](vm.md), and [contributing guide](../CONTRIBUTING.md).
- Its own measurements show that minification and obfuscation did not prevent functional
  reconstruction of small synthetic logic by a strong reasoning model; authoritative business logic
  and secrets belong server-side. See [benchmark results](benchmark-results.md) and
  [server isolation](server-isolation.md).

## Install and verify

### How do I install NREA?

Prebuilt x86_64 binaries are published for Windows, Linux, and macOS. The current release is
`v1.0.0`; Windows and Linux (WSL2 Ubuntu 24.04) workflows are verified. macOS arm64 source builds pass
the full `cargo test --workspace` suite and CLI smoke in CI, and the release workflow now cross-builds
and architecture-asserts the x86_64 artifact; the published macOS x86_64 binaries (v0.9.0 and v1.0.0) have not been
executed on an Intel Mac and its historical Mach-O architecture was not re-inspected offline. Prebuilt
`arm64`/`aarch64` assets are not published; build from source instead. See [installing NREA](installation.md),
[release verification](release-verification.md), and the [support matrix](support-matrix.md).

Installers verify the release SHA-256 before installing and do not edit `PATH` automatically:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

```sh
sh scripts/install.sh
```

See [installing NREA](installation.md) for options, manual checksum commands, and troubleshooting.

### Can I build from source?

Yes. NREA requires Rust 1.80+ (tested with Rust 1.100) and Cargo; no other runtime is needed to run
the CLI. Build with `cargo build --release -p nrea-cli`. See
[installing NREA](installation.md).

### How do I verify a published release?

Use `scripts/verify-release.ps1` on Windows or `scripts/verify-release.sh` on Linux/macOS/WSL. The
scripts check release metadata, the expected six assets, downloaded sizes, `.sha256` format, SHA-256
integrity, and run smoke checks where the host can execute the matching binary. The macOS binary is
not executed by these scripts; checksums verify integrity and transport, not publisher identity.
See `docs/macos-verification.md` for the CI arm64 full-test/smoke evidence and x86_64 cross-build
architecture assertion. See
[release verification](release-verification.md).

### Does NREA need external tools or runtimes?

The core CLI is a single binary with no external runtime dependencies; optional integrations are
detected only if present on `PATH`, and missing tools are reported `UNKNOWN` or `SKIPPED`, never as
clean. `nrea harden` is the exception: its JavaScript and .NET adapters require the corresponding
optional tool (Terser/javascript-obfuscator or Obfuscar.GlobalTool), and missing tools fail explicitly.
See [installing NREA](installation.md), [external tools](external-tools.md), and the
[README](../README.md).

## Scan, protect, and verify

### What is the basic workflow?

```sh
nrea doctor
nrea scan ./release --profile standard --html exposure.html --sarif exposure.sarif
nrea protect ./release --output ./protected --dry-run
nrea protect ./release --output ./protected --profile standard
nrea verify ./protected
nrea compare ./release ./protected --json comparison.json
nrea ai scan ./protected --json ai-exposure.json
```

`protect` writes a new staged copy and does not edit `./release`; start with `--dry-run` and inspect
the proposed actions. See the [README](../README.md), [release candidate workflow](release-candidate.md),
and [architecture](architecture.md).

### How do I adopt NREA on an existing release with many known findings?

Save a baseline report once, then gate only on new findings:

```sh
nrea scan ./release --json baseline.json
nrea scan ./release --baseline baseline.json --json current.json
nrea ai scan ./release --baseline baseline.json --json ai-current.json
```

Findings are matched by stable id; summaries and finding-count capability details are updated to
the remaining findings, and the JSON/SARIF/HTML outputs contain only new findings. The same
`--baseline` option is available in the GitHub Action and pre-commit scripts for `nrea scan`.
Baselines are trusted input that can hide known findings (and a changed value that still triggers
the same rule in the same file stays suppressed until the baseline is refreshed), so keep them on
a trusted branch and refresh them after review. See the
[CLI reference](cli-reference.md#incremental-scan-baselines-nrea-scan---baseline) and
[CI integrations](ci-integration.md).

### What exit codes should I expect?

Exit code `0` means success, `1` means a policy or verification gate failed, and `2` means a usage or
I/O error. A scan that exits `1` because findings meet `fail_on` is an expected result, not a crash.
See [installing NREA](installation.md) and the [release candidate workflow](release-candidate.md).

### How do I sign a manifest and verify provenance?

Generate a keypair, protect with `--sign-key`, create a provenance attestation, and verify with the
trusted public key:

```sh
nrea keygen --out signing-key.json --public-out public-key.json
nrea protect ./release --output ./prepared --sign-key signing-key.json
nrea attest ./prepared --sign-key signing-key.json --json provenance-copy.json
nrea verify ./prepared --provenance --public-key public-key.json \
  --provenance-json provenance-verification.json
```

A signature against an embedded key alone is tamper evidence, not authenticity; pass a trusted public
key to establish trust. See [provenance](provenance.md) and the
[release candidate workflow](release-candidate.md).

### Can my application verify the release manifest itself?

Yes. The JavaScript, .NET, Java, and Python verifiers check the canonical manifest bytes and file
integrity like `nrea verify`. The .NET verifier requires an application-supplied Ed25519 callback for
signature authenticity because .NET 10 has no built-in Ed25519 public API; it does not fake
verification. See the [verifier SDK documentation](sdk-verifiers.md) and the
[support matrix](support-matrix.md).

### How does `nrea harden` differ from `nrea protect`?

`protect` removes or archives non-runtime exposure and adds a manifest; `nrea harden` is a separate
explicit command that transforms runtime code in a staged copy using external tools. The source
artifact is never modified, and an obfuscated output is not proof of stronger binary protection.
See the [README](../README.md) and [benchmark results](benchmark-results.md).

## AI Shield benchmark honesty

### What does AI Shield actually measure?

AI Shield combines a deterministic information-exposure oracle, an opt-in LLM harness, `function_io`
functional-reconstruction tasks, and a human evaluation harness. The deterministic oracle measures
information availability, not LLM or human success; its JSON sets `model_runs: "NOT MEASURED"` while
LLM results are recorded separately. See [benchmark methodology](benchmark-methodology.md) and
[AI Shield reconstruction](ai-shield-reconstruction.md).

### What did the LLM exposure benchmark measure?

The recorded run used Fireworks Nexus Auto (`model: auto`), temperature 0, `max_tokens=4096`, explicit
`--confirm-spend`, and first-party synthetic fixtures only, with 3 independent runs per variant:

- Baseline artifacts: **22/22** requested items recovered with evidence in every run.
- Protected artifacts: **19/22** in every run. The oracle left **5/22** residual runtime items; the
  model recovered **5/5** residual items and **0/17** removed sensitive items. Correct absent
  classifications were **14/17**.
- Three protected-task failures per run are reported: a generic T6 false `PRESENT` hallucination, a
  JavaScript T4 false `PRESENT` citing a leftover source-map comment, and a .NET T4 empty response
  after exhausting the 4096-token reasoning budget.
- Total reported cost across 3 runs: **$0.14214**.

See [benchmark results](benchmark-results.md) and [benchmark methodology](benchmark-methodology.md).

### Did obfuscation stop functional reconstruction?

No. In the measured `function_io` runs, minification and obfuscation did not prevent a strong reasoning
model from reconstructing small synthetic functions:

- Small JavaScript fixture: baseline, Terser, and default obfuscator reconstructed all 12 cases in
  8/9 runs; the one failure was reasoning-budget exhaustion. The stronger `strong2` profile scored
  2/3, 3/3, 2/3 task passes across runs.
- .NET decompiler-assisted reconstruction: both protected and Obfuscar-obfuscated decompiled output
  scored 2/2 tasks in every run.
- Larger JavaScript fixture at 16,384 tokens: default obfuscation scored 1/4 in all three runs and
  `strong2` scored 0/4 in all three runs, but failures were dominated by reasoning-budget exhaustion
  and timeouts. At 32,768 tokens, default obfuscation rose to 10/12 task passes and `strong2` stayed
  0/12 strictly, with 5/12 budget-exhausted and 6 of 7 completed wrong-answer tasks numerically and
  structurally correct but using lowercase currency codes or `same` instead of `none`.
- Java source vs `javap` at 32,768 tokens: 18/18 tasks and 84/84 cases passed; at 16,384 tokens the
  earlier failures were budget-limited. WebAssembly WAT reconstruction scored 3/3, 3/3, 2/3.

These results measure increased analysis cost under fixed budgets, not semantic impossibility or a
protection guarantee. See [benchmark results](benchmark-results.md),
[LLM reasoning-budget research](llm-budget-research.md), [higher-budget Java sweep](higher-budget-sweep.md),
and [WebAssembly protection](wasm-protection.md).

### How should I read pass rates and confidence intervals?

Failure classes separate infrastructure or budget limits from semantic resistance:
`budget_exhausted`, `timeout`, and `provider_error` are not evidence of semantic resistance, and
`parse_error` may reflect formatting. Small samples do not prove protection: a `0/12` result has a
one-sided 95% upper bound of `0.220922`; reaching a 5% or 1% zero-success upper bound at 95% confidence
requires 59 or 299 independent trials. The benchmarks use one model route, small synthetic fixtures,
and few repeats; cross-model generalization and 65,536-token runs are **NOT MEASURED**. See
[statistical methods](statistical-methods.md), [benchmark methodology](benchmark-methodology.md),
[multi-model research](multi-model-research.md), and [LLM reasoning-budget research](llm-budget-research.md).

### Does running the normal verification harness spend money on LLMs?

No. The verification harness makes no paid API calls and does not run the optional LLM harness; paid
runs require explicit `--confirm-spend` and an API key environment variable, and only first-party
synthetic fixtures are sent. See [testing and verification](testing.md) and
[benchmark methodology](benchmark-methodology.md).

## Supported and experimental platforms

### How are support statuses defined?

**Supported** means implemented with acceptance evidence; **Experimental** means implemented but not
verified on the real target or with known gaps; **Planned** means design only; **Unsupported** means
explicitly out of scope or not implemented. See the [support matrix](support-matrix.md).

### Which platforms are supported, experimental, or planned?

- **Supported (with documented scope):** generic release directories on Windows and Linux; .NET
  release auditing, MSBuild targets, and verifier; JavaScript/TypeScript release auditing and
  verifier; Java/JAR read-only auditing (no archive rewriting); native PE/ELF/Mach-O metadata auditing
  (Mach-O on synthetic thin/fat fixtures, no macOS execution); Unity Editor package/build hook
  verified on Unity 6000.7.0f1 batchmode Windows Standalone Mono2x (GUI not clicked interactively);
  Unity IL2CPP build hardening verified on Unity 6000.6.11f1; asset metadata/encryption at rest;
  protection planner; server-isolation reference demo; regression suite. See the
  [support matrix](support-matrix.md) and [release candidate record](release-candidate.md).
- **Experimental:** Electron/ASAR and fuse auditing; Tauri v2; Android APK/DEX;
  iOS IPA; Python releases; Web Shield bundles; Unreal Engine `.pak`/IoStore; Unity AssetBundle
  (UnityFS); Unity IL2CPP metadata auditing; Secure Architecture analyzer; secure architecture
  advisory. See the [support matrix](support-matrix.md) and the adapter documents linked from the
  [documentation index](index.md).
- **Godot PCK:** supported for read-only standalone auditing on a synthetic PCK v2 fixture; not
  tested with real Godot editor/export output, and PCK decryption/extraction/repacking/rewriting are
  unsupported. See [Godot release auditing](godot-auditing.md).
- **Planned:** Swift/Kotlin and other mobile frameworks beyond the IPA/APK adapters have no dedicated
  adapter or acceptance test. **Unsupported:** arbitrary native binary rewriting/packing, anti-VM,
  prompt injection, DRM bypass, kernel components, and Sigstore transparency-log integration.
  Documented `.nrea` / marked JS / WASM i32/i64 virtualization is supported through `nrea-vm`.
  See the [support matrix](support-matrix.md) and [release candidate record](release-candidate.md).

### Are the experimental adapters tested on real projects?

Most experimental adapters are tested on first-party synthetic fixtures only, not real toolchain or
runtime output. For example, Electron/ASAR, Tauri v2, Android APK, iOS IPA, Python, Web and Unreal
adapters state their synthetic-fixture limits in their documents. Two Unity adapters were also run
on real Unity 6000.6.11f1 build output, with honest partial results: the IL2CPP metadata adapter
now partially observes the real metadata version 108 (500-byte header/41 sections, 21,515 strings,
3,538 literals/92,201 bytes, 49 image names; `partial_version=true`, `complete=false`; type/method/
field/attribute tables and image type counts are not decoded), while corrupt/truncated v108 and
unsupported v112 still fail closed (`NREA-IL2CPP-004`); layout backup-folder/PDB findings remain
separate. The AssetBundle adapter decompresses the bounded LZ4HC-compressed blocks-info in memory
and parses all three real bundles completely (2 nodes each, `NREA-UNITYFS-001` medium; data blocks
are never decompressed/decrypted). Full-table IL2CPP metadata parsing evidence remains
synthetic-fixture-based; the AssetBundle adapter's real block/node parsing is measured, while
LZMA/LZHAM, malformed LZ4 and encrypted/unknown bundles remain partial. The
separate Unity IL2CPP real-build hardening evidence is in
[Unity IL2CPP build evidence](unity-il2cpp.md).
See the [support matrix](support-matrix.md) and the adapter documents in the
[documentation index](index.md).

## Server-side authority

### Why isn't client-side protection enough?

Anything shipped to a user's device can be observed, copied, and modified. Minification, obfuscation,
string encryption, integrity manifests, and anti-tamper checks raise analysis cost and provide tamper
evidence, but they do not make embedded logic secret or make a client-side decision authoritative. See
[server isolation](server-isolation.md) and [Secure Architecture assessment](architecture-assessment.md).

### What should remain server-side?

Pricing rules, entitlement decisions, licensing authority, feature gates, game economy decisions,
signing keys, and other sensitive business decisions should be computed and enforced on a server you
control. The client should send inputs and present credentials/tokens while the server authorizes
results. NREA's own scanner limitation says: keep secrets and authoritative business decisions on a
server you control; NREA reports exposure and tamper evidence, not proof that a client is trustworthy.
See [server isolation](server-isolation.md) and [architecture assessment](architecture-assessment.md).

### Does NREA provide a server-side reference?

Yes. The repository includes a first-party Node stdlib server and thin-client reference demo that
passes 28/28 tests, including signed Ed25519 license tokens with `jti`/revocation, clock-skew/expiry
handling, server-computed feature entitlements and per-license quota, request validation, and rate
limits. NREA scan reports 0 architecture findings on the thin client and 1 on the insecure
embedded-logic example. This is a reference demo and guidance, not a production identity or billing
service. See [server isolation](server-isolation.md) and [benchmark results](benchmark-results.md).

## Privacy and offline use

### Does NREA work offline?

Yes for the core scan/protect/verify workflow: everything runs locally by default and no cloud account
is required. The planner reads a JSON scan report, makes no network calls, executes no commands, and
never modifies artifacts. See the [README](../README.md), [protection planner](protection-planner.md),
and [architecture](architecture.md).

### What leaves my machine?

NREA's core workflow runs locally; the documented outbound paths are optional external tools you have
on `PATH` and the opt-in LLM benchmark. External adapters run only when the tool is found and
`policy.scan.secret_scan` is true; they are bounded by a 60-second timeout, use a private temp
directory for gitleaks output that is deleted after reading, and reports avoid absolute personal
paths, temp paths, and raw secret values. Missing or failed tools are `UNKNOWN`/`SKIPPED`. LLM runs
are optional, require explicit spend acknowledgement, and send only first-party synthetic fixtures,
never real customer code or secrets. See
[external tools](external-tools.md), [benchmark methodology](benchmark-methodology.md), and
[testing and verification](testing.md).

### How are reports and secrets handled?

NREA uses bounded traversal and bounded reads, refuses filesystem roots, does not follow symlinks or
Windows reparse points, and redacts or avoids absolute personal paths and raw secret values in
reports. Built-in secret scanning is pattern-based, external tools are optional and not audited by
NREA, and extremely large files are not content-scanned. See [architecture](architecture.md),
[security review](security-review.md), and [external tools](external-tools.md).

## Limitations and safety

### What are the biggest limitations?

- No absolute client-side protection; obfuscation and minification are cost-raising measures, not
  secrecy. See [README](../README.md) and [benchmark results](benchmark-results.md).
- Human software-understanding success is **NOT MEASURED**; published macOS x86_64 binary runtime is not measured (macOS arm64 CI tests/smoke and x86_64 cross-build architecture are measured); Unity GUI
  was not clicked interactively; external tools other than gitleaks were not installed; cross-model
  generalization and 65,536-token runs are **NOT MEASURED**. See
  [benchmark results](benchmark-results.md), [human benchmark](human-benchmark.md), and
  [release candidate record](release-candidate.md).
- Security assurance is an internal maintainer self-review plus tests, not an independent third-party
  audit; residual risks are documented across security review rounds. See
  [security review](security-review.md) and [security review round 10](archive/security-review-round10.md).
- Asset encryption at rest protects storage, not a client that legitimately decrypts the asset;
  decrypted runtime assets remain extractable, and rotation does not revoke the old key. See
  [asset protection](asset-protection.md) and [protection planner](protection-planner.md).
- Timings are single-machine wall-clock measurements on small synthetic fixtures and vary with load;
  peak memory sampling every 5 ms may miss shorter spikes, and non-executable fixtures such as
  `generic-release` are **NOT MEASURED** for timing/memory. See
  [benchmark results](benchmark-results.md) and [benchmark methodology](benchmark-methodology.md).
- NREA is an early open-source release; try it on a non-production build first, review proposed
  removals/transformations, and run your own compatibility and performance tests. See the
  [README](../README.md).

## License and contributing

### What license does NREA use?

NREA is MIT licensed, and contributions are accepted under the MIT License. See [LICENSE](../LICENSE)
and the [contributing guide](../CONTRIBUTING.md).

### How can I contribute?

Follow the ground rules: protect only software you own or are explicitly authorized to test; keep
defensive boundaries architectural; never claim a capability without an acceptance test and honest
documentation; never fabricate benchmarks; label numbers MEASURED, MODELED, or NOT MEASURED; and never
commit secrets, keys, `.env` files, or private paths. Run formatting, clippy, workspace tests, secret
scan, and schema validation, and update the support matrix and benchmark results when behavior or
measurements change. See [CONTRIBUTING](../CONTRIBUTING.md), [testing and verification](testing.md),
[benchmark methodology](benchmark-methodology.md), and the [support matrix](support-matrix.md).

### Where are the security policy, code of conduct, and buildathon disclosures?

See [SECURITY.md](../SECURITY.md), [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md),
[AI-DISCLOSURE.md](AI-DISCLOSURE.md), [evidence sessions](evidence/SESSIONS.md), and
[evidence commits](evidence/COMMITS.md).
