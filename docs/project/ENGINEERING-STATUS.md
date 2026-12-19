# Engineering checkpoint · 2026-12-18

## Installer and receipt candidates

[Local integration replay](../../docs/archive/EVIDENCE-INDEX.md#installer-and-receipt-replay) covers pending
reviews, not the published CLI. The remaining managed-runtime prerequisites also fail on
the base checkout. Treat per-branch CI and the combined local tree as different evidence.

## Post-release baseline

The [offline release summary](../testing.md#offline-release-summary) now includes intake
from modeled exports through ZIP staging. Platform skips still prevent completion.

[Receipt and signing replay](../../docs/archive/EVIDENCE-INDEX.md#post-release-receipt-review) is a development
check, not a retest of the distributed binaries. The collection workflow is still a
[proposal](../proposals/), not an installed workflow. Preserve the selected revision,
run and attempt alongside both archives before making any desktop claim.

Development [metadata CLI](../release-metadata.md#status-and-scope): repeated trust,
policy and output values now stop processing before file access. Keyring construction
still accepts multiple keys. This does not change the signed format or released tools.

## Native collection review · development only

The [prior combined revision](https://github.com/dolev159/Nrea/actions/runs/50275538338/job/155068375172)
passed hosted macOS smoke. That is not an Intel installation. The [current replay](../../docs/archive/EVIDENCE-INDEX.md#collection-inputs)
checks source bytes before and after building. The Intel wheel, independent lock approval,
Windows and Intel execution, and signed release comparison remain outstanding.
AgentRun/OpenAI work is not Nexus usage evidence.

## Desktop follow-up · 2026-12-18

[Development replay](../../docs/archive/EVIDENCE-INDEX.md#signed-desktop-handoff) on draft `d88c6e3` is not
an approval of `main` or the published CLI. The [publisher input checks](https://github.com/dolev159/Nrea/pull/101)
are separate and **not** in that replay. The remaining gate is native evidence, not another
synthetic pass. Retest the selected changes together on the owner's final revision.

## Signed SDK review · development only

The [combined replay](../../docs/archive/EVIDENCE-INDEX.md#signed-sdk-integration) used `e511317` plus the listed
review heads in a disposable checkout. MEASURED: Node and Python accepted matching signed packs
and rejected partially applied updates. The SDK tests now run without compiling Rust on those
branches. Both SDKs rejected a signed fixture without an external pin in required mode.
The [Java branch Linux job](https://github.com/dolev159/Nrea/actions/runs/50141439829/job/154614623877)
passed the Cargo workspace suite separately, including the Java publisher check.
This is not a release build, a merge decision or a change to the published CLI.

**Open gate:** the local Rust toolchain download was refused. Individual PR checks do not prove
that the combined tree passes. Run the workspace gates and full SDK interoperability on the
selected revision, then verify the downloadable files separately.


## Development review, not a release

The [combined Linux replay](../../docs/archive/EVIDENCE-INDEX.md#release-review-replay) joins the proposed ledger,
publisher, signed parser, JAR and platform checks on `1ebd7dbb0583eea64be5b7be4396712898830cc4`.
MEASURED: 69 release tests and 59 installer/checkout tests passed. Branch CI does not qualify
the combined tree. [Published v0.9.0](https://github.com/dolev159/Nrea/releases/tag/v0.9.0)
is separate. Do not promote header validation to native execution or a local pin to public trust.

The [rules](https://ultra-fast-buildathon.fireworks.ai/rules) and [submission guide](https://ultra-fast-buildathon.fireworks.ai/what-to-submit)
checked 2026-12-18 allow disclosed AI assistance. This replay and the proposals are AgentRun /
OpenAI Codex work, not Nexus evidence. Judging weights were pending. Owner: confirm registration,
private proof per builder and a human-narrated demo before 2026-12-21 04:59 UTC. Keep a timestamped copy.

## Earlier integration review

Base `c9e4d830c61be0ae1101478a5d0bdb5f92239818` · [published v0.9.0](https://github.com/dolev159/Nrea/releases/tag/v0.9.0) · [review records](../AI-DISCLOSURE.md).
Check the final tree before treating any [branch result](../../docs/archive/EVIDENCE-INDEX.md#development-replays) as shipped.

**MEASURED** on the [Unity receipt branch](https://github.com/dolev159/Nrea/pull/43) at `5943965`:
`bash scripts/verify-all.sh` on Linux passed 45 steps, failed 4 and skipped 1. The dependency
registry blocked Clippy, workspace tests and the release build; the Java suite lacked `javap`.
The optional end-to-end step was not run. These are step counts, not test counts.

The [first-run](https://github.com/dolev159/Nrea/actions/runs/50074932353) and
[Unity](https://github.com/dolev159/Nrea/actions/runs/50076011113) initial PR runs passed Rust but
could not acquire hosted macOS runners. Rerun on the reviewed revision; a cancelled job is not a pass.

## Publisher review

[Combined Linux replay](../../docs/archive/EVIDENCE-INDEX.md#publisher-and-release-replay) on base `178c5e0`:
MEASURED 110 offline test executions passed. Individual Linux Rust jobs also passed for
[Java](https://github.com/dolev159/Nrea/actions/runs/50149626660),
[Node and Python](https://github.com/dolev159/Nrea/actions/runs/50156366657),
[.NET](https://github.com/dolev159/Nrea/actions/runs/50150473169) and
[rollover](https://github.com/dolev159/Nrea/actions/runs/50156725513). The Java, Node, Python
and .NET Cargo replays are Linux-only. A macOS smoke result is not a desktop installer test.
Run Rust, SDK and native installer gates on the reviewed combined commit before shipping.

## Desktop and writer review · 2026-12-18

[Combined checks](../../docs/archive/EVIDENCE-INDEX.md#desktop-and-writer-replay) used base `53539cd`.
Draft `60f4be8` passed hosted checks but excludes the later ledger and floor writer proposals.
Review those separately. Windows x64 and Intel Mac test-signed receipts remain **NOT MEASURED**.
Do not dispatch until the Intel lockfile and runners are reviewed; do not treat this as a release.

## Native installation · proposal only

[Windows x64 and Intel macOS](../proposals/native-checkout.md): **NOT MEASURED** on native runners.
The Windows dependencies resolve for x64 CPython 3.13; the macOS hashes resolve for ARM, not Intel.
Do not promote modeled installer tests or a source build to published-asset evidence.

## Desktop path checks · development checkout

[Cross-link replay](../../docs/archive/EVIDENCE-INDEX.md#desktop-path-replay): **MEASURED** on Linux with the
first-party C fixture. Check debug companions independently: the Windows PDB retained a source
root that the PE did not. macOS and Windows runtime behavior remains **NOT MEASURED**.

## Earlier submission checkpoint

[Source snapshot](https://github.com/dolev159/Nrea/pull/31) `bd62ff60ec9e2c2e2dd0ff9d992ecd85884a1fdb`.
The workspace version is not a release receipt. [Published example](https://github.com/dolev159/Nrea/releases/tag/v0.8.0)
· [review records and attribution](../AI-DISCLOSURE.md) · [owner actions](../SUBMISSION-CHECKLIST.md).

**MEASURED** on Linux x86-64: `bash scripts/verify-all.sh` with the [external locked ASAR dependency](../../fixtures/electron-demo/README.md#run-node-tests-outside-the-checkout-development)
and Python `cryptography` and `jsonschema`: 44 steps passed, 4 failed, 1 skipped. Registry access
blocked Clippy, workspace tests and release build; `javap` was unavailable; optional PowerShell
end-to-end suites were not requested. The release double passed 14 tests (`python3 scripts/test_verify_release.py`).
These results do not qualify a release. No production signature, independent review or submission is claimed.

## Historical fixture-permission run

Base `13a1c62233789e1ec986cc31e065099216f154d3` · [base CI](https://github.com/dolev159/Nrea/actions/runs/49934924297) · [published v0.8.0](https://github.com/dolev159/Nrea/releases/tag/v0.8.0). That run covered fixture permissions, benchmark inputs, evidence and documentation, **not** a new binary release.

**MEASURED on Linux x86-64:** `bash scripts/verify-all.sh` initially had 34 passes, 4 failures and 5 skips. After `npm ci --prefix tools/electron-asar --ignore-scripts` and restoring executable modes, 37 passed, 1 failed, 5 skipped. These count steps, not test cases. The Java suite needs a full JDK with `javap`. Rust was not on the harness PATH; PowerShell end-to-end runs were not included. Separate `cargo fmt --check` passed; registry access blocked local Clippy and workspace tests. Check the exact head's Actions results separately. No release approval or independent security review is implied.

On a fresh checkout run `bash fixtures/native-audit-demo/self-test.sh`: **MEASURED 4/4** existing ELF files runnable, each passing 5/5 checks; bytes unchanged. [New experiments](../../docs/archive/EVIDENCE-INDEX.md) · [Next gates](MASTER-ROADMAP.md) · [Budget](BUDGET-TRACKER.md) · [Trust boundaries](../../THREAT-MODEL.md) · [Comparisons](COMPETITIVE-MATRIX.md).

## Platform decisions

Source snapshot `3da35e1891bad87a96df9eb561641b35eea28d0f`. See the [toolchain evidence](../../docs/archive/EVIDENCE-INDEX.md) for build and runtime boundaries. These are checkout capabilities, not a claim that a particular release asset includes the adapters.

Use the [test-linked matrix](../support-matrix.md) for evidence. **VERIFIED** applies only to the named fixture and operation. **PARTIAL** means a subset, **EXPERIMENTAL** a limited adapter, **PLANNED** no validated integration, **UNSUPPORTED** no dedicated workflow claimed. Unless a verifier is named, integrity means only the generic staged-file manifest, not platform signing, live runtime validation or updates. “Build” means the external toolchain, not NREA rewriting binaries. Timing and overhead are **NOT MEASURED** for this checkpoint; “prior” links to [historical fixture measurements](../benchmark-results.md), not ecosystem-wide performance.

| Ecosystem | Scope | Exposure / transformation | Compatibility, integrity and next test |
|---|---|---|---|
| Windows PE, EXE, DLL | VERIFIED metadata | PE metadata; [DLL export contract](../../integrations/windows/README.md) checks machine, names and ordinals without loading | Cross-built fixtures, not Authenticode. Test signed DLL loading on Windows. |
| Linux ELF and shared libraries | VERIFIED fixture | GCC exports, path experiment and [ELF link indicators](../elf-link-policy.md) | Native quote checks; run the Arm cross-build on hardware. Indicators are not effective runtime permissions. |
| macOS Mach-O | EXPERIMENTAL | Thin/fat metadata and [cross-built objects](../native-auditing.md); no rewriting | Object inspection does not establish execution. Test signed binaries on Intel and Apple Silicon. |
| C | VERIFIED fixture | GCC flags, Zig build remapping | [Functional comparisons](../../docs/archive/EVIDENCE-INDEX.md); vary SDK roots. |
| Rust / C++ | PARTIAL | [Rust shared-library exports and C ABI calls](../native-auditing.md) on Linux; generic native metadata for C++ | Test panic traces, exceptions and ABI across compiler versions. |
| C# / .NET | VERIFIED fixture | Publish, trim, Native AOT; optional Obfuscar | Prior timings; verifier needs signature callback. Test reflection-heavy apps. |
| Unity Mono | VERIFIED fixture | Managed stripping and engine stripping at build | Prior Windows player timings; exercise serialized assets. |
| Unity IL2CPP | PARTIAL | Release build tested; real metadata version 108 unsupported | Prior player timings; require a real metadata acceptance case. |
| Unreal Engine | EXPERIMENTAL | Synthetic pak / IoStore metadata only | Test a cooked game, package mounting and load times. |
| Godot | PARTIAL | Synthetic PCK script/config audit only | Test real editor export and startup. |
| Java | VERIFIED fixture | JAR debug/source checks and compiler flags; separate experimental [pinned signer policy](../java-auditing.md) | Validate payload coverage with a trusted certificate. Test signing rotation separately. |
| Kotlin | PARTIAL | DEX marker advisory, not language analysis | Test release builds with reflection and R8. |
| Android APK / DEX | EXPERIMENTAL | AAPT2 binary XML and [D8 metadata](../android-auditing.md#d8-and-bundletool-replay) with and without Java debug info | Stub framework. Test signed Gradle multi-DEX install and startup. |
| Android AAB | EXPERIMENTAL | [Validated bundletool base module](../../benchmarks/raw/android-demo/d8.json) with protobuf manifest and the same DEX as the APK | Test Gradle bundles, split generation and device delivery separately. |
| iOS IPA | EXPERIMENTAL | Synthetic plist and provisioning audit only | Real signed Xcode archive and device test needed. |
| Swift | PLANNED | No dedicated transformation | Inspect symbols in real builds; test app launch. |
| Python | EXPERIMENTAL | Source and bytecode audit; CPython path remapping at build; [wheel RECORD and archive pin](../python-auditing.md) | Separate the wheel gate from the app-side signature verifier. Test installation in isolation. |
| JavaScript / TypeScript | PARTIAL | Source/map detection, optional JS transformations and [local SRI stamping](../web-auditing.md) | Check browser enforcement separately. Keep source maps private and authenticate HTML. |
| Node.js | VERIFIED fixture | JS staging, client-only checks and experimental [npm tarball policy](../../integrations/npm/README.md) | Ed25519 verifier; test packaged dependencies and ESM/CJS. Packing is not installation. |
| Electron | EXPERIMENTAL | ASAR and fuse audit plus [packed ASAR integrity verification](../../integrations/electron/verify_asar.py) | Use an independent build pin. Test installed app and native add-ons. |
| Tauri | EXPERIMENTAL | Config, capabilities and web assets only | Build and verify an actual signed update. |
| WebAssembly | EXPERIMENTAL | [Diagnostic section scan](../wasm-protection.md) on AssemblyScript output | Node fixture, not instruction validation. Test browser loading and measure boundary costs. |
| Go | EXPERIMENTAL | [Build metadata](../../integrations/go-build/README.md) and [signed staging verification](../../integrations/go-verifier/README.md) | Linux fixture execution; Windows and macOS cross-builds only. Test native installs and update policy. |
| Flutter / Dart | UNSUPPORTED | No dedicated AOT or asset adapter | Exercise release builds and debug-symbol handling. |
| React Native | EXPERIMENTAL | [Hermes compiler replay](../../integrations/react-native/README.md), bundle canaries and map checks | No Metro or device validation. Check final packaged inventory on device. |
