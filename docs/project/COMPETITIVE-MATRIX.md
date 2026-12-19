# Compare release tasks, not protection percentages

For an installer comparison, start with a working installation. Supply an independently
approved test build whose version check fails. Record whether the old binary is still
usable and whether the staged file was removed. The [local shell replay](../../docs/archive/EVIDENCE-INDEX.md#installer-and-receipt-replay)
is a fixture check, not a competitor result or a test on a native Mac.

For a [desktop receipt comparison](../../docs/archive/EVIDENCE-INDEX.md#post-release-receipt-review), supply
the same approved run and a second export with changed repository identity or an extra
build step. Record rejected inputs separately from successful native installs. A tool
without job review is not an installation failure. Relative results: **NOT MEASURED**.

**Development comparison boundary:** [checkout verification](../checkout-bytes.md)
compares Git blob bytes, not build reproducibility or reverse-engineering resistance.
Compare that control only against the same hidden-change cases on the same checkout.
No competitor result was measured in this replay.

2026-12-17 · Public descriptions only. No competitor was installed or benchmarked. Cost, setup time,
runtime overhead, compatibility and relative security outcomes are **NOT MEASURED**. A missing
entry means unknown, not absent. See the [earlier research](../competitor-comparison.md) and
[project survey](../competitive-analysis.md) for provenance and limitations.

| Decision | Publicly documented alternative | What to compare with NREA |
|---|---|---|
| Native code transformation | [VMProtect](https://vmpsoft.com/vmprotect/overview) describes virtualization; [Themida](https://www.oreans.com/Themida.php) targets Windows; [Enigma Protector](https://enigmaprotector.com/en/about.html) describes protection and licensing. | NREA audits release files and documents compiler options. Compare [linked files and debug companions](../../docs/archive/EVIDENCE-INDEX.md#desktop-path-replay), clean installs, debugging, signature validity and runtime on identical owner-built inputs. |
| Java / Android | [ProGuard](https://www.guardsquare.com/proguard) is a free open-source shrinker; [R8](https://developer.android.com/build/shrink-code) optimizes builds; [DexGuard](https://www.guardsquare.com/dexguard) describes Gradle integration and runtime checks. | Complement build tools with mapping-file and debug metadata checks. Do not equate an APK audit with runtime defenses. |
| Unity builds | [Unity managed stripping](https://docs.unity3d.com/Manual/ManagedCodeStripping.html) removes unused managed code. | Retain runtime tests, compare built size and inspect what still ships. Test reflection-heavy content separately. |
| Supply-chain integrity | [in-toto](https://in-toto.io/) describes supply-chain steps and participants. | NREA verifies an [externally signed binary set](../release-verification.md#publisher-signature-and-rollback-floor) against a pinned key and a caller-supplied floor. This is not hosted builder identity, key rotation or proof that a public release is signed. |
| Managed and mobile suites | Prior survey: Dotfuscator, Obfuscar, Promon and Unity tools. Eazfuscator.NET and AppSealing need verified primary sources. | Record licensing, CLI/CI friction, app signing, asset handling and failure behavior before scoring. |
| BLA | The prior survey identifies a candidate, Blind LLM Agents. Current identity and scope were not independently verified here. | No ranking. Compare only authorized, reproducible release checks without disrupting inspection. |

For publisher comparisons, hold the release bytes fixed and change the signer and pin separately.
Score file verification, publisher authentication and update freshness independently. The
[offline release replay](../../docs/archive/EVIDENCE-INDEX.md#publisher-and-release-replay) covers NREA only.

NREA's demonstrable use case is an inspectable, local before/after experiment with raw evidence
and explicit residual exposure. [Reproduce it](../../docs/archive/EVIDENCE-INDEX.md). For a fair comparison, pin
versions and inputs, publish the commands and failure counts, and disclose license restrictions.

For release-state comparisons, interleave two authorized writes to the same record. Count
acknowledged updates still present and check the highest accepted version after retry. Keep
crash recovery separate from [local contention](../../docs/archive/EVIDENCE-INDEX.md#desktop-and-writer-replay).
No external implementation was evaluated in this control.

For an integrity comparison, keep the signed inventory fixed and swap two package contents
in a disposable copy. Score manifest authenticity separately from file verification. The
[first-party replay](https://github.com/dolev159/Nrea/pull/45) is an NREA control, not a vendor result.

For mobile comparisons, hold member bytes constant and change container layout. Compare coverage
and repeated findings by rule, path, severity and category separately from the digest of the
shipped file. The [APK and IPA control](../../docs/archive/EVIDENCE-INDEX.md#signed-sdk-integration) uses synthetic
packages; it does not establish platform signing, device compatibility or a vendor ranking.

Use [separate release controls](../../docs/archive/EVIDENCE-INDEX.md#release-review-replay) for wrong-platform files
with correct checksums, an unexpected publisher, and a changed file with a valid signed manifest.
Report which input was rejected and at which stage. No competing implementation was measured here.

For desktop comparisons, record [which bytes ran](../proposals/native-checkout.md). Score [release identity and native evidence](../../docs/archive/EVIDENCE-INDEX.md#signed-desktop-handoff) separately: use the same final build, require rejection of an untrusted publisher and report unavailable hosts as NOT MEASURED. A successful source-build test does not qualify a downloadable binary, and local checksums do not establish publisher identity.
