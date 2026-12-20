# AI assistance disclosure

Nrea was built during the Fireworks Ultra-fast Buildathon (Dec 14-20, 2026) with material AI assistance.

## Summary for judges

- **Registration:** Indie track, model option **Nexus Auto (open and closed weights)**. The event
  [rules](https://ultra-fast-buildathon.fireworks.ai/rules) allow AI coding assistants and other tools
  and require that material AI assistance is disclosed and that Nexus did meaningful work. This page is
  that disclosure.
- **Current count (`main` at the end of the build window, 2026-12-20):** **303 of 641** non-merge
  commits carry the OpenCode / Fireworks Nexus Auto trailer, **271** carry the Codex (AgentRun)
  trailer and **67** have no agent trailer. Of those 67, **24** are Cursor Agent commits
  (`Co-authored-by: Cursor Agent`, PRs #257-#268 on 2026-12-20: v2.x release preparation, benchmarks,
  OSS scans and the HTML dashboard redesign). Cursor Agent work is not Nexus usage. Claude Code
  (Anthropic) did the 2026-12-20 final submission refresh, the Windows case-collision fix for four
  `docs/` files and the README buildathon section; those commits are labelled `Assisted-by: AI`
  without the Nexus trailer.
- **Primary harness: OpenCode on Fireworks Nexus (`nexus-fireworks/auto`).** At the
  [v1.1.0 tag](https://github.com/dolev159/Nrea/releases/tag/v1.1.0) (`8f6ed05b8d00`),
  **303 of 606** non-merge commits carry the OpenCode / Fireworks Nexus Auto trailer
  (case-insensitive). This is a commit count, not a count of Nexus sessions. At the
  [v1.0.0 tag](https://github.com/dolev159/Nrea/releases/tag/v1.0.0) the count was 302 of 480.
- **Second agent, disclosed separately:** **271** non-merge commits at v1.1.0 carry
  `Coding-Agent: Codex (AgentRun, GPT-6.3 Astra)` (171 at v1.0.0). These are OpenAI assistance,
  not Nexus usage. Most work between v1.0.0 and v1.1.0 (hardening, release signing, README) was
  done with this agent and with Claude Code, not through Nexus.
- **Other contributions:** **32** non-merge commits at v1.1.0 have no agent trailer (7 at v1.0.0).
  The project separately credits Claude Code (Anthropic) for release integration, Windows fixes,
  README restructuring, the v1.1.0 release and the 2026-12-19 refresh of the submission
  write-up, checklist and demo video script. A missing trailer by itself does not establish
  authorship.

Reproduce the count from a full clone, not a moving branch. The blank group has no trailer.

```sh
git rev-list --count --no-merges v1.1.0
git log v1.1.0 --no-merges --format='%(trailers:key=Coding-Agent,valueonly,separator=%x2C)' | tr '[:upper:]' '[:lower:]' | sort | uniq -c
```

- **Usage figures:** [`docs/evidence/SESSIONS.md`](evidence/SESSIONS.md) is generated from the
  OpenCode session store **on the main build machine only**: 186 sessions, all on Fireworks Nexus.
  The authoritative total is each builder's own Nexus dashboard (Usage and Savings). It is submitted
  privately, as the [submission guide](https://ultra-fast-buildathon.fireworks.ai/what-to-submit)
  requires, and can include usage that this file does not see. Token counts earn no judging points.
- **Where Nexus mattered:** product development across the Rust core, scanners and adapters, the
  LLM reconstruction-resistance benchmark (Nexus Auto routed to open-weight models; see
  [benchmark results](benchmark-results.md)), and parallel OpenCode subagent workstreams.

## Separate assistance: AgentRun / OpenAI Codex / GPT-6.3 Astra

These development contributions were **not routed through Fireworks Nexus**. They include code,
tests, documentation and local validation. They are not Nexus sessions, benchmark responses,
human trials or independent review. A proposed branch is not evidence that a change shipped.

| Review record | Scope |
|---|---|
| [Release evidence](https://github.com/dolev159/Nrea/pull/2) | Fixture modes, first-party measurements, release and submission documentation |
| [Stable fixture bytes](https://github.com/dolev159/Nrea/pull/3) | Checkout reproducibility, shell and hook modes, replay instructions |
| [Release metadata](https://github.com/dolev159/Nrea/pull/4) | Bash release verifier, Python checks, pinned Linux digest option and offline regression tests |
| [Offline coverage](https://github.com/dolev159/Nrea/pull/5) | AI Shield release inventory, byte matching, input validation, tests and methodology |
| [Assistance record](https://github.com/dolev159/Nrea/pull/6) | Disclosure, private proof worksheet and recording guidance |
| [Manifest invariants](https://github.com/dolev159/Nrea/pull/7) | Manifest digest/path invariants in verify and attest with regression tests |
| [SDK manifest counts](https://github.com/dolev159/Nrea/pull/8) | SDK interoperability and Unicode manifest inventory checks |
| [Inline map audit](https://github.com/dolev159/Nrea/pull/9) | Inline source-map disclosure counts and esbuild replay |
| [Wheel record](https://github.com/dolev159/Nrea/pull/10) | Python wheel RECORD integrity and archive pin verification |
| [Rust ABI](https://github.com/dolev159/Nrea/pull/11) | Real Rust shared-library exports and Linux ABI compatibility replay |
| [Reconstruction outcomes](https://github.com/dolev159/Nrea/pull/12) | Partial and inconclusive AI Shield reconstruction outcome reporting |
| [WASM metadata](https://github.com/dolev159/Nrea/pull/13) | WebAssembly diagnostic metadata scan and AssemblyScript replay |
| [Mach-O toolchain](https://github.com/dolev159/Nrea/pull/14) | Extensionless Mach-O app executable discovery and Clang staging checks |
| [Go verifier](https://github.com/dolev159/Nrea/pull/15) | Go manifest verifier for signed NREA staging directories |
| [AAB manifest](https://github.com/dolev159/Nrea/pull/16) | AAB base manifest audit and AAPT2 protobuf replay |
| [Go build replay](https://github.com/dolev159/Nrea/pull/17) | Go build metadata gate and path exposure across compiler targets |
| [ASAR integrity](https://github.com/dolev159/Nrea/pull/18) | Electron ASAR content and block integrity against a build pin |
| [Hermes release](https://github.com/dolev159/Nrea/pull/19) | Hermes release directory gate and real compiler replay |
| [npm pack gate](https://github.com/dolev159/Nrea/pull/20) | npm tarball content verification against a release policy |
| [SARIF artifact URIs](https://github.com/dolev159/Nrea/pull/21) | SARIF artifact URI encoding and duplicate evidence removal |
| [ELF link policy](https://github.com/dolev159/Nrea/pull/22) | Linux linker indicator verification on real x86-64 and Arm64 builds |
| [External ASAR fixture](https://github.com/dolev159/Nrea/pull/23) | Shared ASAR resolver in the Electron fixture, wrapper and adapter |
| [Submission cutoff](https://github.com/dolev159/Nrea/pull/24) | Corrected Buildathon cutoff and private proof checklist |
| [JAR signer policy](https://github.com/dolev159/Nrea/pull/25) | Per-entry JAR payload verification against a pinned release certificate |
| [Web SRI build](https://github.com/dolev159/Nrea/pull/26) | Local script and stylesheet integrity stamping and verification after bundling |
| [Windows export contract](https://github.com/dolev159/Nrea/pull/27) | Windows DLL export contracts checked against real x86, x64 and ARM64 builds |
| [Python zipapps](https://github.com/dolev159/Nrea/pull/28) | Archive inventory verification and CPython replay |
| [macOS CI proposal](https://github.com/dolev159/Nrea/pull/29) | Suggested concurrency and duplicate-build controls, not the integrator’s workflow edit |
| [Platform evidence](https://github.com/dolev159/Nrea/pull/30) | Updated toolchain and compatibility boundaries |
| [Publisher authentication](https://github.com/dolev159/Nrea/pull/31) | Signed binary sets and minimum-version checks before smoke |
| [ELF replay](https://github.com/dolev159/Nrea/pull/32) | Source and staging path regression, fixture evidence and CI proposal |
| [Offline gate](https://github.com/dolev159/Nrea/pull/33) | Client-only marker regression, incomplete evidence handling and CI proposal; CI step applied by integrator |
| [Signed installation](https://github.com/dolev159/Nrea/pull/34) | Offline Linux installation with a local version record and CI proposal; CI step applied by integrator |
| [Submission checkpoint](https://github.com/dolev159/Nrea/pull/35) | Cutoff, published-release wording and disclosure alignment |
| [Desktop path replay](https://github.com/dolev159/Nrea/pull/36) | Cross-linked Mach-O, Windows PE and PDB source-path replay and CI proposal |
| [Signed desktop install](https://github.com/dolev159/Nrea/pull/38) | Windows x64 and Intel macOS signed offline installation extension |
| [Native checkout proposal](https://github.com/dolev159/Nrea/pull/40) | [Checkout installation](proposals/native-checkout.md), runtime identity and signed inventory controls; not a Nexus run |
| [Rust Wasm replay](https://github.com/dolev159/Nrea/pull/41) | Rust fixture checks in V8 and Wasmtime alongside ELF |
| [First run](https://github.com/dolev159/Nrea/pull/42) | Signed staging walkthrough and CLI integration test |
| [Unity receipts](https://github.com/dolev159/Nrea/pull/43) | Cross-checks on previously recorded AssetBundle reports; no new editor run |
| [Config guidance](https://github.com/dolev159/Nrea/pull/44) | Field diagnostics, schema choices and executable config example |
| [Archive inventory](https://github.com/dolev159/Nrea/pull/45) | Fixed first-party package fixtures, canonical manifest and SDK checks |
| [Java runtime replay](https://github.com/dolev159/Nrea/pull/47) | Committed fixture answers replayed with a runtime only |
| [Android D8 replay](https://github.com/dolev159/Nrea/pull/48) | D8 metadata checks in APKs and validated bundletool AABs |

The [publisher replay](archive/EVIDENCE-INDEX.md#publisher-and-release-replay) includes separate
OpenAI-assisted development: [Java detached checks](https://github.com/dolev159/Nrea/pull/66),
[Cargo SDK replay](https://github.com/dolev159/Nrea/pull/67),
[.NET policy](https://github.com/dolev159/Nrea/pull/68),
[rollover](https://github.com/dolev159/Nrea/pull/69),
[release regression tests](https://github.com/dolev159/Nrea/pull/70),
[Bash metadata](https://github.com/dolev159/Nrea/pull/71) and
[installer options](https://github.com/dolev159/Nrea/pull/72). The release link fix itself
also landed independently on main; the replay uses main's implementation. None of this is
private Nexus usage proof. See the [rules](https://ultra-fast-buildathon.fireworks.ai/rules)
and [submission guide](https://ultra-fast-buildathon.fireworks.ai/what-to-submit).

AgentRun also checked the submission cutoff, release availability and disclosure wording.
The [desktop review](archive/EVIDENCE-INDEX.md#signed-desktop-handoff) and [detached-input hardening](https://github.com/dolev159/Nrea/pull/101)
are separate AgentRun / OpenAI proposals. Disclose any included changes as non-Nexus work.

Check which changes are in the submitted revision, including changes merged by squash. Use PR diffs
and `git log --format='%h %(trailers:key=Coding-Agent,valueonly)'` on that revision. The trailer
`Coding-Agent: Codex (AgentRun, GPT-6.3 Astra)` identifies separate assistance, not a Fireworks
model route. The [private proof worksheet](nexus-dashboard-note.md) gives a specific Nexus example.

### Signed SDK review

Separate AgentRun / OpenAI Codex contributions, **not Nexus work**. These review revisions were
combined only for a [local replay](archive/EVIDENCE-INDEX.md#signed-sdk-integration). Check the actual
submitted revision before describing included work. The [event rules](https://ultra-fast-buildathon.fireworks.ai/rules)
allow other AI coding tools with disclosure and require meaningful Nexus work. Keep the builders'
redacted Nexus evidence separate, as specified in the [submission guide](https://ultra-fast-buildathon.fireworks.ai/what-to-submit).

| Review | Tested head | Scope |
|---|---|---|
| [#51](https://github.com/dolev159/Nrea/pull/51) | `e08f5dd` | Bash prerequisites |
| [#52](https://github.com/dolev159/Nrea/pull/52) | `ead5543` | Envelope version and fixed inventory |
| [#53](https://github.com/dolev159/Nrea/pull/53) | `f2307d5` | Unicode wire encodings |
| [#54](https://github.com/dolev159/Nrea/pull/54) | `85dc386` | JAR repackaging |
| [#55](https://github.com/dolev159/Nrea/pull/55) | `5952dec` | Portable SDK harness |
| [#56](https://github.com/dolev159/Nrea/pull/56) | `1328981` | Manifest snapshots |
| [#57](https://github.com/dolev159/Nrea/pull/57) | `0375da4` | Mobile archive layouts |
| [#58](https://github.com/dolev159/Nrea/pull/58) | `a9d8a4c` | Partial pack updates |
| [#59](https://github.com/dolev159/Nrea/pull/59) | `67a4c2f` | Verifier option errors |
| [#60](https://github.com/dolev159/Nrea/pull/60) | `50d5254` | Offline signed demo |
| [#61](https://github.com/dolev159/Nrea/pull/61) | `6257600` | Standalone Python tests |
| [#62](https://github.com/dolev159/Nrea/pull/62) | `8d3b133` | Standalone Node tests |
| [#64](https://github.com/dolev159/Nrea/pull/64) | `be1195a` | CLI verification guidance |
| [#65](https://github.com/dolev159/Nrea/pull/65) | `9e1f4c9` | Node and Python mandatory signer trust |
| [#66](https://github.com/dolev159/Nrea/pull/66) | `a5da425` | Java publisher trust and Cargo interoperability |

## Other tools and model use

| Role | Tool | Model |
|---|---|---|
| Product development | OpenCode 1.19.6 | Fireworks Nexus Auto (`nexus-fireworks/auto`), routed by Nexus CLI 0.12.8 |
| Parallel agent workstreams (Unity build, adapters, provenance, verifiers, dashboard, extra tests) | OpenCode subagents | Fireworks Nexus Auto (`nexus-fireworks/auto`) |
| LLM reconstruction-resistance benchmark (first-party synthetic fixtures only) | `scripts/run-ai-benchmark.py` | Fireworks Nexus Auto (`nexus-fireworks/auto`); observed `deepseek-v4p1-flash-1214-ultrafast`, one task `glm-5p3-flash`; separate runs and costs in [benchmark results](benchmark-results.md) |
| Setup and project scaffolding (repo, docs, `tools/evidence.py`) | Claude Code | Anthropic Claude, not routed through Nexus |
| 2026-12-19 integration of 42 open AgentRun branches (`integrate/agentrun-2`): merge-conflict resolution, two post-merge test fixes, README cleanup moving maintainer notes to [maintainer notes](maintainer-notes.md) | Claude Code | Anthropic Claude, not routed through Nexus; no `Coding-Agent` trailer and no Nexus log row |

**Additional non-Nexus work:** OpenAI Codex via AgentRun prepared the `agentrun/release-evidence` fixture permission fix, benchmark data and comparisons, validation and documentation. These contributions are identified by their own commit trailers. They are not OpenCode sessions, Nexus usage, model benchmark responses or human participant results.

Track: Indie. Model option: Nexus Auto (open and closed weights).

## How to check it
- `docs/evidence/SESSIONS.md`: every OpenCode session in this repo, with the model and token counts,
  generated from OpenCode's own session store by `python tools/evidence.py`.
- `docs/evidence/COMMITS.md`: commits made by the coding agent (`Coding-Agent:` trailer).
- `docs/NEXUS-LOG.md`: a short human log of each task.
- Nexus dashboard screenshot (models, usage, savings): must be provided privately by each builder; see the [submission checklist](SUBMISSION-CHECKLIST.md).
