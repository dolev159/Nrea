# Release evidence: what actually changed?

## Metadata argument regression

**MEASURED** on Linux, development checkout: `python scripts/test_release_metadata.py SingleValueTests`
passed both tests. The controls cover repeated signing and verification inputs before dispatch,
including a requested floor update and JSON failure reporting. No release assets were signed.


## Signing and receipt integration checkpoint

**MEASURED** on Linux x86_64, Python 3.12.16, Git 2.47.3: 264 passed, 4 Windows
PowerShell skips, no failures (268 tests). The disposable index combined PRs #190–#196
in that order on `e81147419afc`. Tree: `b344cb309ac3355d167040d51713177a233b58f8`.
This exercises the receipt handoff, rollback, signing, installer and export controls
together. It does not mean those proposals were merged, shipped or tested on native desktops.

Reproduce in a disposable full clone with the listed commits fetched. Review the inputs
before running code. Stop if the merge conflicts or the tree differs. Use a virtual
environment: isolated Python subprocesses cannot rely on user-site packages.

```bash
set -eu
git switch --detach e81147419afc444473d4c9a175a0cc5d6e829c5b
heads=(
18767072c8cfd939badfdb0334e23c6f981014ad
f0df3bad0d3ac13a65a6bb4c1694eb95ee3b90ec
b91eb32db6e3403e1c11b0416d1a285eebac0ab7
02a13d28329e27ff50655d01aa39536c60b21442
8bde57ec13e21d7cca0a27318c24c22aba93edad
9b1b748bec4ab0a66abcfa625e9fb36e4f08e36f
8de22884c48a7636eb289653ad7bb79478b48d6b
)
git merge --no-commit --no-ff "${heads[@]}"
test "$(git write-tree)" = b344cb309ac3355d167040d51713177a233b58f8
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r scripts/signed-linux-requirements.txt
python -m pip install jsonschema pyyaml
PYTHONPATH=scripts python -B -m unittest -v test_receipt_attempt test_receipt_jobs \
  test_receipt_intake test_stage_receipt_pair test_desktop_preflight test_release_workflow \
  test_release_metadata test_install_signed test_signed_desktop test_preserve_capture_build
git merge --abort
```

**NOT MEASURED**: production key handling, actual Windows x64 or Intel Mac installations,
[matching native receipts](docs/native-receipts.md) or performance. Retest the final
integration tree; do not reuse these results for the release tag or newer PR heads.


## Ledger input identity

**MEASURED** on Linux, development tree based on `e811474`: 32 tests passed with

```sh
PYTHONPATH=scripts python -m unittest test_release_ledger test_verify_recorded_metadata test_verify_release.ReleaseChecks.test_metadata_ledger_integration
```

The [swap regression](scripts/test_release_ledger.py) replaces each inspected input
with an identical copy before open. It checks rejection on verification and append,
unchanged ledger bytes and writer lock cleanup. No native host result is implied.


## Installer and receipt replay

Development reviews only. This is a local patch replay, **not** a merge, a release or
native execution. Start in a disposable clean checkout with the commits below available.
Inspect the diffs before running tests. Use the [Linux requirements](scripts/signed-linux-requirements.txt)
in a private virtual environment with `jsonschema` and `pip`. Keep build output outside the checkout.

```bash
set -euo pipefail
base=e81147419afc444473d4c9a175a0cc5d6e829c5b
test "$(git rev-parse HEAD)" = "$base"
test -z "$(git status --porcelain)"
heads=(
  3e17f44dbc9ba53dc227e7dc50efa1b3b4753d9a  # PR 200 · unique-receipt-artifacts
  bd63572556b3ceb6ba9a524c10309cc42dd8b2e3  # PR 201 · metadata-stable-reads
  58721046ea1e0d2995bd8687ce5f0262d143a684  # PR 202 · receipt-zip-length
  31260d57b5ff07ba3932c30cc0686b481c1245e7  # PR 203 · intel-review-payload
  4ceded7e273f1eb24f81d030673fb90c8ae0fcb8  # PR 204 · desktop-wheel-approvals
  85d17cc3ae47b6e03a560c78ab89c1f7354d41fc  # PR 205 · posix-install-preflight
  6ab5f359d78ca6eb5b01b13a72a3c5d02524e807  # PR 206 · release-channel-check
)
for head in "${heads[@]}"; do
  test "$(git rev-parse "$head^")" = "$base"
  git diff --binary "$base" "$head" | git apply --index -
done
git diff --cached --check
test "$(git write-tree)" = 2fc1bf106e8178f3e9ace34355933af17b1ad06d
python scripts/check-docs-links.py
python scripts/validate-schemas.py
python -B -m unittest discover -v -s scripts -p 'test_*.py'
```

**MEASURED** on Linux with Python 3.12.16 using the commands above: 614 tests run,
3 failures and 4 Windows PowerShell skips. **Not a green full run.** Both Java reconstruction
checks needed `java`, `javac` and `javap`; the managed envelope check also needed `dotnet`.
On the unmodified base, `PYTHONPATH=scripts python -B -m unittest test_java_reconstruct_prep test_managed_envelopes`
reproduced the same 3 failures. Schema validation checked 193 reports with no failures;
the docs check found no broken links. The recipe reproduced the tree in a separate worktree.

**NOT MEASURED** on that combined tree: Rust gates (Cargo unavailable locally), Windows
or Intel Mac installation, and production signing. Branch CI is separate. No release
or Nexus usage is inferred from this AgentRun / OpenAI Codex replay.

## Post-release receipt review

Development intake replay, **MEASURED** on Linux: 36 tests passed with
`PYTHONPATH=scripts python3 -B -m unittest test_receipt_attempt test_receipt_jobs test_receipt_intake test_stage_receipt_pair`;
7 reporting tests passed with `python3 scripts/test_offline_release_evidence.py`.
The [isolated CLI replay](scripts/test_receipt_intake.py) uses synthetic archives, not native evidence.

**MEASURED** on Linux at `1a0356c` (development): 81 tests passed with

```sh
PYTHONPATH=scripts python3 -B -m unittest test_receipt_attempt test_receipt_jobs \
  test_receipt_intake test_stage_receipt_pair test_desktop_preflight test_release_workflow
```

Compare `git diff v1.0.0 1a0356c -- scripts/receipt_attempt.py scripts/receipt_jobs.py`.
The [attempt selector](scripts/receipt_attempt.py) checks repository IDs as well as names;
[job review](scripts/receipt_jobs.py) checks pinned action steps and their order.
These fixture results do not cover the open proposals, a production signature or
installation on either native host. The tag points to `0854758`, not the tested tree.

## Provenance integration

Development only. **MEASURED** on Linux: `PYTHONPATH=scripts python -m unittest test_release_provenance test_release_workflow test_provenance_gate` passed 64 tests, including an authenticated metadata snapshot checked against a pinned release run and an independent signed revocation list. A changed run or a revoked signer was rejected. The [local policy](docs/release-provenance.md#signed-revocation-checks) does not establish list freshness. **NOT MEASURED**: production key handling, PowerShell execution or a signed release.

## Collection inputs

Development draft, 2026-12-18. **MEASURED** on Linux: 88 tests passed:

```sh
PYTHONPATH=scripts python3 -B -m unittest test_receipt_intake test_intel_wheel_lock \
  test_offline_desktop_capture test_receipt_attempt test_receipt_jobs test_stage_receipt_pair \
  test_desktop_preflight test_check_intel_pins test_native_checkout test_check_checkout_bytes test_intel_build_input
```

The command exercises modeled host and API controls. It is not a collection run. See the
[tracked file replay](docs/checkout-bytes.md) and [PyPI source comparison](docs/intel-build-input.md)
for real inputs. **NOT MEASURED:** native installation, wheel loadability or final signed parity.

## Earlier fixture evidence

Development checkout, 2026-12-17. All inputs below are first-party synthetic fixtures.
Run from the repository root on Linux x86-64. Numbers are **MEASURED** unless marked otherwise.
No model calls, external samples or live customer inputs. These are regression comparisons,
not independent statistical samples or protection percentages.

## Publisher and release replay

**MEASURED · Linux x86-64 · development patches only.** Start in a clean disposable checkout
with the listed review commits available. This combines patches, not PR merges. Use Bash,
Node (observed v24.22.3) and an isolated Python environment (observed 3.12.16) with
`scripts/signed-linux-requirements.txt` installed using `--require-hashes` plus `jsonschema`.
Check that `python -I` can load `cryptography` (observed 51.0.1).

```bash
set -euo pipefail
base=178c5e0260d52e3fe95985bc2f8005f127d680de
test "$(git rev-parse HEAD)" = "$base"
test -z "$(git status --porcelain)"
for head in 3946a87 20d2fab 569a936 dabd90f 3832c3b b019835 8418bf0; do
  git diff --binary "$base...$head" | git apply --3way --index
done
test "$(git write-tree)" = a800691cd0ec3ca2b93655881c3de810298463c5
for suite in archive_contract release_workflow install_signed signed_desktop verify_release release_metadata; do
  python "scripts/test_${suite}.py"
done
python scripts/check-docs-links.py
python scripts/validate-schemas.py
```

| Offline suite | MEASURED tests passed | Scope |
|---|---:|---|
| `archive_contract` | 4 | Same inventory, different signer, embedded key and publisher pin |
| `release_workflow` | 20 | Asset allowlist, link refusals, optional signing and workflow policy |
| `install_signed` | 12 | Linux installer controls, no execution of installed files |
| `signed_desktop` | 37 | Simulated desktop branches and filesystem controls on Linux |
| `verify_release` | 16 | Local curl double, metadata and detached policies before smoke |
| `release_metadata` | 21 | Offline signed metadata, time window, version and revocation |

MEASURED: 110 test executions, zero skips; 193 schema checks, zero failures; no broken local
links. These are regression counts, not independent samples or a protection score.
**NOT MEASURED together:** Rust, Java, .NET, native desktop installation, signing a public release
or downloading live release binaries. See [separate branch CI](docs/project/ENGINEERING-STATUS.md#publisher-review).


## Python verifier rejection cost

Development replay, 2026-12-18 · Linux x86-64, CPython 3.12.16 · AgentRun/OpenAI, not Nexus.
**MEASURED** once per checkout: on `53539cd` the oversized malformed array below produced
50,000 issues and 13,569,429 peak traced bytes. With the array limit it produced one issue
and 746,900 peak traced bytes. This measures Python allocations during parsing after input
construction, not RSS, valid-manifest throughput or a worst-case memory bound. The JSON
decoder still materializes the array. Run from each checkout in a fresh interpreter:

```sh
python - <<'PY'
import sys,tracemalloc,json
sys.path.insert(0,'integrations/python-verifier')
import verify_manifest as verifier
raw=json.dumps(dict(schema_version='1.0',algorithm='sha256',files=[None]*50000,file_count=50000,total_bytes=0)).encode()
issues=[]
tracemalloc.start()
verifier._parse_manifest(raw,issues)
print('peak',tracemalloc.get_traced_memory()[1], 'issues', len(issues))
PY
```

## Development replays

The [expanded offline summary](docs/testing.md#offline-release-summary) adds provenance and checkout harness tests. **MEASURED** on Linux: `python scripts/test_offline_release_evidence.py` passed 7 reporting controls. Do not compare the earlier suite count below as if coverage were unchanged.

**Historical measurement** Linux x86-64, Python 3.12.16 virtual environment on the offline evidence branch: `python scripts/offline_release_evidence.py` ran 110 tests without skips or failures; `python scripts/test_offline_release_evidence.py` passed 4 runner tests. No live release fetched; native desktop execution **NOT MEASURED**.

Use the linked PR head for each command. These are separate development results, **not** release gates passed on one build.

| Review | Reproduce from that checkout | What the result shows |
|---|---|---|
| [Rust Wasm](https://github.com/dolev159/Nrea/pull/41) | `python scripts/rust-wasm-check.py` | MEASURED: 13/13 fixture cases per build in both V8 and Wasmtime. With debug information disabled, 3,871 bytes became 474 and six debug sections became zero. The name section remained. No reconstruction measurement. |
| [Unity](https://github.com/dolev159/Nrea/pull/43) | `node --test fixtures/unity-demo/assetbundles/test-fixture.mjs` | Receipt consistency between the original editor summary and scan reports. Not a fresh build, bundle rehash or scene load. |
| [Archive inventory](https://github.com/dolev159/Nrea/pull/45) | `python scripts/test_archive_contract.py -v` | MEASURED: three tests passed. Node and Python each verified six files after manifest reordering and identified both swapped files in the packaging control. |

For CLI behavior review the [first-run test](https://github.com/dolev159/Nrea/pull/42) and
[config example](https://github.com/dolev159/Nrea/pull/44). After integration, rerun `cargo test --workspace` on the combined tree.

## Signed SDK integration

MEASURED on Linux in a disposable checkout, **not a merge or a release**. Start at
`e5113177446182e793bfd290c4271cbc6377e1ff`. The [review list](docs/AI-DISCLOSURE.md#signed-sdk-review)
records the PR heads in application order. These commands reconstruct the tested tree in a clean
checkout with those commits and their merge bases available. Stop if a revision is missing or
the resulting tree differs. Do not run in a working directory containing local changes.

```bash
set -euo pipefail
base=e5113177446182e793bfd290c4271cbc6377e1ff
test "$(git rev-parse HEAD)" = "$base"
test -z "$(git status --porcelain)"
for head in e08f5dd ead5543 f2307d5 85dc386 5952dec 1328981 0375da4 a9d8a4c 67a4c2f 50d5254 6257600 8d3b133 be1195a 9e1f4c9 a5da425; do
  git diff --binary "$base...$head" | git apply --3way --index
done
test "$(git write-tree)" = 96e9ec6e053b075bf4ffe2ec491cc298f40caed1
```

Use Bash, Node, Python with `cryptography` and `jsonschema`, and no built CLI for this replay.
Run the following commands from the repository root. Counts are test cases, not trial samples.

| Command | MEASURED result |
|---|---|
| `bash scripts/sdk-interop.sh --portable` | Signed inventory (including required-mode rejection without a pin) and five archive tests passed. |
| `python3 scripts/test_verify_all.py` and `python3 scripts/test_sdk_interop.py` | Five and six harness tests passed, respectively. |
| `python3 scripts/test_manifest_bytes.py` | Both SDK serializers matched the empty and nested snapshots. |
| `python3 scripts/test_mobile_archive_contract.py` | Both mobile adapters retained coverage and findings across all tested ZIP layouts. |
| `python3 scripts/test_pack_update.py` | Only matching pack, inventory and signature combinations passed for each SDK. |
| `python3 scripts/test_verifier_options.py` | Two argument-handling tests passed. |
| `node integrations/javascript/signed-demo.mjs` | PASS → REJECT → PASS. |
| `node --test integrations/javascript/{signed-demo,verify-manifest}.test.mjs` | 23 passed, 2 Rust comparisons skipped. |
| `python3 -m unittest integrations/python-verifier/test_verify_manifest.py` | 18 passed, 2 Rust comparisons skipped. |
| `python3 scripts/validate-schemas.py` | 191 checked, zero failures. |

**NOT MEASURED on this combined tree:** Rust and JDK interoperability, macOS, real devices,
production signing and update freshness. Do not treat skipped checks or a signature alone as approval.

## Release review replay

**MEASURED** on Linux, 2026-12-18. Base `1ebd7dbb0583eea64be5b7be4396712898830cc4`.
Apply the following branch diffs in order to a disposable checkout of that base, not a release.
Each CI link covers **only** the named PR. No PR was merged to produce this replay.

| Review | Head | Hosted check |
|---|---|---|
| [Ledger checkpoint](https://github.com/dolev159/Nrea/pull/81) | `3fc783e4bcfc8cc4098a23d768b71b9a9b090f80` | [Python](https://github.com/dolev159/Nrea/actions/runs/50182679576/job/154759395699) |
| [Publisher control](https://github.com/dolev159/Nrea/pull/82) | `21756cafd1c689ba416a6717a018a6ab3064c172` | [macOS smoke](https://github.com/dolev159/Nrea/actions/runs/50189391993/job/154782484285), not the proposed Intel job |
| [Signed parser](https://github.com/dolev159/Nrea/pull/83) | `627ae6602806d479fd56442d4c6c342cbed8aa6f` | [Rust](https://github.com/dolev159/Nrea/actions/runs/50185773705/job/154770003924) |
| [JAR read accounting](https://github.com/dolev159/Nrea/pull/84) | `7e6cef75c24623b41d2dd5b0be68a99c64faf2ea` | [Rust](https://github.com/dolev159/Nrea/actions/runs/50186584714/job/154772792933) |
| [Platform headers](https://github.com/dolev159/Nrea/pull/85) | `316d8304f38cab12b5b55b07f5fdf10ccd4aba47` | [Python](https://github.com/dolev159/Nrea/actions/runs/50187999023/job/154777688389) |

With those objects fetched, use `git diff "HEAD...$head" | git apply --3way --index` per row,
keeping HEAD fixed at the base. Use an activated CPython 3.12 virtual environment with
`jsonschema` and [pinned dependencies](scripts/signed-linux-requirements.txt). From the root:

```sh
python -m unittest discover -s scripts -p 'test_*release*.py'
(cd scripts && python -m unittest test_signed_desktop test_install_signed test_native_checkout)
python scripts/check-docs-links.py
git apply --check docs/proposals/native-checkout.patch
```

The suites passed 69 and 59 tests respectively, with no skips. Links and proposal applicability
passed. **MODELED:** desktop selection. **NOT MEASURED:** combined Rust checks (local toolchain
unavailable), Intel Mac or Windows runtime, real publisher authentication or a live release. Rerun
all gates on the owner's reviewed integration commit; do not sum CI runs as additional test cases.

## Native checkout controls

[Reproduction and limits](docs/proposals/native-checkout.md): the Linux controls test the smoke
harness, **not** a Windows or Intel Mac runtime. Record native job URLs and binary digests separately.

## Signed desktop handoff

**MEASURED** on Linux x86-64, 2026-12-18, [draft snapshot](https://github.com/dolev159/Nrea/commit/d88c6e3ac8151fc593b56b3b5d00572698a2b77f),
not the published CLI. From that checkout, activate a Python 3.12 virtual environment with
`scripts/signed-linux-requirements.txt` installed using `--require-hashes --only-binary=:all:`
and `jsonschema`. Run these independently:

| Command | Observed result |
|---|---|
| `python scripts/offline_release_evidence.py` | 181 passed, 3 Windows-only skips, no failures. `complete: false` is intentional; do not treat this as a passing release gate. |
| `python scripts/test_native_checkout.py` | 18 passed; desktop collection modeled |
| `python scripts/test_release_provenance.py` | 7 passed, including metadata replacement |
| `python scripts/test_jdk_fixture_contract.py` | 5 passed; not a full JDK replay |
| `python scripts/validate-schemas.py` · `python scripts/check-docs-links.py` | 193 schema checks, no failures; no broken local links |

Hosted evidence on this revision: [Rust](https://github.com/dolev159/Nrea/actions/runs/50229153639/job/154914773020),
[macOS smoke](https://github.com/dolev159/Nrea/actions/runs/50229153639/job/154914773437),
[schemas and secrets](https://github.com/dolev159/Nrea/actions/runs/50229153639/job/154914772611).
Local Rust toolchain unavailable. **NOT MEASURED:** Windows x64 and Intel Mac signed installations.

1. Review [capture](https://github.com/dolev159/Nrea/pull/97) and the native dependency pins.
   Stop on missing Intel wheels. Use trusted checkout builds only, never downloaded executables.
2. Save original receipts and independent logs. Follow the [build pin](https://github.com/dolev159/Nrea/pull/99)
   with the approved commit, release run, keys, floor and exact final files. Keep receipts private.
3. Check [provenance](https://github.com/dolev159/Nrea/pull/98) and [ledger](https://github.com/dolev159/Nrea/pull/100)
   boundaries. A ledger match is not release authentication. Verify revocations and freshness independently.

## Toolchain evidence by release decision

Source snapshot `3da35e1891bad87a96df9eb561641b35eea28d0f`. These are **prior measurements**
from separate replays, not a fresh run on the snapshot. Use the [platform decisions](docs/project/ENGINEERING-STATUS.md)
for open work. A toolchain build is not an installation test.

| Decision | Recorded fixture evidence | Do not infer |
|---|---|---|
| Does the native interface match policy? | [Windows DLL exports](benchmarks/raw/native-exports-demo/windows-contract.json), [Rust shared-library calls](benchmarks/raw/rust-abi-demo/replay.json) | Windows loader behavior or general ABI compatibility |
| What survived compilation? | [ELF link indicators](benchmarks/raw/native-demo/elf-link-policy.json), [Mach-O objects](benchmarks/raw/macho-audit-demo/toolchain.json), [WASM metadata](benchmarks/raw/js-protect-demo-wasm/metadata-replay.json) | Effective process permissions, Apple signing or source secrecy |
| Does the mobile package expose build markers? | [Compiled Android manifest flags](benchmarks/raw/android-demo/aapt2.json), [Hermes canaries and maps](benchmarks/raw/hermes-demo/replay.json) | Store delivery, Metro integration or device execution |
| Is the package ready for review? | [Wheel RECORD and pin](benchmarks/raw/python-demo/wheel-replay.json), [npm inventory](benchmarks/raw/npm-demo/replay.json), [web asset integrity](benchmarks/raw/web-demo/sri-vite.json) | Publisher identity, install safety or browser enforcement |

## Android compiler replay

Development checkout, separate from the snapshot above: [D8 metadata and bundle validation](benchmarks/raw/android-demo/d8.json) · [commands and boundaries](docs/android-auditing.md#d8-and-bundletool-replay). The APK and AAB share one DEX per variant; they are not independent samples. The self-test ran on the JVM, not Android.

## What disappears when decisions leave the client?

[Task manifest](benchmarks/tasks/server-isolation.json) · [Embedded results](benchmarks/raw/server-isolation-demo/markers/client-insecure-example.json) · [Thin results](benchmarks/raw/server-isolation-demo/markers/client.json)

The observer receives only the indicated client directory, not the server, answers or API access.
Each contains one JS module. The clients already existed; NREA did not transform one into the other.

| Exact, case-sensitive text probes | Embedded | Thin | Why it matters |
|---|---:|---:|---|
| R1–R6: four price declarations and two rank table declarations | 6/6 | 0/6 | Selected rule text is absent from the thin client. |
| P1–P2: shared input names | 2/2 | 2/2 | An empty input must not look like successful removal. |
| N1: server quota declaration | 0/1 | 0/1 | Scanning the whole demo would include the server. |

Python 3.12.16, Node v24.22.3. Use the offline evaluator's **ground_truth_present** field for
exposure. Its `passed` field instead checks agreement with the hand-written regression expectations
(9/9 for each client). They are not model answers. Task, answer and input hashes are in each JSON.

```bash
set -eu
out=$(mktemp -d)
for variant in client-insecure-example client; do
  root="fixtures/server-isolation-demo/$variant"
  python3 scripts/evaluate-offline.py --require-match --tasks benchmarks/tasks/server-isolation.json \
    --answers "benchmarks/tasks/server-isolation/$variant.json" --release "$root" \
    --artifacts "$root" --out "$out/$variant.json"
  python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); a=r["precomputed_artifacts"]; assert r["passed"]==r["total_tasks"]==9 and a["file_count"]==1 and not (a["truncated"] or a["entry_errors"] or a["listing_errors"]) and a["total_bytes"]==a["total_bytes_hashed"]; print([t["id"] for t in r["results"] if t["ground_truth_present"]])' "$out/$variant.json"
done
node --test fixtures/server-isolation-demo/test.mjs
```

**Development regression:** `python3 scripts/test_offline_eval.py ClientExposureRegression`
checks both clients against these recorded inputs, using the current evaluator's complete
`release_inventory`. MEASURED: each of seven separate thin-client mutations with one added rule
or server marker fails exactly that expectation (exit 1); unrelated text fails both shared
controls. A zero-byte module now stops scoring (exit 2), superseding the earlier behavior below.
The historical reports predate `release_inventory`; they are not rewritten by this test.

Both reports repeated identically excluding `generated_utc` and `wall_clock_seconds`. Independent
byte matching agreed with every oracle verdict. On temporary thin-client copies, appending the R1 or
N1 literal failed that expectation; an empty module failed both P checks. The server demo passed
28/28 tests. Renaming or reformatting a declaration can fool a literal check. API inference,
functional reconstruction and human resistance are **NOT MEASURED**. See [server isolation](docs/server-isolation.md).

## Can a source path return at link time?

[ELF measurements](benchmarks/raw/native-demo/path-remap/measurement.json) · [Functional log](benchmarks/raw/native-demo/path-remap/functional.txt) · [Test vectors](fixtures/native-demo/tests/test-quote.sh)

Zig 0.14.1, Linux x86-64. Compare two synthetic build directories under the same temporary parent,
same SDK and same source. Each cell counts files containing **either exact absolute source root**.

| Build | Objects | Linked ELF | Identical ELF hashes across roots? |
|---|---:|---:|---|
| Debug build | 2/2 | 2/2 | No |
| Remap during compilation, link in source root | 0/2 | 2/2 | No |
| Same remapped objects, link from shared neutral directory | 0/2 | 0/2 | Yes, within this run |

All six executables passed the fixture tests and cross-binary comparison. `.text` hashes matched;
all `quote.c` compilation units retained 376 line-table rows. **The stage path remained in both
staged files and the SDK path in all six.** Use non-sensitive build, SDK and staging paths. Check
the final distribution, not just the intermediate object. This is not a path-free build or proof of
cross-machine reproducibility: a separate temporary SDK installation produced a different object hash.

```bash
set -eu
work=$(mktemp -d)
mkdir "$work/stage"
for label in agent-alpha agent-bravo; do
  mkdir "$work/$label"
  cp fixtures/native-demo/src/quote.c "$work/$label/"
  (
    cd "$work/$label"
    for variant in original remapped; do
      export ZIG_GLOBAL_CACHE_DIR="$work/global-$label-$variant" ZIG_LOCAL_CACHE_DIR="$work/local-$label-$variant"
      opt=()
      if [ "$variant" = remapped ]; then opt=("-ffile-prefix-map=$PWD=."); fi
      zig cc -O2 -g "${opt[@]}" -c quote.c -o "$variant.o"
      zig cc "$variant.o" -o "$variant"
    done
    cp remapped.o ../stage/quote.o
    cd ../stage
    export ZIG_GLOBAL_CACHE_DIR="$work/global-stage" ZIG_LOCAL_CACHE_DIR="$work/local-stage"
    zig cc quote.o -o quote
    cp quote "../$label/staged"
  )
done
bash fixtures/native-demo/tests/test-quote.sh "$work"/agent-{alpha,bravo}/{original,remapped,staged}
cmp "$work"/agent-{alpha,bravo}/staged
for file in "$work"/agent-{alpha,bravo}/{original.o,remapped.o,original,remapped,staged}; do
  python3 -c 'import pathlib,sys; data=pathlib.Path(sys.argv[1]).read_bytes(); print(pathlib.Path(sys.argv[1]).name, any((sys.argv[2]+"/agent-"+name).encode() in data for name in ("alpha","bravo")))' "$file" "$work"
done
```

For the additional ELF fields use pyelftools 0.33: SHA-256 over `.text` section data, read
`DW_AT_comp_dir` on the `quote.c` unit, and count line-program entries with non-null state.
The two staged links intentionally share a cache; the direct links use separate caches. This
compares complete recipes, not the isolated causal effect of one flag. Debugger UX and runtime
overhead **NOT MEASURED**.

### Automated ELF replay

From a trusted Linux x86-64 checkout, use an isolated Python environment. The requirements
pin the measured Linux wheels by hash. The script compiles and executes only the first-party
`quote.c` fixture in temporary directories, checks its ELF and DWARF data, and invokes the
existing [functional and equivalence tests](fixtures/native-demo/tests/test-quote.sh).

```bash
python3 -m pip install --only-binary=:all: --require-hashes -r scripts/native-path-requirements.txt
python3 scripts/test_native_path_replay.py
python3 scripts/native_path_replay.py
```

[MEASURED replay](benchmarks/raw/native-demo/path-remap/stage-replay.json), Zig 0.14.1 and
pyelftools 0.33. The original and compile-only remapped links exposed the source path in
2/2 files each. Linking the same remapped objects from two different staging directories
exposed the source path in 0/4 files, **but the staging path in 4/4**. Each stage produced
identical binaries across the two source roots; changing stage and its cache changed the hash.
All 8 binaries exposed the SDK path, passed the functional suite and shared a `.text` hash
and 376 line-table rows for `quote.c`. SDK visibility is recorded, not required to pass.
These are exact byte probes, not a search for every path or a reproducible-build guarantee.
A changed toolchain may remove a positive control; investigate before updating the test.
The [CI patch](docs/proposals/native-path-replay.patch) is a proposal only.

### Desktop path replay

From the same Linux environment, run `python3 scripts/test_desktop_path_replay.py` and
`python3 scripts/desktop_path_replay.py`. The [replay](scripts/desktop_path_replay.py) cross-links
only the first-party quote fixture with Zig CC, keeping debug information. Each target uses two
source directories, then repeats each build with `-ffile-prefix-map=<build-root>=.` and finally
copies **source** to a neutral stage before compiling and linking with the map. Caches are
separate by build root. No binaries or private symbols are uploaded.

[MEASURED: 18 builds](benchmarks/raw/native-demo/path-remap/desktop.json). Counts are files
containing the exact source root as contiguous bytes, not independent trials.

| Output | Original | Remapped | Staged + remapped |
|---|---:|---:|---:|
| Mach-O executables (x86-64 and arm64) | 4/4 | 0/4 | 0/4 |
| Windows x86-64 PE | 0/2 | 0/2 | 0/2 |
| Windows x86-64 PDB | 2/2 | 2/2 | 0/2 |

The objects followed the Mach-O and PDB patterns respectively. Both staged PDBs and their
objects still contained the stage path. Keep symbols private and use non-sensitive stage names.
The Windows executable still referenced `quote.pdb`. Within each target the linked code section
hash stayed constant; whole-file reproducibility, other encodings, native execution, MSVC,
Apple Clang and signing are **NOT MEASURED**. The [CI proposal](docs/proposals/native-path-replay.patch)
is not an active job. AgentRun / OpenAI Codex assistance, not Nexus usage evidence.

## Can Python keep working without the build prefix?

[Original](benchmarks/raw/python-demo/path-remap/original.json) · [Remapped](benchmarks/raw/python-demo/path-remap/remapped.json) · [Before tests](benchmarks/raw/python-demo/path-remap/original-test.txt) · [After tests](benchmarks/raw/python-demo/path-remap/remapped-test.txt)

CPython 3.12.16, Node v24.22.3, same module, checked-hash mode. The synthetic absolute prefix
triggered `NREA-PY-011` (1 → 0); `NREA-PY-002` remained (1 → 1). Module size: 1,623 → 1,608 bytes.
Both variants passed 10/10 self-checks and repeated compilations matched byte for byte. This tests
a single sourceless module, not a packaged application. Bytecode remains inspectable.

```bash
set -eu
work=$(mktemp -d)
src=fixtures/python-demo/app-src
for variant in original remapped; do
  dir="$work/$variant"
  mkdir -p "$dir/src"
  cp "$src/src/pricing_engine.py" "$dir/src/"
  cp "$src/app.py" "$dir/"
  prefix=/build/nrea-demo
  if [ "$variant" = remapped ]; then prefix=.; fi
  python3 -m compileall -q -b -f --invalidation-mode checked-hash -d "$prefix" "$dir/src"
  mv "$dir/src/pricing_engine.pyc" "$dir/"
  python3 -B "$dir/app.py" --self-test
  node integrations/python/scan-python.mjs "$dir/pricing_engine.pyc" --fail-on none --json "$work/$variant.json"
  python3 -m compileall -q -b -f --invalidation-mode checked-hash -d "$prefix" "$dir/src"
  cmp "$dir/pricing_engine.pyc" "$dir/src/pricing_engine.pyc"
done
```

`--fail-on none` collects both variants, including the expected finding. Reject missing reports,
uninspected files or unexpected rule sets when comparing. Remove temporary directories after review.
For earlier experiments see [benchmark results](docs/benchmark-results.md) and [methods](docs/benchmark-methodology.md).

## Desktop and writer replay

2026-12-18 · AgentRun / OpenAI Codex, not Nexus. Review only, not a release or approval.
The [validation draft](https://github.com/dolev159/Nrea/pull/94) included the publisher file,
review gates and offline summary at `4b2014b`, then the following proposals at `60f4be8`:

- [Native host checks](https://github.com/dolev159/Nrea/pull/104), [manual collection proposal](https://github.com/dolev159/Nrea/pull/105) and [pinned ZIP transport](https://github.com/dolev159/Nrea/pull/108). These do not supply native receipts.
- [Key and floor identity](https://github.com/dolev159/Nrea/pull/106) and [digest input identity](https://github.com/dolev159/Nrea/pull/107). Use private, stable directories throughout verification.

**MEASURED** on `60f4be8`: hosted [Rust](https://github.com/dolev159/Nrea/actions/runs/50235815830/job/154936443475), [macOS](https://github.com/dolev159/Nrea/actions/runs/50235815830/job/154936444927), [schemas](https://github.com/dolev159/Nrea/actions/runs/50235815830/job/154936443753), [secret scan](https://github.com/dolev159/Nrea/actions/runs/50235815842/job/154936443549) and [dogfood](https://github.com/dolev159/Nrea/actions/runs/50235815863/job/154936442974) passed. The macOS job does not prove native Intel installation.

To reproduce the separate Linux writer replay, start with a clean disposable checkout of
`60f4be81eedd6f285f3744436b00d01b3eb43fe3` containing the review objects. Use CPython 3.12
with the signed Linux hash pins and `jsonschema` in an activated virtual environment.
Apply the [ledger](https://github.com/dolev159/Nrea/pull/109) and [floor](https://github.com/dolev159/Nrea/pull/110) deltas, without changing any published branch:

```bash
set -eo pipefail
base=53539cd736c1835c3de7d1fa0f384cd04ce5c893
for head in 6de48a97684fd05adc952e8e65b2aeae23159ad7 0b700fdc4671e89bb5a8bef18151601d68b9ceab; do
  git diff "$base...$head" | git apply --3way
done
test "$(git write-tree)" = 499b59f1695543b3184440640a68a77988f8c5ac
python scripts/test_receipt_dispatch.py
python scripts/test_stage_receipt_pair.py
python scripts/test_offline_release_evidence.py
python scripts/validate-schemas.py
python scripts/offline_release_evidence.py
```

**MEASURED** Linux x86-64: the last command ran 223 tests on the draft alone and 228 with
the writer deltas. Both returned exit 1, `complete: false`, 3 Windows PowerShell skips,
0 failures and 0 errors. Do not add the two runs. Separately on the latter tree the dispatch,
transport and reporter tests passed 4, 6 and 7 controls respectively; schema validation
checked 193 with 0 failures. **NOT MEASURED**: hosted CI on this local combination,
Windows x64 or Intel Mac signed installation, production signatures, protection gains or cost.
