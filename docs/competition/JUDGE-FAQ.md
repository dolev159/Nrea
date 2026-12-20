# Judge FAQ

## What does NREA actually do?

It scans a release directory for accidental exposure, stages a cleaner copy, virtualizes a documented logic subset, signs an integrity manifest, and verifies that copy offline. The 60-second sample-game path is `bash scripts/demo_60s.sh ./target/release/nrea`.

## Does it make reverse engineering impossible?

No. Client-side code can still be analysed. NREA raises casual reconstruction cost and detects tampering. Secrets, license authority, entitlements, and economy rules must stay on a trusted server. See [LIMITATIONS.md](../LIMITATIONS.md) and [server-isolation.md](../server-isolation.md).

## Is `nrea ai scan` an LLM?

No. It is a deterministic exposure oracle. Live frontier LLM runs on the held-out suite are **NOT_MEASURED** in [`benchmarks/results/external-model-eval.json`](../../benchmarks/results/external-model-eval.json).

## Are the benchmark numbers independent?

The scanner corpus, scientific eval, and labeled competitor trees are first-party and synthetic. They are MEASURED regression evidence, not independent real-world accuracy.

Committed unified evidence in `benchmarks/results/`:

- Scanner corpus: 60 projects, 1,423 labeled cases, TP 817 / FP 0 / FN 0 / TN 602, F1 **1.0**. Complete scans: **59/60**. The remaining incomplete scan is intentionally truncated `wasm-delta/bin/truncated.wasm`.
- Scientific eval, three seeds / 300 programs: plaintext static **300/300**, sealed static **0/300**, runtime oracle **300/300**.
- Competitor matrix on the 17-file labeled tree: NREA category-aware F1 **0.947368**, BLA 3.10.16 all-labeled F1 **0.75**. Path-level NREA F1 1.00 on that tree is inflated by a filename advisory on `config/secrets.json`.
- Real-world public OSS: 70 licensed GitHub repositories, 349,961 files, 0 failures, 52/70 complete scans. Finding counts are not precision or recall.
- Scalability: 100,000-file median **1.382973 s**; 500 MiB median **0.722155 s**.

Charts and exact source files: [docs/charts/README.md](../charts/README.md).

## Why is category-aware F1 lower than path-level F1?

Category-aware scoring counts a hit only when the NREA rule matches the independent label. On `config/secrets.json`, `NREA-SEC-004` did not match the JSON assignment, while `NREA-ASSET-001` fired on the filename. Path-level scoring counted that as a hit. Category-aware scoring recorded a false negative. That is the honest slice.

## Did Wave 2 certify the product?

No. Wave 2 is an independent internal AI review. It is not third-party certification.

## What is the current version?

Workspace version is `2.1.0`. `nrea --version` prints `nrea 2.1.0`. This branch prepares [`v2.1.0`](https://github.com/dolev159/Nrea/releases/tag/v2.1.0). Tagging and the GitHub Release happen only after this PR merges to `main`. The currently published GitHub Latest release remains `v2.0.0` until that tag workflow finishes.

## Was a competition entry submitted?

No. [SUBMISSION.md](SUBMISSION.md) is a draft pack only.

## What remains unfixed?

Documented P2 items include best-effort debugger probes, unread Unreal compressed/encrypted payloads, and IoStore chunk unreadability. Cask Meter can report an incomplete native scan when an ELF `.gnu_debuglink` name is empty. 18 of 70 public OSS scans are incomplete because archives, nested jars, truncated WASM, or unreadable native candidates cannot be fully inspected. See [V2-ENGINEERING-BOARD.md](../V2-ENGINEERING-BOARD.md) and [`benchmarks/results/real-world-oss-summary.md`](../../benchmarks/results/real-world-oss-summary.md).

## Can I trust the HTML dashboard offline?

Yes. The report is one HTML file with inline CSS and JavaScript, no CDN, and HTML escaping for untrusted paths, rule IDs, snippets, and metadata. It works in a browser with the network disabled.
