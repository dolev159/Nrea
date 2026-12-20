# Unseen public labeling policy

This policy is independent of NREA rule identifiers and of competitor
scanner output. Labels describe whether a public path is an exposure under
a documented release-hygiene standard. Labels are frozen from file and
artifact inspection **before** `nrea`, BLA, Gitleaks, TruffleHog, Syft, or
Trivy are executed.

The dataset is unseen relative to:

- the 70-repo `benchmarks/real-world-oss/` list
- the 1,423-case first-party scanner corpus

Third-party source trees are never committed. Evidence snippets are hashed.

## Positive cases

A path is **positive** when independent inspection finds any of the following:

| Category | Positive when |
|---|---|
| `source-map` | A `.map` file whose JSON contains `version` and `mappings`, or a script with an inline `sourceMappingURL=data:` map. |
| `debug-symbols` | A `.pdb` / `.dbg` companion, or an ELF/PE/Mach-O image that still carries debug sections (`.debug_info`, `.symtab` with debug, CodeView). |
| `private-key` | PEM/OpenSSH private-key armor is present in the file bytes. |
| `dotenv-secret` | A live dotenv file (`.env`, `.env.local`, `.env.production`) assigns a non-empty value. Templates such as `.env.example` are not positives. |
| `hardcoded-secret` | Independent inspection finds a well-known credential shape: cloud access-key id, GitHub token prefix, Slack token prefix, Stripe live key prefix, Google API key prefix, or private-key armor already counted as `private-key`. |
| `source-exposure` | Human-readable application source is present (`.js` that is not `*.min.js`, `.ts`, `.tsx`, `.jsx`, `.py`, `.rs`, `.go`, `.c`, `.h`, `.cpp`, `.java`, `.kt`, `.cs`, `.gd`, `.lua`, `.hx`). |
| `archive-source` | A ZIP/JAR/APK/WHL archive contains original source entries. |
| `wasm-metadata` | A core WASM module still carries a `name` custom section. |
| `debug-posture` | Android `android:debuggable="true"` is present. |
| `dev-config` | `appsettings.Development.json` or an equivalent development settings file is present. |

Source-exposure labels on public **source checkouts** are expected. They
measure whether a scanner reports shipped source, not whether the upstream
project intended to publish a binary release.

## Negative cases

A path is **negative** when inspection finds ordinary public content:

- `LICENSE`, `COPYING`, `NOTICE`, `README*`
- package manifests and lockfiles (`package.json`, `Cargo.toml`, `go.mod`, `pyproject.toml`, `*.lock`)
- minified runtime bundles (`*.min.js`) that do not themselves embed a map
- images, fonts, and other opaque assets
- `.env.example` and other env templates
- documentation Markdown that is not a private-key or credential file

## Unsupported / incomplete

Truncated WASM, unreadable binaries, and archives that cannot be listed are
recorded as `unsupported`. Missing evidence is never classified as a clean
negative.

## Sampling

High-signal positives (maps, keys, dotenv files, debug artifacts, archives,
WASM, Android debug posture) are labeled exhaustively.

Readable source files and ordinary negatives are sampled deterministically
(sorted path order, fixed per-project caps) so the labeled set stays
reviewable. Unsampled files are recorded as unlabeled observations and are
excluded from precision/recall.

## Scoring

- A positive is a true positive only when the scanner emits a finding of a
  compatible category on that path.
- A finding of the wrong category does not convert a miss into a hit.
- A finding on a labeled negative is a false positive.
- `NREA-INT-001`, `NREA-ARCH-001`, and native export advisories are
  out-of-scope observations.
- Built-in NREA secret rules stay enabled (`scan.secret_scan = true`).
  External adapter findings (`NREA-EXT-*`) are recorded separately and do
  not count as native NREA hits.
