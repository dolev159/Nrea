# JavaScript / Node integration

`scan-release.mjs` is a zero-dependency Node 24+ wrapper that runs `nrea scan` on a release directory and fails the process when findings reach a severity threshold. It is meant for CI or npm `prepublishOnly` / `postbuild` scripts.

## Requirements

- Node 24+ (uses `node:` imports and modern syntax; no `npm install` needed).
- The `nrea` CLI binary, either on `PATH` or via `NREA_BIN` / `--nrea-bin`.

## CLI contract

The wrapper invokes the Nrea CLI as:

```sh
nrea scan <release-dir> --profile <profile> --json <report.json> --fail-on <severity>
```

(`--fail-on` is omitted when the wrapper threshold is `none`.) It reads the JSON report written by `--json`: a `findings` array (or `issues` / `results` / `vulnerabilities` / `items`, or a top-level array). Each finding's severity comes from `severity`, `level`, `risk` or `priority`. Recognized levels: `info`, `low`, `medium`, `high`, `critical` (plus `informational`, `note`, `moderate`, `warn`, `warning`, `error`, normalized to the CLI's five levels before `--fail-on` is passed).

- If the report is parsed, the wrapper enforces the threshold from the report: it fails when any finding is at or above the threshold (unknown severities fail conservatively unless the threshold is `none`). The CLI's own policy-gate exit (`1`) is not double-counted; CLI usage/IO errors (exit `>= 2`) always fail.
- With `--fail-on-severity none`, the wrapper is report-only: it omits `--fail-on` and never fails on findings, but still fails on CLI errors (`>= 2`) or a missing/unparseable report.
- If the report is missing or unparseable, the wrapper prints a warning and falls back to the CLI exit code (any non-zero exit fails; exit `0` passes).

If your `nrea` build uses different flags or report keys, adjust `cliArgs` / `FINDING_KEYS` near the top of the script.

## Usage

```sh
# Uses NREA_BIN if set, otherwise "nrea" on PATH
node integrations/javascript/scan-release.mjs fixtures/javascript-demo \
  --profile standard \
  --fail-on-severity high \
  --output nrea-report.json

# Explicit binary
node integrations/javascript/scan-release.mjs dist/release \
  --nrea-bin ./target/release/nrea --profile hardened --fail-on-severity medium
```

Options:

| Option | Default | Description |
|---|---|---|
| `--profile` | `standard` | `audit`, `standard` or `hardened` |
| `--fail-on-severity` | `high` | `info`, `low`, `medium`, `high`, `critical`, or `none` (report-only) |
| `-o`, `--output` | temp file | Path for the JSON report; any existing file at that path is replaced before the run (temp file deleted after the run if omitted) |
| `--nrea-bin` | `$NREA_BIN` or `nrea` | CLI binary path |

Exit codes: `0` pass, `1` findings at/above threshold or `nrea` failed, `2` usage error or CLI could not be started.

## Example package script

```json
{
  "scripts": {
    "release:check": "node integrations/javascript/scan-release.mjs dist/release --profile standard --fail-on-severity high --output nrea-report.json"
  }
}
```

---

# Artifact verifier (`verify-manifest.mjs`)

`verify-manifest.mjs` is a zero-dependency Node >= 20 module/CLI that verifies a
protected artifact directory (`nrea-manifest.json` and, when present,
`nrea-manifest.sig.json`) at runtime or build time. It uses Node's built-in
`node:crypto` Ed25519 support (`verify(null, data, publicKeyObject, signature)`
with a raw 32-byte key wrapped in a DER SPKI prefix), so no external packages
are needed.

What it checks:

- `nrea-manifest.json` is present, parseable, and uses `schema_version` `"1.0"`
  and `algorithm` `"sha256"`.
- Manifest paths are relative, forward-slash, and free of traversal (`..`,
  absolute paths, backslashes, drive letters); duplicates are rejected.
- Every listed file exists, matches its recorded size and SHA-256, and no
  unexpected files are present. Root-level `nrea-*` metadata files (such as
  `nrea-actions.json`, `nrea-manifest.json`, `nrea-manifest.sig.json`) are
  excluded from the walk.
- When `nrea-manifest.sig.json` is present: `algorithm` is `ed25519`,
  `manifest_sha256` matches the SHA-256 of the canonical manifest bytes (sorted files,
  recomputed counts, fixed field order, pretty JSON + trailing newline — matching
  `nrea verify`/Java/Python verifiers), and the Ed25519 signature verifies over those
  canonical bytes with the embedded public key. A reformatted manifest with matching
  counts/totals and identical canonical content still verifies; mismatched
  `file_count`/`total_bytes` or any canonical field change fails.
- When `--public-key` is supplied, the embedded key must equal the trusted key
  and the signature must verify; otherwise `signature_trusted` is `false` and
  verification fails. Without `--public-key`, a valid signature is reported as
  `signature_ok: true` but `signature_trusted: null` (integrity is proven,
  authenticity is not).

## CLI usage

```sh
node integrations/javascript/verify-manifest.mjs <artifact-dir> \
  [--public-key <hex-or-json-file>] [--require-signature] [--json]
```

| Option | Description |
|---|---|
| `--public-key <spec>` | Trusted Ed25519 public key: 64-char hex, or path to a JSON public key file with a `public_key` field (e.g. from `nrea keygen --public-out`) |
| `--require-signature` | Require a valid signature and a trusted `--public-key` (development checkout) |
| `--json` | Print the report as JSON |
| `-h`, `--help` | Show help |

Exit codes: `0` verified, `1` verification failed, `2` usage or IO error.

Example JSON report fields (mirrors `nrea verify`):

```json
{
  "schema_version": "1.0",
  "ok": true,
  "manifest_present": true,
  "manifest_ok": true,
  "signature_present": true,
  "signature_ok": true,
  "signature_trusted": true,
  "files_expected": 2,
  "files_verified": 2,
  "files_missing": 0,
  "files_modified": 0,
  "files_unexpected": 0,
  "issues": [],
  "notes": []
}
```

`issues` entries are `{ "kind", "path", "detail" }` with kinds `manifest_invalid`,
`missing`, `modified`, `unexpected`, `signature_invalid`, `signature_untrusted`, `unsigned`.

## Programmatic use

Save as `check-release.mjs` at the repository root. Run
`node check-release.mjs ./staged ./public.json` with a public key obtained
independently of the release. Requiring a signature alone does not pin its signer.

```js
import { verifyArtifact } from "./integrations/javascript/verify-manifest.mjs";

const [artifact, publicKey] = process.argv.slice(2);
if (process.argv.length !== 4 || !artifact || !publicKey?.trim()) {
  console.error("usage: check-release.mjs ARTIFACT PUBLIC_KEY");
  process.exit(2);
}

const report = verifyArtifact(artifact, { publicKey, requireSignature: true });
if (!report.ok || report.signature_trusted !== true) {
  console.error(report.issues);
  process.exit(1);
}
```

The CLI only runs when the file is invoked directly; importing it has no side
effects.

## Tests

```sh
node --test integrations/javascript/verify-manifest.test.mjs
```

With Node alone, the suite creates an independent temporary fixture with
`node:crypto` and `JSON.stringify`. It checks the SDK, not the Rust producer.
Only explicit Rust comparisons require a build. Platform-specific link checks
also depend on filesystem permissions.

With a built `target/release/nrea` (`nrea.exe` on Windows) or `NREA_BIN` set,
the same suite uses the Rust CLI to create the fixtures and runs the extra
interoperability checks. A missing explicit `NREA_BIN` fails the suite.

Tests cover: valid signed artifact,
untrusted-key note, modified file, missing file, unexpected file, ignored root
`nrea-*` metadata, wrong trusted key, tampered signature, tampered canonical manifest
fields, reformatted manifest canonical equivalence, mismatched counts/totals
rejection, unsigned artifact with/without `--require-signature`, path traversal
rejection, and CLI exit codes `0`/`1`/`2`.

## Offline signed demo

From the repository root with Node 24+:

```sh
node integrations/javascript/signed-demo.mjs
```

This example uses the JavaScript verifier directly. No `npm install`, Rust build,
existing release, signing credentials or network connection is needed. The demo
creates an ephemeral Ed25519 signer and keeps the verification pin in memory.
It writes only in a fresh temporary directory and removes it before returning.
Do not pass a release path: this example operates only on its own data.

```text
Original: PASS — signature trusted, game.dat matches
Changed: REJECT — signature trusted, game.dat changed
Restored: PASS — signature trusted, game.dat matches
```

The middle rejection is expected: the file changed but its size and the signed
manifest did not. The demo exits successfully only for the expected sequence.
For a real release, provision the public key independently of the artifact and
check **both** `report.ok` and `report.signature_trusted === true`. For the
full CLI workflow, including staging, see the [first-run guide](../../docs/first-run.md).
