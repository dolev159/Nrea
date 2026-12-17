# Release Provenance and Attestation

NREA can issue a signed provenance attestation for a prepared release directory.
The attestation follows the shape of an in-toto Statement v1 with an SLSA-style
provenance v1 predicate (simplified, snake_case predicate fields, local-only),
and is signed with the same Ed25519 keys used for manifest signatures.

## What is produced

`nrea attest <dir> --sign-key <path>` writes `nrea-provenance.json` at the root
of the prepared release. `nrea-protect` already excludes root metadata files
starting with `nrea-` from the manifest, so the provenance file does not affect
manifest verification.

Envelope (`schema_version` `1.0`):

```json
{
  "schema_version": "1.0",
  "payload_type": "application/vnd.in-toto+json",
  "public_key": "<64 hex chars>",
  "statement_sha256": "<64 hex chars>",
  "signature": "<128 hex chars>",
  "statement": {
    "_type": "https://in-toto.io/Statement/v1",
    "subject": [
      {
        "name": "<release directory name>",
        "digest": { "sha256": "<sha256 of nrea-manifest.json file bytes>" }
      }
    ],
    "predicate_type": "https://slsa.dev/provenance/v1",
    "predicate": {
      "build_definition": {
        "build_type": "https://github.com/dolev159/Nrea/attest/v1",
        "external_parameters": {
          "profile": "standard",
          "policy_name": "nrea-standard",
          "tool": { "name": "nrea", "version": "<version>" },
          "manifest_sha256": "<sha256 of nrea-manifest.json file bytes>",
          "file_count": 2
        }
      },
      "run_details": {
        "builder": { "id": "nrea" },
        "metadata": {
          "invocation_id": "nrea-<32 hex chars>",
          "generated_utc": "YYYY-MM-DDTHH:MM:SSZ"
        }
      }
    }
  }
}
```

The schema is in [`schemas/provenance.schema.json`](../schemas/provenance.schema.json); committed
raw provenance envelopes named `provenance.json`, `provenance-file.json`, `nrea-provenance.json` or
`provenance-*.json` (excluding verification results) are validated by `scripts/validate-schemas.py`.
Verification results written by `--provenance-json` are validated by
`schemas/provenance-verify.schema.json`. Schema validation checks JSON shape and documented metadata
formats only; use `nrea verify --provenance` for cryptographic checks.

### What is signed

- The subject digest is the SHA-256 of the **raw bytes of `nrea-manifest.json`**
  as written by `nrea protect`. Changing the manifest file in any way, even
  whitespace, breaks the binding.
- The Ed25519 signature is computed over the compact JSON serialization of the
  `statement` object (`serde_json::to_string(&statement)`). Field order is fixed
  by the Rust struct definitions and digest maps are sorted (`BTreeMap`), so the
  canonical bytes are deterministic for a given statement.
- `statement_sha256` is the SHA-256 of those same canonical statement bytes.
- `public_key` is the hex-encoded Ed25519 verifying key that made the signature.
- No absolute local paths are stored in the statement; the subject name is the
  release directory label only.

## Commands

```sh
# 1. Generate a signing keypair (private key stays secret)
nrea keygen --out signing-key.json --public-out public-key.json

# 2. Prepare and sign the release manifest
nrea protect ./release --output ./prepared --sign-key signing-key.json

# 3. Create and sign the provenance attestation
nrea attest ./prepared --sign-key signing-key.json --json provenance-copy.json

# 4. Verify manifest + provenance with a trusted public key
nrea verify ./prepared --provenance --public-key public-key.json \
  --provenance-json provenance-verification.json
```

`nrea attest` options:

| Flag | Meaning |
| --- | --- |
| `--sign-key <path>` | Required Ed25519 private key JSON. |
| `--policy <path>` | Policy file; defaults to the `standard` profile. |
| `--profile <name>` | Profile used when `--policy` is not given. |
| `--json <out>` | Optional copy of the signed envelope. |

`nrea verify` options added for provenance:

| Flag | Meaning |
| --- | --- |
| `--provenance` | Require `nrea-provenance.json` and a trusted `--public-key`; missing, invalid or embedded-key-only (untrusted) provenance fails with exit code 1 (`provenance_invalid` or `provenance_untrusted`). |
| `--provenance-json <path>` | Write the `ProvenanceVerification` JSON result. |

`nrea verify` always prints a `provenance: OK | FAILED | none` line. Existing
manifest verification output and its `--json` report are unchanged. Without
`--provenance`, a missing provenance file is reported as `none` and does not
fail verification.

## Trust model

- **Tamper evidence, not authenticity, on its own.** A valid signature against
  the embedded `public_key` proves the statement has not changed since it was
  signed with the matching private key, but anyone can generate a fresh keypair
  and re-sign a forged release.
- **Authenticity requires a trusted public key.** Pass `--public-key <hex or
  file>` to `nrea verify`. If the trusted key does not match the embedded key,
  verification fails (`signature_trusted: false`). If no trusted key is given,
  `signature_valid` can be `true` while `signature_trusted` is `null`; with
  `--provenance`, verification now fails closed (`valid: false`,
  `provenance_untrusted`) because authenticity was requested without a trust
  anchor. Without `--provenance`, the untrusted provenance is informational only
  and does not gate `verify`.
- Verification recomputes the manifest file SHA-256 and requires it to match
  both the statement subject digest and `external_parameters.manifest_sha256`,
  recomputes the canonical statement hash and compares it to
  `statement_sha256`, and verifies the Ed25519 signature over the canonical
  statement bytes.

## Limitations

- Local, offline provenance only: it is **not** a substitute for Sigstore,
  Cosign, Rekor transparency logs, or an OIDC-backed build platform identity.
  There is no public transparency log and no remote attestation service.
- It attests what NREA observed locally at attest time (manifest digest, policy
  profile, tool version); it does not prove the build environment was
  uncompromised or that the private key was not stolen.
- The statement uses a simplified in-toto/SLSA-style JSON shape (snake_case
  predicate fields, `_type` for the in-toto type field) intended for NREA's own
  tooling rather than full compatibility with every in-toto/SLSA consumer.
- Key custody is the operator's responsibility: keep the private key outside
  release artifacts and never commit it.
