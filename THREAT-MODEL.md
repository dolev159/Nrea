# Release review: trust boundaries

Use the [full model](docs/threat-model.md) for threat IDs. For a release, make these decisions in order:

| Boundary | Required evidence | Stop if |
|---|---|---|
| Build → staged copy | Read-only input, reviewed policy, complete walk, separate private archive; inspect final files after linking. | Config is untrusted, coverage is incomplete, or a real secret is found. Rotate exposed credentials. |
| Staged copy → distribution | [Trusted public key and signed manifest](docs/provenance.md), verified provenance and negative tamper cases. | A key supplied only by the download is treated as trusted. A sibling checksum alone does not authenticate a publisher. |
| Distribution → client | Validate platform and update policy separately. Use the [signed binary set and trusted floor](docs/release-verification.md#publisher-signature-and-rollback-floor) when available. The [offline Linux installer](docs/installation.md#offline-signed-install-on-linux) records a local floor. Keep an independent floor for recovery from lost or restored state. | File integrity is being interpreted as proof of version freshness, runtime integrity or server authorization. |
| Client → server | Keep signing keys, entitlement and pricing decisions server-side. [Check both client designs](EVIDENCE-INDEX.md). | An absent string, encrypted asset or model timeout is treated as proof of secrecy. |

**Release labels:** a binary and matching checksum can both carry the wrong platform name.
The [proposed collector test](https://github.com/dolev159/Nrea/pull/85) checks header fields on
the copied set. This cannot establish the program's identity, its runtime behavior or whether a
trusted release is current. Obtain a [ledger checkpoint](https://github.com/dolev159/Nrea/pull/81)
independently; accepting a head supplied by the same bundle adds no independent freshness evidence.

**Packaging control:** swapping two packaged files preserves the total size and file count.
The signature on the unchanged manifest can still be trusted. Require successful verification
of the actual files **and** a trusted signature, as demonstrated by the
[archive inventory replay](https://github.com/dolev159/Nrea/pull/45).

[Native CI](docs/proposals/native-checkout.md) uses disposable test keys. A checkout digest
binds the test to local bytes, not a publisher, OS code signature or public release.

Work only on authorized fixtures. No interference with inspection or accessibility tools. A clean
scan can miss changed syntax; a path-like literal can also be benign. Inspect actual findings and
completeness before gating. The local provenance envelope is not a hosted builder identity.
