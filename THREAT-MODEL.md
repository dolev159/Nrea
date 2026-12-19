# Release review: trust boundaries

**Ledger input identity.** A path can change between inspection and open. Compare the
opened regular file with the inspected object for both verification and append. This
[check](docs/release-ledger.md#artifact-snapshots) does not serialize unrelated writers;
keep parent directories private and retain an independent head checkpoint.


**Before activation.** A valid ZIP digest does not ensure the declared member length
covers the whole receipt. A matching wheel digest does not validate its inventory. A
matching binary checksum does not prove the program starts. The [pending reviews](EVIDENCE-INDEX.md#installer-and-receipt-replay)
check those properties separately. Use trusted stationary directories: checking a file again
is not a lock, and running a staged executable is not a sandbox.

**Hosted job identity.** Match the source and head repository IDs on both the run and
artifact records. Review the ordered job steps separately: the right repository can still
run a different recipe. [Offline checks](EVIDENCE-INDEX.md#post-release-receipt-review)
assume authentic API exports; they do not authenticate edited JSON.

**Native evidence inputs.** Clean Git status can omit tracked changes under index flags.
[Compare raw bytes](docs/checkout-bytes.md) against the reviewed tree in a stationary checkout.
Trust the Git object store and builder separately. For hosted evidence retain each host's
upload digest outside the API export; [stage only matching ZIPs](docs/receipt-intake.md).
Neither digest equality nor artifact names authenticate the job or the final publisher.

Use the [full model](docs/threat-model.md) for threat IDs. For a release, make these decisions in order:

| Boundary | Required evidence | Stop if |
|---|---|---|
| Build → staged copy | Read-only input, reviewed policy, complete walk, separate private archive; inspect final files after linking. | Config is untrusted, coverage is incomplete, or a real secret is found. Rotate exposed credentials. |
| Staged copy → distribution | [Trusted public key and signed manifest](docs/provenance.md), verified provenance and negative tamper cases. | A key supplied only by the download is treated as trusted. A sibling checksum alone does not authenticate a publisher. |
| Distribution → client | Validate platform and update policy separately. Use the [signed binary set and trusted floor](docs/release-verification.md#publisher-signature-and-rollback-floor) when available. The [offline Linux installer](docs/installation.md#offline-signed-install-on-linux) records a local floor. Keep an independent floor for recovery from lost or restored state. | File integrity is being interpreted as proof of version freshness, runtime integrity or server authorization. |
| Client → server | Keep signing keys, entitlement and pricing decisions server-side. [Check both client designs](EVIDENCE-INDEX.md). | An absent string, encrypted asset or model timeout is treated as proof of secrecy. |

**Publisher policy:** a successful file comparison does not authenticate a new signer. Pin keys
out of band. Verify the resolved tag, minimum version, validity period and local revocations
before replacing the installed binary. The [offline controls](EVIDENCE-INDEX.md#publisher-and-release-replay)
do not establish the freshness of a local clock, key or revocation list.

**Release labels:** a binary and matching checksum can both carry the wrong platform name.
The [proposed collector test](https://github.com/dolev159/Nrea/pull/85) checks header fields on
the copied set. This cannot establish the program's identity, its runtime behavior or whether a
trusted release is current. Obtain a [ledger checkpoint](https://github.com/dolev159/Nrea/pull/81)
independently; accepting a head supplied by the same bundle adds no independent freshness evidence.

**Concurrent writers:** an atomic rename alone does not prevent two decisions based on the
same old state. [Test local writers](EVIDENCE-INDEX.md#desktop-and-writer-replay) for lost
ledger entries and rollback of a newer floor. After interruption, stop writers and compare
both records with independent checkpoints before retrying. A lock is not protection from a
hostile directory, another client ignoring it, or replacing the whole state directory.

**Packaging control:** swapping two packaged files preserves the total size and file count.
The signature on the unchanged manifest can still be trusted. Require successful verification
of the actual files **and** a trusted signature, as demonstrated by the
[archive inventory replay](https://github.com/dolev159/Nrea/pull/45).

**Interrupted update:** stage the pack, inventory and detached signature together. Verify the
complete staged directory against an independently provisioned key before activation. Retain the
last known-good installation on failure. A correctly signed older set can also pass; enforce a
trusted version floor separately. See the [mixed-pack control](EVIDENCE-INDEX.md#signed-sdk-integration).

[Native CI](docs/proposals/native-checkout.md) uses disposable test keys. A checkout digest
binds the test to local bytes, not a publisher, OS code signature or public release.

[Receipt review](EVIDENCE-INDEX.md#signed-desktop-handoff) has two trust decisions:
verify release bytes against independent keys and approved build identity; verify who
produced each receipt against the original job separately. A fabricated receipt can copy
a public digest. Never promote a matching hash into runner attestation. Use private,
stable directories and repeat verification if signing or packaging changes any bytes.

Work only on authorized fixtures. No interference with inspection or accessibility tools. A clean
scan can miss changed syntax; a path-like literal can also be benign. Inspect actual findings and
completeness before gating. The local provenance envelope is not a hosted builder identity.
