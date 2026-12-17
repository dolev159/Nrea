# Release security audit — objective G2

Date: 2026-12-17 (UTC)
Repository: `D:\Nrea`
Audited revision: `main` at `8428137` (`test: make simulated macOS installer tests host-independent`)
Latest published release: `v0.9.0` at `ffe178a` (post-`v0.9.0` work on `main` is not in the published binaries)
Method: static, read-only audit of docs, workflows, scripts, Rust crates, tests and committed evidence.
No network access, no production code edits, no commit/push, and no test suite execution were performed in this audit. Only this file was added. Unrelated working-tree changes that existed or appeared during the audit (including `scripts/detection_metrics.py`, `scripts/test_detection_metrics.py`, `integrations/mcp/nrea-mcp.mjs`, `scripts/render-readme-card.py` and `benchmarks/raw/large-build-256mb/`) were left untouched and are outside scope.

Objective G2: production-quality release security covering exposure detection, safe staged protection, source/debug artifact management, signed manifests, trusted-key verification, authenticated asset distribution, provenance, secure updates and recovery, and preservation of originals.

This is a local, self-review audit. It is not an independent third-party assessment, and it does not claim absolute protection. Findings are stated against what the code and committed evidence actually show.

## Requirement-by-requirement status

| # | Requirement | Status | Evidence and tests | Main gaps |
|---|---|---|---|---|
| 1 | Exposure detection | **Implemented** (file-level, heuristic) | Built-in rules in `crates/nrea-scan/src/scan.rs`: `NREA-SRC-001`, `NREA-DBG-001`, `NREA-MAP-001`, `NREA-CFG-001`, `NREA-DOC-001`, `NREA-META-001`, `NREA-ASSET-001`, secret-pattern checks, bounded walks and completeness reporting. Tests: `integration::scan_detects_exposures_and_report_contract`, `xml_map_files_are_not_flagged_as_source_maps`, `duplicate_key_and_unparseable_json_maps_are_flagged_as_source_maps`, `security_extra::bounded_content_read_ignores_marker_beyond_limit`, `truncated_verify_walk_fails_closed`; `crates/nrea-cli/tests/jar_security.rs` corrupt/truncated archive tests. Committed evidence under `benchmarks/raw/generic-release/`, `javascript-demo/`, `java-demo/`, `dotnet-demo/`, etc. | Extension/glob/pattern based; does not strip symbols embedded in binaries or decode every container; optional external adapters are availability/version checks only or optional scanners; default `standard` gate is `fail_on: high` (`crates/nrea-core/src/policy.rs`), so Medium/Low exposure classes such as `NREA-ASSET-001` (Medium) do not fail the default gate on their own. |
| 2 | Safe staged protection | **Partial** | `crates/nrea-protect/src/pipeline.rs`: boundary checks, empty-output requirement, no source overlap, `copy_file_within`/`ensure_within`, dry-run with zero output/archive writes, symlink/reparse rejection. Tests: `integration::dry_run_writes_nothing`, `protect_refuses_unsafe_outputs`, `protect_verify_roundtrip_original_unchanged_and_manifest_deterministic`, `security_extra::max_total_bytes_truncates_scan_and_protect_refuses_partial_release`, `nested_junction_or_symlink_is_skipped_and_not_copied`, `private_dir_inside_source_is_refused_without_touching_source`, `relative_output_inside_source_is_refused`; `harden_security::harden_failure_atomicity_cleanup_and_unchanged_output` (harden path). | No transactional staging/atomic publish: `DirCleanup` only removes directories created by the current run. A failure after writing into a pre-existing empty output/private directory leaves partial files. Output is created before the post-create canonical overlap check is armed for cleanup (`pipeline.rs:409-446`). `copy_file_within` and `write_atomic` do not `fsync` file or parent directory (`crates/nrea-core/src/fsutil.rs:458-578`). No retry/resume or signed protection receipt. |
| 3 | Source/debug artifact management | **Partial** | `pipeline.rs` removes source/dev config/internal docs/metadata from staged output and archives debug symbols, source maps and policy-classified sensitive assets outside the public output; `nrea-actions.json` records actions. Tests: `integration::protect_verify_roundtrip_original_unchanged_and_manifest_deterministic` (source/PDB/sensitive asset absent from public output, PDB present in sibling private archive), `dry_run_writes_nothing`, `harden_security::signed_harden_verify_tamper_and_policy_requires_signature`; docs `docs/protection-audit.md`. | Private archive is not encrypted or integrity-manifested by default; `nrea assets encrypt` is a separate manual step. On Unix the archive dir/file gets `0700`/`0600` (`pipeline.rs:489-493`, `:560-565`), but there is no Windows ACL hardening in `protect`. No archive hash receipt, retention/expiry policy, or cleanup command. Archive content is not covered by `nrea-manifest.json` (manifest covers only public staged output). Embedded debug info inside binaries is not stripped (documented limitation). |
| 4 | Signed manifests | **Implemented** (local core); key lifecycle **Partial** | `crates/nrea-integrity/src/manifest.rs`: deterministic canonical manifest, Ed25519 signing, `nrea-manifest.sig.json`, tamper/missing/unexpected detection, strict JSON, bounded reads, symlink/reparse rejection. `crates/nrea-assets/src/lib.rs` has the parallel signed asset manifest. Tests: `integration::signatures_and_trusted_keys`, `tampering_is_detected`, `security_extra::manifest_and_signature_edge_cases`; unit `manifest::canonical_byte_total_accepts_limit_and_rejects_overflow`; asset tests `signature_roundtrip_and_trust_semantics`, `tamper_missing_and_unexpected_assets_are_detected`, `require_signature_and_malformed_signature_fail_closed`; CLI `assets::signing_trust_wrong_key_malformed_key_and_required_signature`; `scripts/test_archive_contract.py::test_signed_packaging`. Evidence: `benchmarks/raw/generic-release/verify.json`, `verify-tampered.json`, `benchmarks/raw/asset-demo/verify-signed.json`. | Ed25519 only in the Rust core; ML-DSA-65 is a separate experimental Node tool (`integrations/pq/nrea-pq.mjs`) that does not change `nrea verify` and has no hybrid/threshold mode. Private keys are plaintext JSON (hex) without passphrase/KMS/hardware-backed custody; `write_atomic_private` sets `0600` on Unix but does not apply ACL hardening on Windows (`crates/nrea-core/src/fsutil.rs:525-578`). No signature key IDs, rotation, revocation or multiple trusted keys in manifest verification. |
| 5 | Trusted-key verification | **Partial** | Trusted `--public-key` is supported and wrong/malformed keys fail closed: `crates/nrea-integrity/src/manifest.rs:186-213`, `:318-324`, `:492-547`; CLI `main.rs:1180-1257`; asset equivalent `crates/nrea-assets/src/lib.rs:457-796`. Tests: `integration::signatures_and_trusted_keys` (correct key passes, wrong key exits 1, tampered signature exits 1), `security_extra::manifest_and_signature_edge_cases`, provenance `wrong_trusted_key_fails` and `wrong_public_key_and_untrusted_embedded_key`, asset `signing_trust_wrong_key_malformed_key_and_required_signature`. | Trust is opt-in, not fail-closed by default. `nrea verify --require-signature` without `--public-key` accepts a valid signature against the embedded key (`sig_failure` does not require `signature_trusted == Some(true)`; `manifest.rs:578-589`). `nrea verify --provenance` without `--public-key` exits 0 when provenance verifies against the embedded key (`main.rs:1227-1257`; unit test `embedded_key_verifies_but_is_untrusted_without_trusted_key` deliberately expects `valid == true` with `signature_trusted == None`). `nrea assets verify --require-signature` behaves the same (`nrea-assets/src/lib.rs:792-796`; CLI `main.rs:977-1033`). A consumer that omits the key gets integrity evidence, not publisher authentication, but the command still exits success. |
| 6 | Authenticated asset distribution | **Partial** | `crates/nrea-assets/src/lib.rs`: sensitivity-to-distribution mapping (`public`/`authenticated`/`private`), signed asset manifest, hash/coverage/unexpected-file verification, AES-256-GCM chunked streaming encryption at rest with random per-chunk nonces, key ID, keyring decryption (up to 64 keys), and chunk-to-chunk rotation without plaintext temp files. Tests: unit `distribution_mapping_is_documented_and_stable`, `manifest_is_deterministic_sorted_and_relative`, `aes_gcm_*`, `stream_format_*`, `key_id_derivation_key_file_validation_and_old_key_file_compat`, `keyring_loads_and_decrypts_by_key_id_and_try_all`, `rotate_file_reencrypts_streaming_and_legacy_without_plaintext_temp`; CLI `assets.rs` manifest/verify/encryption/keyring/rotation tests; `scripts/test_archive_contract.py::test_signed_packaging`; evidence `benchmarks/raw/asset-demo/`. | No authenticated delivery implementation: no auth server, signed-URL/token issuer, entitlement check, or client fetch path. `docs/asset-protection.md` gives guidance only and explicitly says signing metadata is not protecting an asset. Private assets are not blocked from being published: classification and manifest labels are metadata; default `standard` scan gate does not fail on `NREA-ASSET-001` (Medium) alone. Encryption key rotation is copy-then-swap and does not revoke the old key (`docs/FAQ.md`, `docs/protection-planner.md`); no automated multi-file rotation/retirement or revocation list; asset manifest verification accepts a single trusted key and has no rotation/revocation/freshness. |
| 7 | Provenance | **Partial** | `crates/nrea-integrity/src/provenance.rs`: local signed in-toto Statement v1 / SLSA-style predicate, Ed25519 over canonical statement bytes, subject digest binds raw `nrea-manifest.json` bytes, predicate binds `manifest_sha256`, trusted-key check when supplied. Tests: unit `canonical_bytes_are_deterministic_and_signature_roundtrips`, `embedded_key_verifies_but_is_untrusted_without_trusted_key`, `wrong_trusted_key_fails`, `tampered_statement_and_manifest_are_detected`, `missing_provenance_reports_presence_and_required_issue`; CLI `provenance::attest_and_verify_roundtrip_with_schema_fields`, `tampering_manifest_or_statement_fails_provenance`, `wrong_public_key_and_untrusted_embedded_key`, `missing_provenance_and_attest_errors`, `strict_integrity_json_inputs_fail_closed`, `verify_and_attest_enforce_manifest_invariants`; evidence `benchmarks/raw/*/provenance*.json`, `verify-provenance.json`. | Local-only and simplified schema (not full in-toto/SLSA compatibility; documented in `docs/provenance.md`). No transparency log, no OIDC/builder identity, no timestamp/freshness, no key rotation/revocation. The release workflow does not generate provenance or artifact attestations for the published NREA binaries (`.github/workflows/release.yml`; `docs/supply-chain-hardening.md`). Provenance trusts the embedded key unless a trusted key is supplied, and `nrea verify --provenance` can exit 0 with `signature_trusted: null`. |
| 8 | Secure updates and recovery | **Partial** (primitives only; end-to-end channel **Missing**) | Checksum installers: `scripts/install.ps1`, `scripts/install.sh` (SHA-256 from the same release channel, architecture checks, staged copy). Opt-in signed verifier/installer: `scripts/release_checks.py`, `scripts/verify-release.sh`, `scripts/install_signed.py`; Ed25519 signature over tag/repo/three binary hashes, stable-version minimum, locked private install directory, staged bytes, ELF/PE/Mach-O header checks, local `.nrea-accepted` floor record, atomic-per-file replacement. Tests: `scripts/test_install_signed.py::SignedInstall` (Linux x86-64 only) `test_cli_installs_without_execution`, `test_upgrade_repair_and_rollback`, `test_signature_and_floor_precede_replacement`, `test_staged_bytes_are_the_installed_bytes`, `test_interrupted_activation_cannot_lower_floor`, `test_concurrent_writer_is_refused`, `test_private_directory_and_links`; `scripts/test_signed_desktop.py` (simulated macOS/Windows) `test_install_repair_upgrade_and_rollback`, `test_activation_failure_advances_floor`, `test_quarantine_or_inspection_failure`, `test_windows_acl_policy`, `test_reparse_points`; `scripts/test_verify_release.py` (14 tests including `test_signature_precedes_smoke_and_requires_stable_floor`, `test_wrong_signer_and_malformed_signatures`, `test_rewritten_metadata_checksums_and_platform_swap_do_not_authenticate`, `test_relabelled_release_rejected`, `test_same_channel_replacement_cannot_override_pin`). Docs: `docs/installation.md`, `docs/release-verification.md`. | Published releases are checksum-only and unsigned: `.github/workflows/release.yml` builds and uploads binaries plus `.sha256` generated by the same workflow; no signing step, no published signature/metadata asset, no release environment approval, no `--locked` build, and `gh release upload --clobber`. Default installers verify a checksum fetched from the same channel, replace the destination, then execute `--version`; no backup, lock, link checks, or automatic rollback on failure (`install.sh:194-214`, `install.ps1:118-148`). Signed installer is an offline development-checkout tool requiring a caller-supplied trusted key, detached signature and minimum tag; it is not wired into the installers or release workflow. No signed update feed/metadata, no freshness/expiry/freeze protection (minimum tag is caller-supplied; `verify-release.sh` does not persist it and `docs/release-verification.md` says it does not prevent replay at the floor), no key rotation/revocation, and no recovery after a failed activation beyond retrying the same/newer set (record is replaced before binary; separate atomic replacements, not a transaction; old binary is not retained). No OS code signing/notarization (Authenticode/Developer ID). |
| 9 | Preserve originals | **Implemented** (source/staging); **Partial** for installed-binary recovery | `nrea-protect` never mutates the source; removed files are omitted and archived files are copied to a private sibling outside public output; `nrea-harden` transforms only a staged copy. Tests: `integration::protect_verify_roundtrip_original_unchanged_and_manifest_deterministic` (source snapshot unchanged, deterministic manifest), `dry_run_writes_nothing`, `protect_refuses_unsafe_outputs`, `security_extra::private_dir_inside_source_is_refused_without_touching_source`, `nested_junction_or_symlink_is_skipped_and_not_copied`; `harden_security::harden_failure_atomicity_cleanup_and_unchanged_output`; docs `docs/protection-audit.md`, `docs/provenance.md`. | Source preservation is solid for protect/harden, but installer updates overwrite the installed binary without retaining a previous known-good copy (default installers and signed installer). There is no built-in backup/restore of the prior installed version after a bad update. |

## Real gaps

Severity here is about release-security impact for objective G2, not a claim that every item is exploitable in every deployment.

### G-01 — Trusted-key verification can be skipped while commands still exit success (High)

- `crates/nrea-integrity/src/manifest.rs:578-589` treats a signature valid against the embedded key as passing even when `--require-signature` was requested without `--public-key`.
- `crates/nrea-integrity/src/provenance.rs:469-472` computes `valid` without requiring `signature_trusted == Some(true)`; `embedded_key_verifies_but_is_untrusted_without_trusted_key` asserts this behavior.
- `crates/nrea-cli/src/main.rs:1227-1257` returns exit 0 for `nrea verify --provenance` when the embedded-key signature is valid and no trusted key is supplied.
- `crates/nrea-assets/src/lib.rs:792-796` has the same behavior for `nrea assets verify --require-signature`.
- Existing tests prove that a supplied wrong/malformed key fails closed, but there is no test requiring failure when authenticity was requested and no trust anchor was supplied.

Impact: a consumer can run a command that sounds like publisher verification and receive success based only on a key embedded in the untrusted artifact. Documentation notes that trust is not established, but automation and exit-code-based CI gates can miss the distinction.

### G-02 — Published releases have no publisher signature and no signed update metadata (High)

- `.github/workflows/release.yml` builds binaries, writes `.sha256` files in the same workflow, and uploads both to the same GitHub release. No signing step or signature asset exists.
- `docs/release-verification.md:163-169` and `docs/supply-chain-hardening.md:204-215` explicitly state checksums do not prove publisher identity and there is no GPG/minisign publisher signing, no artifact attestations and no SLSA provenance for release binaries.
- The optional signed path is Bash/development only and requires the caller to supply `--publisher-key`, `--signature` and `--minimum-tag` separately. `scripts/release_checks.py::statement` signs only `nrea-release-v1`, repo, tag and three binary hashes. It has no key ID, issue time, expiry, version floor, platform metadata or revocation reference.
- `gh release upload "$TAG" nrea-* --clobber` can overwrite release assets after publication. The workflow has no protected release environment/required reviewer and does not use `cargo build --locked`.

Impact: compromise of the GitHub release channel or workflow token is sufficient to replace both binaries and checksums. A consumer has no signed metadata asset to authenticate offline without obtaining the signature and key out of band.

### G-03 — No update channel, freshness, freeze/rollback protection or transparency for updates (High)

- There is no update feed/version manifest and no update command in `nrea`.
- `docs/release-verification.md:81-106` says the signed Bash path does not store the rollback floor, does not detect freezes, does not prevent replay at the floor, and leaves key rotation/revocation and build provenance as separate concerns.
- `scripts/install_signed.py` persists only `.nrea-accepted` containing `<tag> <statement-sha256>` and relies on a caller-supplied `--minimum-tag`. There is no expiry, no external revocation list, and no append-only transparency evidence.
- `scripts/release_checks.py::authenticate` has no clock, expiry, or revocation input. `test_verify_release.py` has no freshness/expiry/revocation tests because the feature does not exist.
- `docs/provenance.md:132-144` confirms there is no public transparency log, remote attestation service or freshness guarantee.

Impact: an attacker able to serve an older validly signed release can replay it indefinitely (subject only to the caller remembering a floor), and a compromised or rotated key cannot be retired without changing every consumer's pinned key manually. There is no auditable public record binding a release to its signer.

### G-04 — Key lifecycle is incomplete: rotation, revocation, multiple keys and custody (High)

- Manifest, asset manifest and provenance verification take one `Option<VerifyingKey>`/one `--public-key`; there is no keyring, key ID, validity window, revocation list or threshold/hybrid policy.
- Signing keys are plaintext JSON hex files (`crates/nrea-integrity/src/manifest.rs:139-183`), with no passphrase, OS keychain, KMS or hardware-key integration. `write_atomic_private` is `0600` on Unix only and does not set Windows ACLs.
- Asset encryption has a bounded keyring and per-file rotation (`nrea assets decrypt --keyring`, `rotate`), but rotation writes a new file and does not revoke/retire the old key; docs state rotation does not revoke the old key.
- Experimental ML-DSA-65 (`integrations/pq/nrea-pq.mjs`) has a `key_id` in its own envelope and docs explicitly leave pinning, rotation and revocation to the caller; it is not integrated with Rust verification.

Impact: key compromise recovery requires out-of-band coordination across every verifier; stale keys remain accepted indefinitely; private key files are exposed to any local reader with file access on Windows or with backup access.

### G-05 — Recovery after a failed update is not implemented (High)

- `scripts/install_signed.py:196-220` writes and fsyncs the new `.nrea-accepted` record before replacing the binary; the record and binary are separate replacements. Tests `test_interrupted_activation_cannot_lower_floor` and `test_activation_failure_advances_floor` intentionally allow a state where the floor is newer than the installed binary; recovery is "retry with the identical approved set or a newer one." The previous binary is not retained, and there is no health check or rollback command.
- `scripts/install.sh:206-214` stages and `mv -f` replaces the destination, then executes `nrea --version`; if that check fails, the replacement binary remains in place. There is no backup or automatic restore.
- `scripts/install.ps1:138-148` uses `Move-Item -Force` to replace the destination before running `--version`; a failure leaves the new binary installed. There is no backup/restore.
- There is no A/B slot, last-known-good marker, or recovery command in the CLI.

Impact: a bad but correctly signed release, a partially written binary, or an interrupted activation can leave users without a working previous installation. The signed installer's floor ordering protects against downgrade but does not provide availability/recovery.

### G-06 — Authenticated asset distribution is guidance, not an enforced mechanism (High/Medium)

- `docs/asset-protection.md:173-207` describes server-side authentication, signed URLs/tokens, TLS and access-controlled storage, but no such server, token issuer or client delivery path exists in the repository.
- `nrea assets manifest` records `distribution` labels and `nrea assets verify` checks manifest/hash/signature, but neither prevents publishing a tree containing `private`/`authenticated` assets. `NREA-ASSET-001` is Medium (`crates/nrea-scan/src/scan.rs:311-325`) while the default standard policy gate is High (`crates/nrea-core/src/policy.rs:446-448`), so a sensitive-asset-only release can pass the default scan gate unless the operator changes policy or runs `protect`.
- `nrea assets encrypt` protects data at rest only; keys are symmetric 256-bit files, not a delivery entitlement system. Old keys remain valid after `rotate` unless the operator retires them externally.
- No authenticated asset manifest freshness, revocation, key rotation or per-user authorization tests exist.

Impact: NREA can produce signed classification metadata and at-rest encryption, but it does not itself authenticate asset delivery or enforce that private assets never ship publicly.

### G-07 — Provenance is local, optional-trust and not generated for published binaries (Medium/High)

- Provenance is produced only by explicit `nrea attest` on a prepared release directory. `.github/workflows/release.yml` does not generate provenance or attestations for the released binaries; `docs/supply-chain-hardening.md:214-215` confirms no GitHub artifact attestations or SLSA provenance.
- `nrea verify --provenance` succeeds against an embedded key without a trusted key (see G-01).
- No transparency log, timestamp authority, builder identity or append-only release ledger exists. The statement is a simplified in-toto/SLSA-style shape, not full compatibility.
- `generated_utc` and `invocation_id` are informational local fields; they do not establish when a release was published or that it was not superseded.

Impact: provenance proves local consistency to a party who already trusts the key; it does not give consumers a public, verifiable release history or independently establish how official binaries were built.

### G-08 — Safe staged protection is not fully transactional or durable (Medium)

- `crates/nrea-protect/src/pipeline.rs:409-446`: output directory is created, then canonical overlap is re-checked before `DirCleanup` is armed; a failure at that check can leave a created output directory. `DirCleanup` only cleans directories created by this run, so a pre-existing empty output/private directory retains partial files if a later copy/manifest/sign/after-scan step fails.
- `copy_file_within` and `write_atomic` do not `fsync` files or directories (`crates/nrea-core/src/fsutil.rs:458-578`). `nrea-actions.json` is written after the manifest and after-scan, so it is root metadata outside the manifest.
- `docs/protection-audit.md:237-238` still notes no automatic rollback/cleanup of a partially written output on tool failure (partially mitigated for newly created dirs, but the pre-existing-empty and post-create-check cases remain).
- No test covers failure after writing into a pre-existing empty output directory or power-loss durability.

Impact: a failed protect/harden run can leave a partial staging directory that looks like a release and blocks a retry into the same empty directory; durable publish semantics are not guaranteed.

### G-09 — Private archive lifecycle lacks confidentiality/integrity/retention controls (Medium)

- `protect` creates the private archive with Unix `0700`/`0600` but has no Windows ACL hardening (`pipeline.rs:489-493`, `:560-565`), does not encrypt archived assets by default, does not write a hash manifest for the archive, and has no retention/expiry/cleanup mechanism.
- The public manifest covers only the staged public output. If the private archive is lost or tampered with, `nrea verify` on the public output cannot detect it.
- Operators must manually run `nrea assets keygen/encrypt/rotate` and manage keys; rotation does not revoke old keys.

Impact: archived source maps, PDBs and sensitive assets are preserved but not production-grade protected by default; on Windows their confidentiality relies on inherited directory ACLs.

### G-10 — Release workflow hardening is incomplete (Medium)

- Positive controls: action SHAs are pinned, `persist-credentials: false`, least-privilege job permissions, green-CI preflight before publishing, build jobs read-only (`docs/supply-chain-hardening.md`).
- Gaps: no protected GitHub environment/required reviewer for `publish`; `contents: write` token is exposed to `gh release upload --clobber`; no allowlist/hash verification of `find dist -type f -maxdepth 2 -exec cp {} . \;`; no `cargo build --locked` in `ci.yml`/`release.yml` (documented); moving runner/toolchain inputs; no artifact attestations; no release signing; no immutable release/tag protection in repository files; no verification that tag commit matches the audited commit beyond green CI query.

Impact: a compromised or misconfigured publish job can replace or add release assets without a second approval or cryptographic release signature.

### G-11 — Platform/runtime verification gaps (Medium)

- **macOS:** published `v0.9.0` x86_64 asset was not executed on an Intel Mac; CI runs full Rust tests and CLI smoke on macOS arm64 and cross-builds/asserts x86_64 architecture with `lipo`, but does not execute the x86_64 binary (`docs/macos-verification.md`). No arm64 prebuilt asset is published. No Developer ID signing/notarization. `scripts/install_signed.py` macOS path checks quarantine with `/usr/bin/xattr`; real xattr behavior is not measured on macOS in this audit (unit tests mock it), and a browser-quarantined asset is refused. The native checkout proposal notes the pinned `cryptography`/`cffi` wheels do not resolve for `macosx_15_0_x86_64` (`docs/proposals/native-checkout.md`), so the signed installer dependency set for Intel macOS is unresolved.
- **Linux:** verified on WSL2 Ubuntu 24.04 and `ubuntu-latest` CI; only x86_64; no native distro/glibc compatibility matrix or fresh-machine test. `scripts/install_signed.py` tests are Linux-only in CI and use `cryptography` from hash-pinned requirements. No Linux package signature/package-manager integration.
- **Windows:** release build runs on `windows-latest`, but signed installer Windows ACL checks and Zone.Identifier rejection are simulated/mocked (`scripts/test_signed_desktop.py::WindowsInstall`, `WindowsControls`), not measured with real Windows ACLs; `pywin32` is a runtime dependency for the signed installer. No Authenticode/SmartScreen.
- **All platforms:** no OS code signing/notarization, no MSI/PKG/deb/rpm packaging, no updater service; tests use synthetic/inert binaries, not the published release binary except the Windows smoke and Bash Linux smoke where applicable.

Impact: macOS Intel runtime and signed installer behavior are not production-verified; Linux support is narrow; Windows signed-install ACL behavior is unmeasured.

### G-12 — Documentation/evidence consistency and residual limits (Low)

- `docs/protection-audit.md` contains older statements about private key permissions and harden rollback/cleanup that should be checked against current `fsutil.rs` and `harden.rs` behavior; do not treat that document as fresher than the code/tests.
- Committed provenance/asset evidence is local and synthetic; `benchmarks/raw/*/verify-provenance.json` does not replace a live signed release verification.
- `nrea-pq` and `nrea-pq-envelope` are experimental Node-only tools; they are not part of Rust release verification and have no independent audit or transparency support.
- External tools (gitleaks/syft/osv-scanner/trivy/cosign) are optional and absent => UNKNOWN/SKIPPED, not clean. Syft/Cosign are not release signers.

## Prioritized fixes

Each item is scoped to be small, testable, defensive-only, and free of paid services or anti-debug/analyzer interference. None of these fixes should be described as absolute protection.

### P0 — fail closed on untrusted authenticity claims

1. **Require a trust anchor when authenticity is requested.**
   - Scope: CLI/verification semantics only. Make `nrea verify --provenance` fail unless `--public-key` is supplied or an explicit `--allow-untrusted-provenance`/`--integrity-only` opt-in is passed. Make `--require-signature` require a supplied trusted key (or explicit opt-in for embedded-key-only). Apply the same rule to `nrea assets verify --require-signature`. Change `verify_provenance`/`verify_asset_manifest`/`verify_directory` reports so `ok`/`valid` is false when trust is required but `signature_trusted != Some(true)`; keep `signature_valid` separately for diagnostics.
   - Tests: `crates/nrea-cli/tests/provenance.rs` (new: `provenance_without_trusted_key_fails_when_required`, `provenance_integrity_only_opt_in_succeeds`), `crates/nrea-cli/tests/assets.rs` (`require_signature_without_trusted_key_fails`), `integration.rs` (`require_signature_without_public_key_fails`); update the two existing unit tests that currently assert `valid == true` with `signature_trusted == None` to assert the new contract or call an explicitly named integrity-only API.
   - Files: `crates/nrea-cli/src/main.rs`, `crates/nrea-integrity/src/{manifest,provenance}.rs`, `crates/nrea-assets/src/lib.rs`, relevant docs. Keep report fields backward-compatible for explicit integrity-only callers.

### P0 — publish authenticated release metadata and stop silent replacement

2. **Create a signed release metadata artifact (offline-verifiable, no paid service).**
   - Scope: define a small JSON schema `nrea-release-metadata-v1` containing repo, tag, stable version, key ID, `issued_utc`, optional `expires_utc`, per-asset name/size/SHA-256, and signature; reuse canonical Ed25519 signing/verification rules from `scripts/release_checks.py`/`crates/nrea-integrity`. Add `scripts/sign-release.py` (or extend `release_checks.py`) and verify it with a synthetic key in tests.
   - Tests: Python `scripts/test_release_metadata.py` covering canonical bytes, duplicate-key rejection, wrong tag, platform swap, expiry, key ID mismatch, malformed fields; integrate into `scripts/test_verify_release.py`/`test_install_signed.py`.
   - Then wire a release-workflow signing job behind a protected GitHub environment with a repository secret key (owner decision; no key in repo). Publish metadata/signature as release assets; make `verify-release.sh`, `install_signed.py` and default installers accept `--metadata`/pinned key and verify before installation. Until the owner provisions a key, keep signed mode opt-in and label it as such; do not imply published releases are signed.
   - Also remove `--clobber` from `release.yml`, verify an allowlisted asset set and hashes before upload, and add `--locked` to release builds.

3. **Make update metadata fresh and rollback-resistant.**
   - Scope: add `issued_utc`/`expires_utc`/`min_version` checks to metadata verification; reject expired metadata and versions below a persisted local floor. Add an optional persisted floor file for `verify-release.sh` (outside download dir, private permissions) and pass `--floor-file` explicitly. Document clock-rollback limits and keep caller-supplied `--minimum-tag` as an independent control.
   - Tests: synthetic clock fixtures for fresh/expired/future-issued metadata, replay of an older signed release below floor, same-version different-hash rejection, missing/corrupt floor file fails closed, `latest` with floor handling. No network required.
   - Do not claim freeze prevention without an external trusted floor/ledger.

### P1 — key rotation, revocation and custody

4. **Add key IDs, multiple trusted keys and offline revocation to signature verification.**
   - Scope: add optional `key_id` (e.g. SHA-256 fingerprint prefix) to manifest/asset/provenance signature envelopes and release metadata; add a `--trusted-keys <file>` keyring format with active/retired/revoked entries and optional validity window; allow repeated `--public-key` or a keyring file. Verifiers accept any active key, report the matching key ID, reject revoked/expired keys, and fail closed on malformed keyrings. Keep single-key CLI working for compatibility.
   - Tests: Rust unit/CLI tests for rotation overlap (old+new), revoked old key rejection, expired key rejection, duplicate key IDs, wrong key ID, and keyring symlink/strict JSON; Python tests for release metadata keyring/revocation.
   - For private key custody: document passphrase/KMS/HSM as operator-managed, add Windows ACL hardening for key files where feasible, and never log key bytes. Do not add a custom cipher or key derivation.

5. **Add asset encryption key retirement workflow.**
   - Scope: add a small `nrea assets rotate-keyring` or `--keyring`-aware batch re-encrypt helper that re-encrypts a directory/manifest under a new key and writes a report; keep `rotate` per-file behavior and copy-then-swap. Add an explicit `--retire-key-id` note/report and test that old key is rejected only after operator removes it; do not claim revocation of already-distributed ciphertext. If out of scope, document it as manual only.

### P1 — recovery and installer safety

6. **Preserve and restore a last-known-good installed binary.**
   - Scope: in `scripts/install_signed.py`, keep a private `nrea.previous` copy plus its fingerprint/tag in the state record before activation; add an explicit `recover` mode that restores the previous binary only if its hash matches the recorded previous fingerprint and the directory is still private/locked. Keep the security floor intact (recovery must not silently permit installing a lower version; it restores the prior local artifact and requires an explicit flag). In `install.sh`/`install.ps1`, verify the staged binary with `--version` before replacing the destination, retain a `.previous` backup, and restore on post-replace failure.
   - Tests: `test_install_signed.py` interrupted activation + `recover` success, corrupt previous rejected, missing previous rejected, floor still rejects older signed install; `test_signed_desktop.py` simulated Windows/macOS recovery; shell/PowerShell test or CI smoke for pre-replace version failure leaving old binary intact. Update docs to describe recovery limits (does not protect against compromised signer/local admin).

7. **Harden default installers and release workflow.**
   - Scope: reject symlink/reparse install dirs and multi-link destinations in `install.sh`/`install.ps1` where portable; verify ELF/PE/Mach-O header before execution; add release environment protection and an allowlisted asset copy/upload step; remove `--clobber`; add `cargo build --locked`. Tests: script tests for failure-before-replace, wrong architecture/header, symlinked destination, unexpected release asset.

### P1 — authenticated asset distribution enforcement

8. **Make public-release asset distribution a fail-closed gate.**
   - Scope: add a policy/CLI gate (e.g. `nrea assets verify --require-signature --trusted-key ... --forbid-distribution private,authenticated` or a `scan` policy setting) that fails if the public release tree contains assets classified `private`/`authenticated`, and/or raise the default gate for `NREA-ASSET-001` in a dedicated profile. Add tests with `fixtures/asset-demo` and a synthetic private asset that default/standard scan gate can pass only when no private asset is present, and that the new gate exits 1 with a clear finding.
   - Add a small reference local verification example (no server required) showing how a server-side delivery gate would call `nrea assets verify` before serving; do not claim NREA provides an auth server. For actual authenticated delivery, keep guidance in `docs/asset-protection.md` and require operators to implement TLS/auth/entitlement server-side.

### P2 — provenance transparency and release evidence

9. **Add an append-only release ledger and CI provenance generation.**
   - Scope: check in a signed/hash-chained `releases/ledger.jsonl` (or similar) with one entry per published release: tag, commit, metadata hash, asset hashes, previous-entry hash, signature; add a verifier that checks the chain and that the release metadata signature matches. Generate NREA-compatible provenance (manifest of release binaries + metadata digest) in the release workflow and upload it as an asset, with tests using synthetic keys. This is an auditable local ledger, not a public transparency log; state that explicitly. Optional later step: Sigstore/Rekor/Cosign interoperability if the owner approves an external service (out of scope here).
   - Tests: chain append, tamper of prior entry, missing entry, rollback/reorder rejection, signature mismatch; workflow dry-run/schema validation.

10. **Close staged-protection durability and archive gaps.**
    - Scope: stage into a fresh sibling temp directory and atomically rename/publish only after manifest/sign/after-scan/actions succeed; clean up on every failure; reject or track pre-existing empty output without writing partial files; add `sync_all` and parent-dir fsync on Unix/Windows where supported. Add a private-archive manifest (hashes of archived files) and optional encryption-by-default/policy, Windows ACL hardening, and retention metadata; tests for failure injection at copy/manifest/sign/after-scan, pre-existing empty output, archive hash mismatch and cleanup.
    - Files: `crates/nrea-protect/src/pipeline.rs`, `crates/nrea-core/src/fsutil.rs`, `crates/nrea-harden/src/harden.rs` (if shared staging helper), tests in `integration.rs`/`security_extra.rs`/`harden_security.rs`.

11. **Platform verification closure.**
    - Scope: add a native Intel macOS CI job that executes the published x86_64 asset smoke (scan/keygen/protect/verify) and a native Windows signed-install ACL test; resolve or explicitly scope the macOS x86_64 Python wheel pins; add at least one native Linux distro run outside WSL (or clearly label WSL-only support). Do not publish arm64 until tested; keep `docs/macos-verification.md`/`docs/release-candidate-linux.md`/`docs/support-matrix.md` aligned with measured evidence. No OS code signing/notarization is claimed unless credentials and real signed artifacts are tested.

## Verification checklist for future release claims

- Trusted-key tests must show: missing key when authenticity is required => exit 1; wrong/revoked/expired key => exit 1; explicit integrity-only opt-in => clear label, never "trusted".
- Release workflow must show: no `--clobber`; allowlisted assets; green CI preflight; `--locked`; protected signing environment; published metadata/signature verification on a clean checkout.
- Update tests must show: expired metadata rejected, replay below persisted floor rejected, interrupted activation recoverable without lowering the floor, previous binary restore only with matching fingerprint.
- Asset tests must show: `private`/`authenticated` assets block a public-release gate; signed asset manifest requires a trusted key for authenticity; old encryption key retirement behavior is explicit.
- Protect tests must show: failure at every stage leaves no partial output in a fresh or pre-existing empty destination; source snapshot unchanged; archived files have a verifiable receipt and documented protection.
- Platform evidence must identify the exact commit, runner, binary hash and executed artifact; unmeasured runtime paths remain labelled NOT MEASURED.

## Files and evidence inspected

- Docs: `docs/release-verification.md`, `docs/release-candidate.md`, `docs/release-candidate-linux.md`, `docs/macos-verification.md`, `docs/installation.md`, `docs/provenance.md`, `docs/asset-protection.md`, `docs/post-quantum-signing.md`, `docs/protection-audit.md`, `docs/protection-planner.md`, `docs/supply-chain-hardening.md`, `docs/support-matrix.md`, `docs/threat-model.md`, `docs/FAQ.md`, `docs/proposals/native-checkout.md`, latest security review rounds (`docs/security-review-round53.md`–`round55.md`), `RELEASE-GATES.md`.
- Workflows/scripts: `.github/workflows/{ci,release}.yml`, `scripts/{install.ps1,install.sh,install_signed.py,release_checks.py,verify-release.sh,verify-release.ps1}`, `scripts/test_{verify_release,install_signed,signed_desktop,archive_contract}.py`, `scripts/native_checkout.py`.
- Rust: `crates/nrea-core/src/{fsutil.rs,policy.rs,lib.rs}`, `crates/nrea-scan/src/scan.rs`, `crates/nrea-protect/src/pipeline.rs`, `crates/nrea-integrity/src/{manifest.rs,provenance.rs}`, `crates/nrea-assets/src/lib.rs`, `crates/nrea-cli/src/main.rs`.
- Tests: `crates/nrea-cli/tests/{integration.rs,provenance.rs,assets.rs,security_extra.rs,harden_security.rs,jar_security.rs}` and unit tests in `nrea-integrity`/`nrea-assets`.
- Evidence: `benchmarks/raw/generic-release/`, `benchmarks/raw/asset-demo/`, `benchmarks/raw/javascript-demo/`; committed test/evidence counts and live-release notes in the docs above (not re-run in this audit).

## Post-audit remediation status (2026-12-17)

This audit was performed at `8428137`; subsequent commits partially close several gaps:

- **G-01 (trusted-key verification) ? FIXED in `27d8e25`.** `nrea verify --require-signature` and `nrea verify --provenance` now require a trusted `--public-key`; embedded-key-only signatures fail closed with `signature_untrusted` / `provenance_untrusted`, and `nrea assets verify --require-signature` does the same. Unit/CLI tests updated; integrity-only optional verification without `--require-signature`/`--provenance` remains available and documented.
- **G-05 (installer recovery) ? PARTIALLY FIXED in `55f546c`.** The signed offline installer now retains a bounded `.nrea-previous` last-known-good backup and supports explicit `--rollback` without lowering the `.nrea-accepted` floor; tests cover backup, rollback, corrupt/symlink refusal and interrupted activation. Default `install.sh`/`install.ps1` installers and automatic health-check rollback remain unchanged.
- **G-02 (signed release metadata) ? PRIMITIVE ADDED in `55f546c`, OPTIONAL INSTALLER GATE ADDED.** `scripts/release_metadata.py`, `schemas/release-metadata.schema.json` and tests implement offline Ed25519-signed `nrea-release-metadata-v1` metadata with expiry/min-tag/hash checks; `scripts/install_signed.py --metadata` verifies it before activation (valid/tampered/expired/wrong-tag tests). It is **not** wired into `.github/workflows/release.yml`, `verify-release.sh` or default installers, and no publisher key exists in the repository; published releases remain unsigned and `--clobber` remains until an owner provisions a key/environment.
- **G-03/G-04 (update freshness/transparency/key lifecycle) ? PARTIAL.** Metadata freshness (`issued_utc`/`expires_utc`), `--min-tag` and a local strict `nrea-revocation-list-v1` (revoked key IDs/tags) are supported by `release_metadata.py` and the optional signed-installer metadata gate. No transparency log, network revocation service, key rotation/ID trust store, or persisted freshness floor in default installers yet.
- **G-06/G-07 (asset delivery auth / published provenance) ? OPEN.** Signed metadata and encryption-at-rest remain primitives; no auth delivery service or release-workflow provenance/attestation is wired.
- **G-08/G-09 (transactional staging / private archive lifecycle) ? OPEN.** No fsync/atomic publish redesign, archive encryption-by-default or retention policy yet.
- **G-10/G-11 (release workflow hardening / platform verification) ? OPEN.** Protected release environment, removal of `--clobber`, `--locked`, immutable release/tag policy, OS code signing/notarization and real macOS Intel/Windows ACL measurements remain owner/platform work.
