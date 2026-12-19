# Security self-review record (2026-12-16)

Scope: NREA 0.1.x Rust workspace, CLI, generated reports, integrations, and benchmark harnesses.
This is an internal maintainer self-review with automated tests, not an independent third-party audit.

## Threat-relevant surfaces reviewed

| Surface | Risks checked | Controls / tests |
|---|---|---|
| Filesystem traversal | Symlink/junction escape, unbounded recursion, disk-root scans, file-count/byte exhaustion | `nrea-core::fsutil::walk` bounded + reparse-point refusal; `bounded_walk_truncates_and_symlinks_are_not_followed`, `security_extra::nested_junction_or_symlink_is_skipped_and_not_copied` |
| Staging writes | Output inside source, non-empty output overwrite, private archive inside public output, traversal via relative paths | `validate_rel`, `ensure_within`, `absolutize`; `protect_refuses_unsafe_outputs`, `security_extra::depth_limits_and_output_traversal`; truncated walk validated before creating dirs |
| Manifest verification | Tampered manifest/file, missing/unexpected files, malformed trusted key fail-open | `tampering_is_detected`, `security_extra::manifest_and_signature_edge_cases` (malformed key now exits 1 with `signature_trusted: false`), `signatures_and_trusted_keys` |
| Provenance | Statement/manifest digest mismatch, wrong trusted key, missing provenance when required | `crates/nrea-cli/tests/provenance.rs` (4 tests), nrea-integrity unit tests |
| External tool execution | Shell injection, unbounded runtime, orphan processes, secret leakage in evidence, absolute path leakage | `tools::run_with_timeout` (no shell, stdin null, kill on timeout), gitleaks redaction + relative paths + temp report deletion, `nrea-scan::tools::tests::timeout_kills_long_process` |
| Report generation | HTML/JS injection, external resource loading, schema drift | `esc()` on all dynamic values; `html_output_escapes_dynamic_content`, nrea-report XSS + no-external-URL tests; `scripts/validate-schemas.py` |
| Policy parsing | Malformed JSON, invalid limits/prefixes, panic on weird input | `Policy::validate`, `malformed_inputs_fail_cleanly`, `fuzz_like` randomized tests |
| Secrets in repo | Keys/tokens/paths committed to public repo | `tools/secret_scan.py` pre-commit/pre-push/CI, `.githooks`, `.gitignore`; raw report sanitization (no absolute paths) |
| LLM harness | Sending non-owned code, prompt injection, unreported failures | Fixtures only, explicit `--confirm-spend`, no hidden prompts, ground-truth verdict scoring, raw answers/errors committed, failures counted |

## Defects found and fixed during development

1. **Malformed trusted public key failed open** — `verify --public-key <invalid>` returned `ok: true`
   and exit 0 while listing a `signature_invalid` issue. Fixed in `nrea-integrity::manifest`:
   trusted-key load failure marks signature failure and overall verification fails (exit 1).
2. **Empty output directory left after refused truncated walk** — `protect` created the destination
   before detecting walk truncation. Fixed by validating the walk before any directory creation.
3. **Non-JSON `.map` files false-flagged as source maps** — Mono runtime XML `settings.map` files in
   Unity builds were archived. Fixed: only JSON source maps with `sources`/`mappings`/`sections` are
   flagged; regression test added; Unity evidence regenerated.
4. **Absolute paths in public reports** — external tool capability details, archive destinations, and
   benchmark command labels could include absolute user/temp paths. Fixed to tool names, relative
   labels, and basenames; raw evidence regenerated and secret-scanned.
5. **Linux clippy failure** — platform-specific `is_link_or_reparse` triggered `needless_bool` on
   non-Windows; rewritten with cfg-specific implementations; CI green.

## Round 2 review (executable hardening) — fixed findings

An independent read-only review (`docs/archive/security-review-round2.md`) audited `nrea-harden` and the
recent fixes. Fixed in the same branch with regression tests:

- **High:** `verify` now fails closed when the verification walk is truncated (`verification_incomplete`,
  `ok=false`, exit 1); test `truncated_verify_walk_fails_closed`.
- **High:** relative-path boundary bypass in `protect`/`harden` fixed by resolving relative paths
  against the current directory before boundary checks and re-checking canonical paths after
  creation; tests `relative_output_inside_source_is_refused`,
  `relative_mapping_dir_inside_output_is_refused`.
- **Medium:** private mapping/archive directories now 0700 on Unix, mapping files created exclusively
  with 0600 and refuse overwrite; Obfuscar runs once for all targets; key/temp files created
  exclusively with 0600 on Unix; `write_atomic` uses `create_new` with unique retries.
- **Medium:** external tool timeout detaches pipe readers instead of joining indefinitely; syft/gitleaks
  roots are canonicalized so option injection is not possible; report/benchmark tool paths sanitized
  (basename only); gitleaks/syft fallbacks cross-platform safe.
- **Medium:** bounded readers now open once, check the opened handle size, and enforce `take(limit+1)`
  (manifest, provenance, policy, tasks, keys).
- **Low:** `SuppressIldasm` removed from Obfuscar config (no anti-disassembly hint); built-in secret
  redaction no longer reveals any secret prefix; walk directory-entry collection capped; Unix copy
  preserves executable permission bits; harden failures remove created output directory; `harden`
  enforces signed-manifest policy when required; clippy green.

Residual notes: process-tree kill for grandchildren is not implemented (detached readers avoid hangs);
local TOCTOU races remain a documented limitation of unprivileged local verification; human benchmark
sessions remain NOT MEASURED.

## Round 3 review — fixes applied (see `docs/archive/security-review-round3.md`)

- **High:** harden mapping-dir boundary bypass via case-insensitive/`..` paths fixed: lexical path
  normalization, component-wise case-insensitive comparison on Windows, and post-create canonical
  containment checks; regression tests added.
- **Medium:** protect private archive dir now 0700 and archived files 0600 on Unix; failure cleanup
  guards remove created output/private dirs; external tool normal-exit pipe draining is bounded by a
  2 s grace (descendant-holding-pipes test); `sanitize_version` rejects embedded `/`, `\`, `..`;
  bounded second read in `ai_benchmark`; `write_atomic` cleans temp on write error and no longer
  forces 0600 on public reports (private key writes use `write_atomic_private`).
- **Low:** harden honors `write_manifest=false`, rejects targets in excluded dirs, dry-run wording
  clarified; 97+ tests passing (new `harden_security.rs` 8 tests, descendant pipe test).

## Round 4 review — fixes applied (see `docs/archive/security-review-round4.md`)

- `strip_root_prefix` now normalizes/rejects `..` segments from external tool output.
- JS wrapper profile validation uses `Object.hasOwn` (blocks `__proto__`/`constructor`), sanitizes
  error text; strong profiles remain opt-in.
- Electron/ASAR adapter: archive-size cap (`maxArchiveBytes` 64 MiB), entry-stat cap, sanitized entry
  labels; e2e captures stderr without PowerShell ErrorRecord paths and rejects any drive-letter path
  in evidence; raw evidence regenerated clean.
- Server-isolation demo: strict `application/json` media type, claim type/TTL bounds, rate-limiter
  key cap; 14/14 tests.
- Asset CLI: signing key loaded before writing manifest, stale signature removed on unsigned
  regeneration, schema tightened; signed manifest canonical semantics documented.
- Dotnet reconstruction prep: stderr/metadata/metrics scrubbed and checked for generic absolute paths.
- Unity IL2CPP evidence: install paths scrubbed to `<install-path>`, hygiene rejects drive paths.
- Benchmark sanitizer handles root-relative/drive-relative tokens; `run_timed` kills/waits on
  `try_wait` error.
- Residual low items documented: dry-run may execute external scanner adapters/`--version` probes
  (wording clarified); descendant processes are detached not killed; pre-existing repo path mentions
  inside historical raw LLM answers (model quoted PDB SourceLink) are evidence-preserving and contain
  no usernames/secrets.

## Residual risks and limitations (documented, not hidden)

- Client-side verification is tamper evidence, not an unbypassable boundary; an attacker controlling
  the client can patch checks. Use signed manifests + trusted public keys and server-side
  authoritative decisions.
- Built-in secret scanning is pattern-based; external gitleaks may add false positives (use
  `scan.ignore_globs` deliberately and review suppression notes).
- Local provenance is signed JSON, not a transparency-log service; key custody is the user's
  responsibility. Never ship private signing keys; `.gitignore`/secret scan help but are not a vault.
- Reports are generated locally from bounded reads; extremely large files are not content-scanned.
- Third-party tools (gitleaks, syft, osv-scanner, trivy, cosign) are optional and not audited by NREA.
- No independent external security audit or fuzzing campaign with coverage-guided fuzzers has been
  performed yet; `fuzz_like` tests are deterministic property/randomized checks.
