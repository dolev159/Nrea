# Security review round 53 - merged AgentRun integration batch (v0.9.0)

Date: 2026-12-17 (UTC)
Reviewer: OpenCode / Nexus Auto self-review of merged `main` after integrating AgentRun PRs
#2-#35 (AgentRun / OpenAI Codex / GPT-6.3 Astra work is separate from Nexus; see
[AI-DISCLOSURE.md](AI-DISCLOSURE.md)).
State reviewed: `main` at commit `ffe178a` (release v0.9.0 integration commit; includes merged
PRs #2-#35 and the applied macOS CI concurrency, offline-eval and signed-install CI steps).
Status: review only; no production code changes were required by this round.

## Scope

Reviewed the newly integrated local verification and release-authentication helpers:

- `integrations/python/verify_wheel.py` and `verify_zipapp.py`: bounded raw ZIP parsing,
  canonical path checks, duplicate/Unicode normalization checks, size/expanded limits, no
  extraction or imports.
- `integrations/npm/check_pack.py`: bounded gzip/tar metadata parsing, strict path/field
  checks, no package extraction or script execution.
- `integrations/electron/verify_asar.py`: bounded ASAR header, entry/depth limits, block and
  file hash verification, regular-file checks.
- `integrations/web/sri/sri.mjs`: parse5-based local HTML inspection, local path validation,
  regular-file checks, byte-preserving stamping with `wx` output and no network use.
- `integrations/react-native/check_hermes.py`: bounded directory walk, symlink/reparse
  rejection, bytecode envelope/checksum checks, no execution.
- `integrations/windows/dll_contract.py`: bounded PE parsing via `pefile`, export/ordinal/code
  section checks, no execution.
- `scripts/release_checks.py` and `scripts/install_signed.py`: canonical publisher statement,
  Ed25519 verification with bounded key/signature reads, minimum-version floor, rollback floor
  record, directory lock, staged copy and atomic replacement without executing the download.

Also reviewed the applied CI proposals from PRs #29, #33 and #34 and the branch cleanup state:
only `main` remains on the remote; all merged development branches were removed.

## New findings

No High, Medium or Critical defects found in the reviewed scope. The helpers fail closed on
malformed input, keep bounded memory/entry limits, reject linked/reparse inputs on supported
platforms, and do not execute or extract untrusted release contents. Existing tests cover the
principal negative paths; local verification on `ffe178a` passed `verify-all.ps1` (49 steps:
48 passed, 1 opt-in e2e skip), schema validation `checked=174 failed=0`, docs links
`files=131 local_links=561 anchors=65 broken=0`, and secret scan.

## Residual risks and limits

- Python wheel/zipapp and npm helpers rely on standard-library archive parsers for framing;
  compressed-data handling remains bounded by declared sizes and explicit expanded limits.
- `pefile`, `parse5`, and `cryptography` are optional local dependencies for their respective
  helpers; missing dependencies fail explicitly and are not treated as clean results.
- The optional Web SRI helper requires the documented local npm install; it performs no
  network requests itself.
- AgentRun work was reviewed by the integrator for scope and tests, not by a separate external
  auditor; the project still has no third-party security audit or transparency-log service.
- Signed release verification is opt-in and does not mean published releases are signed; the
  existing v0.9.0 release assets are protected by GitHub release access control and workflow
  history, not by a publisher key unless the owner provisions one.
