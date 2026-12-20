# Java release auditing (JAR/WAR)

Status: **Supported** for read-only Java release auditing (verified on Windows 11
with Eclipse Temurin / OpenJDK 21.0.10 using the first-party synthetic fixture
in `fixtures/java-demo/`). **Unsupported** for decompilation, deobfuscation, and
archive rewriting: NREA reports exposures and adds integrity evidence, it never
rewrites JAR/WAR contents.

This document describes what `nrea scan` audits in Java releases, the parser
bounds, the honest limitations, and how to rebuild a release to clear archive
findings.

Parser bounds and fail-closed behavior (verified by `crates/nrea-scan/src/jar.rs`
unit tests and `crates/nrea-cli/tests/jar_security.rs`): archive file size up to
64 MiB before opening the ZIP, up to 10,000 entries, 4 MiB uncompressed per
entry, 32 MiB total inspected, class compression ratio cap 100:1, bounded class
constant-pool parsing, and sanitized/duplicate-safe entry names. A corrupt,
empty, truncated or oversized archive, encrypted/unsupported-compression entries,
duplicate entries, or a compression bomb marks the scan **incomplete**
(`completeness.complete=false` plus a limitation/note and capability detail) —
never silently clean.

## Repacking and release integrity

Run `cargo test -p nrea-scan repacked_java_fixture_preserves_findings` to compare the
committed Java fixture with in-memory ZIPs written in either file order using stored
or deflated entries. The scanner should report the same finding IDs for the same
payloads. That does **not** mean the archives have identical bytes. Run
`python scripts/test_archive_contract.py` with Node and Python `cryptography` to check
that both SDKs report the repacked JAR as modified against the old inventory.
Generate and sign the release manifest only after the final packaging step.

## What is audited

### Loose files in the release tree

The existing release-tree rules apply to Java releases:

| Rule | Severity | What triggers it |
| --- | --- | --- |
| `NREA-SRC-001` | High | Shipped source files, including `.java` (policy `scan.deny_source_extensions` / `deny_source_globs`). |
| `NREA-CFG-001` | High | Development configuration: policy `scan.dev_config_globs` plus Java/Spring-style dev config names (`application-dev.properties`, `application-development.properties`, `config/dev.properties`, `config/development.properties`, `*.dev.properties`). |
| `NREA-DOC-001` | Medium | Internal documentation matching policy `scan.internal_doc_globs` (for example `docs/design-notes.md`). |
| `NREA-ARCH-001` | Low | Architecture advisory keyword found in text content (including `.properties` files). |

`.jar` and `.war` files are binary assets. They remain in the asset inventory,
are **not** treated as text or flagged as `NREA-SRC-001`, and are inspected by
the built-in Java archive auditor.

### Inside `.jar` / `.war` archives

NREA opens `.jar` and `.war` files read-only as ZIP archives and inspects their
entries. Finding paths are relative to the scanned release root: archive-level
findings use `<jar>` (for example `app.jar`), entry-level findings use
`<jar>!<entry>` (for example `app.jar!source/demo/PricingEngine.java`).

| Rule | Severity | Category | Path | What triggers it |
| --- | --- | --- | --- | --- |
| `NREA-JAR-001` | High | `source-exposure` | `<jar>!<entry>` | An entry is `.java` or matches policy `scan.deny_source_extensions` / `scan.deny_source_globs` (for example `source/demo/PricingEngine.java` packaged into the JAR). |
| `NREA-JAR-002` | Medium | `debug-symbol-exposure` | `<jar>` | One or more `.class` entries contain the debug attribute names `SourceFile`, `LineNumberTable`, or `LocalVariableTable` in their constant pool. Emitted once per archive with counts and up to 8 example class names. |
| `NREA-JAR-003` | High | `config-exposure` | `<jar>!<entry>` | An entry matches policy `scan.dev_config_globs` or the Java/Spring dev config heuristic (for example `config/application-dev.properties`). |
| `NREA-JAR-004` | Medium | `documentation-exposure` | `<jar>!<entry>` | An entry matches policy `scan.internal_doc_globs` (for example `docs/design-notes.md`). |
| `NREA-JAR-005` | Medium | `debug-symbol-exposure` | `<jar>!<entry>` | An entry matches policy debug symbol extensions/globs (`.pdb`, `.debug`, `.sym`, `.dbg`) or source map extensions (`.map`). |

Report details:

- A capability entry with id `jar-auditing`, status `supported`, is always
  present. Its detail reports how many archives were audited, how many entries
  and class files were seen, and how many archives could not be opened.
- Entry names are sanitized before matching and display: backslashes become
  forward slashes, a leading `/` or Windows drive prefix is removed, `.` and
  `..` segments are dropped, control characters and colons are removed, and
  names are capped at 512 characters. Finding paths never contain absolute
  paths, and archive entries are never extracted to disk.
- A corrupt/unreadable `.jar`/`.war` is recorded in `completeness.notes` and the
  capability failure count; it does not abort the scan.
- Findings are sorted deterministically (severity, path, rule id, id) like all
  other NREA findings. Entry findings are ordered by path within each archive.
- Policy `scan.ignore_globs` can suppress archive findings (for example
  `**/app.jar!source/**` or `app.jar` for the aggregated `NREA-JAR-002`);
  suppressed findings are counted in `completeness.notes`.

## JAR parser bounds and limits

Implementation: `crates/nrea-scan/src/jar.rs`, using the `zip` crate 9.5.1
(MIT license, `default-features = false`, feature `deflate-flate2-zlib-rs`).
Only Stored and Deflate entries are decompressed; encrypted or unsupported
entries are not decrypted (path-based checks still work from the central
directory, content inspection is skipped and noted where applicable).

| Bound | Value | Behavior when exceeded |
| --- | --- | --- |
| Entries inspected per archive | 10,000 | Remaining entries are not inspected; scan is marked truncated. |
| Uncompressed bytes per entry | 4 MiB | Entry content is not read; scan is marked truncated. |
| Total inspected bytes per archive | 32 MiB | Further content reads stop; scan is marked truncated. |

Additional safety properties:

- The declared uncompressed size is checked before reading, and reads are
  capped at the remaining budget plus one byte so a lying ZIP header cannot
  force an unbounded read. Truncation sets `completeness.complete = false`,
  adds a limitation note, and adds a note to `completeness.notes`.
- Class debug detection parses only the class-file header and constant pool:
  magic `0xCAFEBABE`, minor/major version, `constant_pool_count`, and constant
  pool tags 1 (Utf8), 3/4 (Integer/Float), 5/6 (Long/Double, two slots),
  7/8/16/19/20, 9/10/11/12/17/18, and 15 (MethodHandle). UTF-8 entries are
  compared as raw bytes against `SourceFile`, `LineNumberTable`, and
  `LocalVariableTable` (modified UTF-8 safe). Malformed, truncated, or unknown
  tags fail closed (no attributes reported) without panicking.
- No bytecode is executed, no class is loaded, and no entry is written to disk.

### Archive read contract

Run `cargo test -p nrea-scan jar_contract` with the normal workspace dependencies. The tests
build small stored and deflated archives in memory, check that each complete form yields the
same debug-class count, then try every shorter prefix of each fixture. A second control changes
one bit at each byte of a stored class without updating its CRC. The audit must become incomplete,
exclude the damaged class from inspected counts and evidence, and still report the intact sibling.
These checks exercise read failures, not publisher authenticity or validation of every ZIP member.

## Protect, verify, and compare behavior

- `nrea protect` stages a copy, removes loose source files, dev configs, and
  internal docs from the staged output (when the policy enables those actions),
  copies the runtime JAR unchanged, and writes the integrity manifest. It does
  **not** rewrite or repackage JAR/WAR files, so `NREA-JAR-*` findings remain in
  the after-scan and the policy gate stays red if high archive findings remain.
  This is deliberate and honest: NREA does not silently modify runtime code.
- `nrea verify` verifies the staged release and manifest (the JAR bytes are
  covered by the SHA-256 manifest). `nrea compare` reports the loose files that
  were removed and the unchanged runtime archive.
- To clear archive findings, fix the build (see below) and re-run `nrea scan`.

## Recommended Java release build settings

1. Compile release classes with `javac -g:none` (no `SourceFile`,
   `LineNumberTable`, or `LocalVariableTable` debug attributes). Avoid shipping
   `-g` builds; if line numbers are needed for crash reports, keep them private.
2. Package only compiled classes and production resources. Exclude `src/**`,
   `**/*.java`, `application-dev.properties`, `config/dev.properties`, `.env*`,
   and internal design notes from the JAR/WAR.
3. Consider ProGuard or R8 for shrinking and identifier obfuscation on code that
   must ship; keep mapping files in a private archive outside the release.
4. Keep secrets, authoritative pricing, and entitlement decisions server-side.
   Client-side checks can be inspected and modified; treat client integrity as
   tamper evidence, not proof of trust.

## Limitations

- NREA does not decompile, deobfuscate, disassemble, or rewrite `.class` files
  or archives. It reports observable exposure only.
- Class debug detection is a constant-pool marker heuristic. It detects the
  standard attribute names emitted by `javac -g`, but it can miss classes whose
  debug info was stripped or renamed, and it can produce a false positive if
  user code contains the literal strings `SourceFile`, `LineNumberTable`, or
  `LocalVariableTable` as string constants. It does not parse class/method
  attributes to confirm the attributes are actually attached.
- Loose `.class` files outside archives are not inspected for debug attributes
  (only `.class` entries inside `.jar`/`.war` archives are).
- Nested archives (for example dependency JARs under `BOOT-INF/lib` in a Spring
  Boot fat JAR, JARs embedded inside a WAR, or nested `.zip`/`.whl` members)
  are inspected with a bounded nesting depth. Corrupt nested archives mark the
  scan incomplete. `.ear`, `.jmod`, and other Java archive formats are not
  treated as Java archives.
- Only Stored and Deflate ZIP entries can be read with the enabled feature set;
  encrypted or exotic-compression entries cannot be content-inspected.
- Archive inspection is bounded; very large archives may be reported as
  truncated (`completeness.complete = false`), and findings for uninspected
  entries are not claimed.
- JAR signing metadata and certificate chains are not verified by the Java
  auditor; NREA integrity verification covers the outer file hash through
  `nrea-manifest.json`.

## Pinned JAR signer gate

**Experimental, development only.** For a stable, owner-built JAR signed by a single release
certificate, run the separate Java 21 helper before promotion. Get the SHA-256 fingerprint of
the DER leaf certificate from a trusted release policy, not from the JAR being checked. Supply
exactly 64 hex digits without separators. No private key or network service is required.

```sh
java integrations/java/NreaJarPolicy.java release/app.jar "$TRUSTED_CERT_SHA256"
```

The helper reads the physical ZIP inventory, then uses the JDK's verifying `JarFile` to read
every payload entry through EOF before checking its signer. It never loads classes from the
input. Service descriptors, versioned entries, empty files and nested archives as opaque bytes
all require coverage. Exactly one uppercase `META-INF/<alias>.SF` and matching `.RSA`, `.DSA`
or `.EC` block are permitted (alias: one to eight ASCII capitals, digits, `_` or `-`). Only
that pair, `META-INF/MANIFEST.MF` and empty directories are outside the payload. Manifest
entry names must equal the nonempty payload inventory. This intentionally rejects some legal
JARs, including multi-signer layouts and manifests with separate package sections.

- Exit `0`: JSON `ok: true` and `signed_payload_entries`. Exit `1`: `ok: false` with a fixed
  reason code, including incomplete/unreadable input. Exit `2`: usage error. Gate on exit `0` only.
- Policy limits: 128 MiB archive, 10,000 entries, 1,024 UTF-16 units per name, 64 MiB per
  payload file, 1 MiB per signing metadata file, 256 MiB total declared uncompressed size.
  Use an isolated, immutable staging directory. The helper reopens the file between inventory
  and verification; it does not defend against concurrent changes or bound JDK parser resources.
- Pinning and current leaf validity are not CA trust, revocation, timestamp, certificate usage,
  full ZIP byte identity, rollback prevention or application safety checks. Pair with a trusted
  signed outer NREA inventory for exact release bytes. Do not substitute this check for `nrea scan`.

### Replay

Run `python integrations/java/test_jar_policy.py -v` with Python `cryptography` and a full
JDK 21, or set `NREA_ECJ_JAR` to a trusted Eclipse batch compiler JAR with a Java 21 runtime.
The test constructs a temporary signed package from the committed Java fixture's compiled
classes, a service descriptor and an empty file. Python creates the detached signature; the JDK
checks it independently. Signing keys stay in memory. Only the original and positive-control
first-party fixtures are executed.

MEASURED on Linux with Temurin 21.0.13.1, Eclipse compiler 3.46.100, Python 3.12.16 and
`cryptography` 51.0.1: 10/10 tests passed. Both the original and signed package passed 17/17
fixture checks. Negative cases include a valid signature covering only part of the inventory,
changed contents, unsigned additions, deletion, wrong pin, expiry and ambiguous metadata.
NOT MEASURED: `javac` compilation of the helper, `jarsigner` output, other JDKs, signing
services, production archives or performance impact.

## Fixture and evidence

`fixtures/java-demo/` is a first-party synthetic Java 21 fixture:

- `src/demo/{Main,PricingEngine,Entitlements}.java` implement deterministic
  synthetic pricing and entitlement logic. `build.ps1` compiles them with
  `javac -g` into `release/app.jar` and runs `self-test.ps1`
  (`java -cp release/app.jar demo.Main --self-test`, prints `PASS 17/17 checks`).
- Intentional synthetic exposures:
  - `release/src/demo/PricingEngine.java` (loose source -> `NREA-SRC-001`),
  - `release/config/dev.properties` with fake marker
    `DEMO_ONLY_NOT_A_REAL_SECRET_0000` (loose dev config -> `NREA-CFG-001`),
  - `release/docs/design-notes.md` (internal notes -> `NREA-DOC-001`),
  - inside `release/app.jar`: `source/demo/PricingEngine.java` (`NREA-JAR-001`),
    debug classes (`NREA-JAR-002`),
    `config/application-dev.properties` (`NREA-JAR-003`), and
    `docs/design-notes.md` (`NREA-JAR-004`).
- `release/app.jar` is committed so tests do not require a JDK. `build/` is
  ignored by `fixtures/java-demo/.gitignore`.
- Raw evidence is stored under `benchmarks/raw/java-demo/` and rendered to
  `benchmarks/results/java-demo-dashboard.html` with `nrea report`.
- Tests: unit tests in `crates/nrea-scan/src/jar.rs` and CLI integration tests
  in `crates/nrea-cli/tests/java_audit.rs` (use the committed fixture; no javac
  dependency in CI).
