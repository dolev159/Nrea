# Threat Model

This document defines what NREA protects, against whom, under which trust assumptions, and what
it deliberately does not do. It covers the intended architecture: Rust workspace crates
`nrea-core`, `nrea-scan`, `nrea-integrity`, `nrea-protect`, `nrea-report`, `nrea-benchmark`,
`nrea-cli`, plus the .NET MSBuild integration, the experimental Unity UPM editor package, and
JS/TS auditing.

---

## 1. Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Proprietary source code and business logic | Core IP; enables copying, cloning, or competitive reimplementation |
| A2 | Unreleased or non-runtime release artifacts (source files, `.pdb`/debug symbols, source maps, dev/test configs, internal metadata, build caches) | Accidental exposure gives an attacker near-source-level understanding |
| A3 | Secrets and credentials (API keys, tokens, signing keys, connection strings) | Direct compromise of accounts, infrastructure, or customers |
| A4 | Proprietary assets (art, models, audio, data tables, level data, shaders) | Valuable IP and licensing obligations; may be extracted or reused |
| A5 | Release integrity (binaries, assets, configuration, manifests) | Tampering, backdooring, or substituting artifacts |
| A6 | Release provenance and identity (manifest hashes, Ed25519 signatures, public keys) | Establishes what was actually shipped and by whom |
| A7 | Build and distribution pipeline (build scripts, package feeds, update channel) | Build substitution and dependency compromise |
| A8 | Server-side authoritative state and validation logic | The only place secrets and entitlement decisions can be trusted |
| A9 | Users/players and their data (integrity of gameplay, fairness, privacy) | Cheating, fraud, and account compromise |
| A10 | AI coding-agent workflows and context (prompts, tool outputs, analyzer results) | Must not be poisoned or manipulated by protected artifacts |

---

## 2. Threats

| ID | Threat | Description | Primary assets |
|---|---|---|---|
| T1 | **Copying / redistribution** | An attacker copies the release, strips licensing checks, or republishes it | A1, A4, A5 |
| T2 | **IP reconstruction** | A human or LLM reconstructs logic, algorithms, or proprietary content from shipped artifacts | A1, A4 |
| T3 | **AI-assisted understanding** | An LLM coding agent ingests release artifacts (source maps, symbols, metadata, readable code) and produces an accurate explanation or reimplementation quickly | A1, A2, A4 |
| T4 | **Accidental source exposure** | Developers ship source files, PDBs, source maps, dev configs, `.env` files, metadata, or secrets in a release directory or package | A1, A2, A3 |
| T5 | **Artifact tampering** | A release binary, asset, config, or manifest is modified in transit, on a mirror, or on disk before/after install | A5, A6 |
| T6 | **Resource / artifact substitution** | An attacker swaps a legitimate asset, library, config, or package for a malicious or altered one | A4, A5, A7 |
| T7 | **Secret leakage** | Secrets embedded in client code, build output, logs, or repo history are recovered | A3, A8 |
| T8 | **Dependency compromise** | A malicious or compromised third-party crate/package/tool enters the build or release | A5, A7 |
| T9 | **Build substitution** | A tampered build environment, script, or CI step produces a release that differs from reviewed source | A5, A6, A7 |
| T10 | **Client-side trust violation** | Attacker patches or hooks the client to bypass checks, unlock features, or falsify results | A5, A8, A9 |
| T11 | **Modified package distribution** | A repackaged installer, store listing, mod loader, or update payload ships altered or extra files to users | A4, A5, A6 |
| T12 | **Analyzer / agent manipulation** | A protected artifact tries to inject instructions into an AI agent, exhaust analyzers, or deceive security tooling | A10, tooling integrity |

---

## 3. Trust boundaries

```
[ Developer workstation / repo ] --(build)--> [ Release directory ]
        trusted-ish (source of truth)            untrusted until scanned
                                                        |
                                          nrea scan / protect / manifest sign
                                                        v
                                          [ Hardened release + signed manifest ]
                                                        |
                                          (distribution channel: untrusted)
                                                        v
                                          [ User / player device: UNTRUSTED ]
                                                        |
                                          (network: untrusted)
                                                        v
                                          [ Server / backend: TRUSTED ]
```

- **Boundary B1 — Repo/build environment to release directory.** Anything in the release
  directory may be an accidental leak; it is not trusted until scanned and hardened.
- **Boundary B2 — Release directory to distribution.** Distribution channels (CDNs, app stores,
  mirrors, package registries) are untrusted; integrity must be verifiable via manifests and
  signatures.
- **Boundary B3 — Client device to server.** The client device is fully attacker-controlled.
  Nothing shipped to it is secret, and no client-side check is authoritative.
- **Boundary B4 — Third-party dependencies/tools to NREA.** External tools (Gitleaks, Syft,
  OSV-Scanner, Trivy, Cosign) and crates are outside NREA's trust boundary; they are invoked
  only if installed and are not vendored.
- **Boundary B5 — Protected artifacts to AI agents/tooling.** Artifacts must be analyzable by
  legitimate security tools and agents without injecting hidden instructions or causing
  resource exhaustion.

---

## 4. Attacker capabilities

### 4.1 Human reverse engineer
- Full control of the client device, OS, debugger, disassembler, memory, and network.
- Can unpack, patch, hook, dump memory, diff releases, and inspect assets.
- Patient and targeted; can be slowed by friction but not permanently blocked on a client.

### 4.2 LLM coding agent / AI-assisted analyst
- Can ingest large artifact sets, source maps, symbols, metadata, and decompiled output.
- Can iteratively plan, write scripts, run tools in a shell, and reconstruct behavior or
  reimplement logic quickly and cheaply.
- May be steered by instructions found in artifacts if those artifacts contain prompt
  injection — a threat NREA refuses to create (see Section 6).
- Can retry with raised resource budgets, defeating purely budget-based exhaustion.

### 4.3 Supply-chain attacker
- Can compromise a dependency, build tool, CI runner, update channel, or mirror.
- Can substitute artifacts, tamper with manifests, or publish modified packages.
- Cannot break Ed25519 signatures without the private signing key, provided the key is kept
  out of the release and the public key is distributed/trusted out-of-band.

---

## 5. Assumptions

- The developer's workstation, source repository, and signing key custody are trusted; if the
  signing key is stolen, signed manifests can be forged.
- The Ed25519 public key used for verification is obtained through a trusted channel (pinned in
  the verifier, app, or documentation), not only from the same untrusted release directory.
- Releases are built from reviewed source in a controlled pipeline; NREA can detect tampering
  after the fact but cannot prove a build was honest without a trusted build/provenance system.
- Secrets that must remain secret are stored server-side and never placed in client artifacts.
- Server-side validation is authoritative for entitlements, scoring, economy, and multiplayer
  state.
- Users/analysts have the right to analyze software on their own devices; NREA protects the
  developer's IP and release integrity without attacking the analyst's tools or machine.

---

## 6. Explicit limitations of client-side protection

1. **An untrusted client can always be analyzed.** Any code or data shipped to a user-controlled
   device can eventually be read, decompiled, dumped, or reimplemented by a sufficiently
   motivated analyst. NREA does not claim otherwise. Optional JS and .NET transformations add friction, not secrecy.
2. **Secrets must stay server-side.** API keys, signing keys, master keys, and entitlement
   secrets embedded in a client are recoverable. NREA's secret scanning exists to catch and
   remove them, not to hide them in the client.
3. **Server-authoritative validation is required.** Client integrity checks and anti-tamper
   signals are only hints. Games and licensed apps must validate purchases, scores, inventory,
   and entitlements on a server the attacker does not control.
4. **Client integrity is not player trust.** Verifying a release manifest proves the client
   files match what the developer signed; it does not prove the player is honest, the device is
   uncompromised, or runtime behavior is unmodified (a signed client can still be hooked or run
   under instrumentation).
5. **No DRM or access-control guarantee.** NREA is not a DRM system, license manager, or
   anti-cheat; it does not prevent cracking, piracy, or cheating, and does not attempt to.
6. **Detection is not prevention.** Scanning flags exposure; staging hardening removes or
   archives prohibited files; manifests detect later modification. None of these stops a
   determined attacker who already has the hardened release.
7. **AI Shield measures resistance, not impossibility.** The benchmark reports reconstruction
   outcomes on first-party synthetic fixtures under defined conditions; results are evidence
   about those conditions, not a universal guarantee.

---

## 7. Defensive boundaries and non-goals

NREA is a defensive software-protection and release-hygiene platform. It will **not** implement,
enable, or assist with:

- Malware concealment or stealth payload hosting
- AV/EDR evasion or bypass
- Anti-debugging or anti-VM techniques
- Analyzer interference, disruption, or tool poisoning
- Hidden prompt injection or deceptive embedded instructions aimed at AI agents
- Analyzer exhaustion / resource-budget traps designed to DoS analysis tools
- Credential theft or secret exfiltration
- DRM bypass, license cracking, or access-control bypass
- Exploit development or cheat development
- Rootkits, kernel drivers, or privilege escalation
- Attacking, scanning, or modifying software the user does not own or have authorization to protect

Any feature request that requires one of the above is out of scope and should be declined.

---

## 8. Threat-to-control mapping

| Threat | NREA controls | Crate / surface | Residual risk |
|---|---|---|---|
| T1 Copying / redistribution | Staging hardening (remove/archive prohibited non-runtime files); signed manifest for provenance; architecture advisory (move crown-jewel logic server-side) | `nrea-protect`, `nrea-integrity`, architecture advisory | Client code remains copyable/analyzable; optional obfuscation does not enforce licensing |
| T2 IP reconstruction | Exposure reduction via hardening; architecture advisory; AI Shield benchmark quantifies reconstruction resistance of fixtures/patterns | `nrea-scan`, `nrea-protect`, `nrea-benchmark` | Hardened release can still be reverse-engineered by a determined analyst |
| T3 AI-assisted understanding | Scanner flags source maps, symbols/PDBs, source, metadata that accelerate LLM understanding; hardening removes/archives them; AI Shield measures agent reconstruction success on fixtures | `nrea-scan`, `nrea-protect`, `nrea-benchmark` | Runtime behavior remains observable after optional transformations |
| T4 Accidental source exposure | Release-directory IP-exposure scan: source files, debug symbols/PDB, source maps, dev configs, metadata, proprietary assets; deterministic staging-based hardening; HTML/JSON/SARIF reports | `nrea-scan`, `nrea-protect`, `nrea-report` | New artifact types or custom build layouts may need rules/updates; scanner is pattern/heuristic-based and can miss or false-positive |
| T5 Artifact tampering | Deterministic SHA-256 manifests; Ed25519-signed manifests; integrity verification / tamper detection | `nrea-integrity`, `nrea-cli` | If private signing key leaks or verification public key is taken from an untrusted source, signatures can be forged/misled; post-install tampering of a running process is out of scope |
| T6 Resource / artifact substitution | Per-file SHA-256 manifest covers release tree; signature binds manifest; asset inventory tracks expected assets | `nrea-integrity`, `nrea-protect` | Substitution before signing is not detectable; CDN/registry compromise is detected only where verification is enforced |
| T7 Secret leakage | Secret-pattern scanning (built-in; optional external Gitleaks if installed); hardening removes/archives offending dev configs/files; reports with SARIF for CI gating | `nrea-scan`, `nrea-report` | Entropy/pattern scanners miss novel or encoded secrets; scanning is not a substitute for secret rotation and server-side storage |
| T8 Dependency compromise | Optional Syft inventory; OSV-Scanner, Trivy and Cosign availability checks only; release manifest detects changed shipped files; NREA itself keeps a small pinned dependency set with notices | `nrea-scan` integrations, `nrea-integrity`, `THIRD_PARTY_NOTICES.md` | NREA does not replace SCA/SBOM tooling; transitive dependencies of external tools are out of NREA's control |
| T9 Build substitution | Manifest + Ed25519 signature lets consumers verify the shipped tree matches what was signed; reproducible deterministic manifest enables diffing; MSBuild/Unity integration runs in the build | `nrea-integrity`, .NET MSBuild integration, Unity UPM package (experimental) | [Local attestation](provenance.md) binds a manifest, not independent proof of an honest builder; trust depends on key custody |
| T10 Client-side trust violation | Architecture advisory recommends server-authoritative validation and keeping secrets server-side; integrity verification detects modified release files at rest | architecture advisory, `nrea-integrity` | Runtime patching/hooking/memory dumps are out of scope; client integrity is not player trust |
| T11 Modified package distribution | Signed manifest verification by installer/launcher/CI; asset inventory and hash mismatch reporting | `nrea-integrity`, `nrea-report` | Consumers must actually verify; stores/installers outside NREA's control may not check |
| T12 Analyzer / agent manipulation | Explicit non-goals prohibit prompt injection, analyzer disruption, and exhaustion; reports are structured (JSON/SARIF/HTML) for legitimate tooling. `nrea-vm` may fail closed on debugger presence and integrity mismatch | policy + all crates | Third-party tools may still misinterpret findings; NREA outputs should be treated as advisory evidence |

---

## 9. Control summary

| Control | What it does | Threats addressed |
|---|---|---|
| **Scanner** (`nrea-scan`) | Scans release directories for source files, debug symbols/PDB, source maps, dev configs, metadata, secret patterns, and proprietary assets; JS/TS auditing | T2, T3, T4, T7 |
| **Staging hardening** (`nrea-protect`) | Copies release to a staging area and removes or archives prohibited non-runtime files without mutating the original directory | T1, T2, T3, T4, T7 |
| **Manifests & signing** (`nrea-integrity`) | Deterministic SHA-256 manifest of the release tree; Ed25519 signature; verification and tamper detection | T5, T6, T9, T11 |
| **Asset protection** | Asset inventory and detection/classification of proprietary assets; keeps non-runtime assets out of the shipped surface | T1, T4, T6, T11 |
| **Architecture advisory** | Secure-architecture rules that flag risky patterns and recommend server-authoritative checks and server-side secrets | T1, T2, T10 |
| **AI Shield** (`nrea-benchmark`) | Exposure assessment plus a reproducible AI reconstruction-resistance benchmark on first-party synthetic fixtures; measures reconstruction success rather than modeled token inflation | T2, T3 (evidence) |
| **Reports** (`nrea-report`) | HTML, JSON, and SARIF outputs for developers, CI, and security tooling | T4, T7, T12 (auditability) |

---

## 10. Out-of-scope environments and follow-ups

- Runtime memory protection, native packing, and virtualization of arbitrary native binaries
  (covered by other tool categories). Documented `.nrea`, marked JavaScript, and WASM i32
  modules can be virtualized by `nrea-vm`.
- Kernel-level anti-cheat and anti-VM (explicitly not NREA). User-mode debugger presence
  checks in `nrea-vm` fail closed when `--strict-runtime` is set; they are not anti-cheat.
- Hosted builder attestations and keyless signing (Cosign/Sigstore) are not implied by local Ed25519 provenance.
- Threat model should be revisited whenever a new scanner rule category, integration, or report
  format is added.
