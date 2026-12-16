use nrea_core::fsutil::{path_label, read_text_bounded, utc_now, walk, WalkOptions};
use nrea_core::glob::{any_glob, path_has_extension};
use nrea_core::model::{
    AssetRecord, CapabilityStatus, Completeness, Finding, ScanReport, Severity, SeverityCounts,
    SkippedItem, ToolInfo,
};
use nrea_core::policy::Policy;
use nrea_core::{MANIFEST_FILE, REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION};
use regex::Regex;
use std::collections::BTreeMap;
use std::path::Path;

const TEXT_EXTENSIONS: &[&str] = &[
    ".txt",
    ".md",
    ".json",
    ".xml",
    ".config",
    ".cs",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".rs",
    ".c",
    ".h",
    ".cpp",
    ".py",
    ".java",
    ".kt",
    ".html",
    ".css",
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".env",
    ".properties",
    ".ps1",
    ".sh",
    ".bat",
    ".rules",
    ".dat",
    ".map",
];

pub fn is_text_like(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".env") || lower.contains("/.env") || lower.ends_with(".env.local") {
        return true;
    }
    TEXT_EXTENSIONS.iter().any(|e| lower.ends_with(e))
}

pub(crate) fn redact(s: &str) -> String {
    let len = s.chars().count();
    format!("[redacted {len} chars]")
}

fn native_kind_summary(pe: usize, elf: usize, macho: usize) -> String {
    if macho > 0 {
        format!("{pe} PE, {elf} ELF, {macho} Mach-O")
    } else {
        format!("{pe} PE, {elf} ELF")
    }
}

pub(crate) struct SecretRule {
    pub(crate) rule_id: &'static str,
    pub(crate) title: &'static str,
    pub(crate) regex: Regex,
    pub(crate) severity: Severity,
    pub(crate) remediation: &'static str,
}

pub(crate) fn secret_rules() -> Vec<SecretRule> {
    let mk = |rule_id, title, pattern: &str, severity, remediation| SecretRule {
        rule_id,
        title,
        regex: Regex::new(pattern).expect("valid built-in secret regex"),
        severity,
        remediation,
    };
    vec![
        mk(
            "NREA-SEC-001",
            "Possible private key block embedded in release file",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
            Severity::Critical,
            "Remove the key from the release, rotate it immediately, and load secrets from a server or secret manager at runtime.",
        ),
        mk(
            "NREA-SEC-002",
            "Possible cloud access key embedded in release file",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            Severity::Critical,
            "Remove the credential, rotate it, and use short-lived server-issued credentials instead of embedding keys.",
        ),
        mk(
            "NREA-SEC-003",
            "Possible source-control token embedded in release file",
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b",
            Severity::Critical,
            "Revoke the token, remove it from the artifact, and inject credentials from CI secrets only at deploy time.",
        ),
        mk(
            "NREA-SEC-004",
            "Possible secret assignment in release file",
            r#"(?i)\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'][^"'\s<>{}$]{12,}["']"#,
            Severity::High,
            "Do not ship credentials or secret-like values. Move them server-side and use environment injection at runtime.",
        ),
        mk(
            "NREA-SEC-005",
            "Possible JSON Web Token embedded in release file",
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            Severity::High,
            "Remove the token, revoke it, and issue short-lived tokens at runtime from an authenticated service.",
        ),
    ]
}

pub fn scan_directory(root: &Path, policy: &Policy) -> Result<ScanReport, String> {
    policy.validate()?;
    let walk_opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: true,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let walked = walk(root, &walk_opts)?;
    let root_label = path_label(root);
    let mut findings: Vec<Finding> = Vec::new();
    let mut assets: Vec<AssetRecord> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let skipped: Vec<SkippedItem> = walked
        .skipped
        .iter()
        .map(|s| SkippedItem {
            path: s.path.clone(),
            reason: s.reason.clone(),
        })
        .collect();

    let secrets = secret_rules();
    let mut manifest_present = false;
    let mut jars_scanned = 0usize;
    let mut jar_failures = 0usize;
    let mut jar_entries = 0usize;
    let mut jar_class_files = 0usize;
    let mut jar_truncated = false;
    let mut jar_incomplete = false;
    let mut pcks_scanned = 0usize;
    let mut pck_failures = 0usize;
    let mut pck_entries = 0usize;
    let mut pck_truncated = false;
    let mut pck_incomplete = false;
    let mut native_scanned = 0usize;
    let mut native_pe = 0usize;
    let mut native_elf = 0usize;
    let mut native_macho = 0usize;
    let mut native_failures = 0usize;
    let mut native_truncated = false;
    let mut native_incomplete = false;
    let mut native_findings = 0usize;

    for file in &walked.files {
        let rel = &file.rel;
        let lower = rel.to_ascii_lowercase();
        let sha = file.sha256.clone().unwrap_or_default();

        if rel == MANIFEST_FILE {
            manifest_present = true;
        }
        // NREA's own metadata files are not release content.
        if !rel.contains('/') && rel.starts_with(&policy.protect.metadata_prefix) {
            continue;
        }

        // Asset classification.
        let (sensitivity, reason) = if any_glob(&policy.assets.sensitive_globs, rel) {
            (
                "sensitive",
                "matches policy assets.sensitive_globs (developer-marked proprietary asset)",
            )
        } else if any_glob(&policy.assets.internal_globs, rel) {
            ("internal", "matches policy assets.internal_globs")
        } else if any_glob(&policy.assets.public_globs, rel) {
            ("public", "matches policy assets.public_globs")
        } else {
            ("unknown", "no asset classification rule matched")
        };
        assets.push(AssetRecord {
            path: rel.clone(),
            sensitivity: sensitivity.to_string(),
            size: file.size,
            sha256: sha.clone(),
            reason: reason.to_string(),
        });
        if sensitivity == "sensitive" {
            findings.push(Finding {
                id: format!("NREA-ASSET-001:{rel}"),
                rule_id: "NREA-ASSET-001".into(),
                title: "Sensitive proprietary asset present in public release tree".into(),
                severity: Severity::Medium,
                category: "asset-exposure".into(),
                path: rel.clone(),
                origin: "builtin-scanner".into(),
                evidence: format!(
                    "Policy classifies this {}-byte file as a sensitive asset ({}).",
                    file.size, reason
                ),
                remediation: "Exclude the asset from the public release, store it privately, and deliver it through authenticated access control. Encryption on an untrusted client is not an absolute boundary.".into(),
            });
        }

        // Source code exposure.
        if path_has_extension(rel, &policy.scan.deny_source_extensions)
            || any_glob(&policy.scan.deny_source_globs, rel)
        {
            findings.push(Finding {
                id: format!("NREA-SRC-001:{rel}"),
                rule_id: "NREA-SRC-001".into(),
                title: "Source code file shipped in release artifact".into(),
                severity: Severity::High,
                category: "source-exposure".into(),
                path: rel.clone(),
                origin: "builtin-scanner".into(),
                evidence: format!(
                    "File matches shipped-source policy ({}-byte text source).",
                    file.size
                ),
                remediation: "Remove source files from the release staging output; ship only compiled/minified runtime artifacts. Keep sources in the private repository.".into(),
            });
        }

        // Debug symbols.
        if path_has_extension(rel, &policy.scan.debug_symbol_extensions)
            || any_glob(&policy.scan.debug_symbol_globs, rel)
        {
            findings.push(Finding {
                id: format!("NREA-DBG-001:{rel}"),
                rule_id: "NREA-DBG-001".into(),
                title: "Debug symbols shipped in release artifact".into(),
                severity: Severity::Medium,
                category: "debug-symbol-exposure".into(),
                path: rel.clone(),
                origin: "builtin-scanner".into(),
                evidence: format!(
                    "Debug symbol file present ({}-byte); symbols ease function and variable reconstruction.",
                    file.size
                ),
                remediation: "Archive symbols in a private symbol store outside the public artifact and strip/split debug info in the release build.".into(),
            });
        }

        // Source maps: only JSON source-map files are flagged. Other `.map` files
        // (for example Mono runtime XML settings.map files) are runtime configuration,
        // not JavaScript source maps, and must not be archived or removed.
        if path_has_extension(rel, &policy.scan.source_map_extensions) {
            let mut source_map_finding: Option<Finding> = None;
            if let Ok(text) = read_text_bounded(&file.abs, policy.limits.max_file_read_bytes) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                    let is_source_map = v.is_object()
                        && (v.get("sources").is_some()
                            || v.get("mappings").is_some()
                            || v.get("sections").is_some());
                    if is_source_map {
                        let has_sources = v
                            .get("sources")
                            .and_then(|s| s.as_array())
                            .map(|a| !a.is_empty())
                            .unwrap_or(false);
                        let content_len = v
                            .get("sourcesContent")
                            .and_then(|s| s.as_array())
                            .map(|a| a.iter().filter(|x| x.is_string()).count())
                            .unwrap_or(0);
                        let has_content = has_sources && content_len > 0;
                        let evidence = if has_content {
                            format!(
                                "Source map references original sources; sourcesContent entries: {content_len}."
                            )
                        } else if has_sources {
                            "Source map references original source files (no embedded sourcesContent)."
                                .to_string()
                        } else {
                            format!("Source map file present ({}-byte JSON).", file.size)
                        };
                        source_map_finding = Some(Finding {
                            id: format!("NREA-MAP-001:{rel}"),
                            rule_id: "NREA-MAP-001".into(),
                            title: if has_content {
                                "Source map exposing embedded original source".into()
                            } else {
                                "Source map shipped in release artifact".into()
                            },
                            severity: if has_content { Severity::High } else { Severity::Medium },
                            category: "source-map-exposure".into(),
                            path: rel.clone(),
                            origin: "builtin-scanner".into(),
                            evidence,
                            remediation: "Do not ship source maps publicly. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service.".into(),
                        });
                    }
                }
            }
            if let Some(f) = source_map_finding {
                findings.push(f);
            }
        }

        // Development configurations (generic policy globs plus Java/Spring-style
        // dev config names such as application-dev.properties or config/dev.properties).
        if any_glob(&policy.scan.dev_config_globs, rel)
            || lower.ends_with(".env")
            || crate::jar::is_java_dev_config(rel)
        {
            findings.push(Finding {
                id: format!("NREA-CFG-001:{rel}"),
                rule_id: "NREA-CFG-001".into(),
                title: "Development configuration shipped in release artifact".into(),
                severity: Severity::High,
                category: "config-exposure".into(),
                path: rel.clone(),
                origin: "builtin-scanner".into(),
                evidence: format!(
                    "Development configuration file present ({}-byte). Dev configs often carry internal endpoints, flags, or placeholder credentials.",
                    file.size
                ),
                remediation: "Ship only production configuration with no secrets; remove development config files from the release staging output.".into(),
            });
        }

        // Internal documentation.
        if any_glob(&policy.scan.internal_doc_globs, rel) {
            findings.push(Finding {
                id: format!("NREA-DOC-001:{rel}"),
                rule_id: "NREA-DOC-001".into(),
                title: "Internal design or developer notes shipped in release artifact".into(),
                severity: Severity::Medium,
                category: "documentation-exposure".into(),
                path: rel.clone(),
                origin: "builtin-scanner".into(),
                evidence: format!(
                    "Internal document present ({}-byte); design notes reveal business rules to human and AI analysts.",
                    file.size
                ),
                remediation: "Keep internal notes in the private repository; remove them from the release staging output.".into(),
            });
        }

        // Sensitive metadata.
        if any_glob(&policy.scan.sensitive_metadata_globs, rel) {
            findings.push(Finding {
                id: format!("NREA-META-001:{rel}"),
                rule_id: "NREA-META-001".into(),
                title: "Sensitive metadata or developer artifact shipped".into(),
                severity: Severity::Low,
                category: "metadata-exposure".into(),
                path: rel.clone(),
                origin: "builtin-scanner".into(),
                evidence: format!("Metadata file present ({}-byte).", file.size),
                remediation:
                    "Exclude editor, OS, and packaging metadata from the release staging output."
                        .into(),
            });
        }

        // Content-based checks (bounded reads only).
        if is_text_like(rel) && file.size > 0 && file.size <= policy.limits.max_file_read_bytes {
            if let Ok(text) = read_text_bounded(&file.abs, policy.limits.max_file_read_bytes) {
                if policy.scan.secret_scan {
                    for rule in &secrets {
                        if let Some(m) = rule.regex.find(&text) {
                            findings.push(Finding {
                                id: format!("{}:{rel}", rule.rule_id),
                                rule_id: rule.rule_id.into(),
                                title: rule.title.into(),
                                severity: rule.severity,
                                category: "secret-exposure".into(),
                                path: rel.clone(),
                                origin: "builtin-scanner".into(),
                                evidence: format!(
                                    "Pattern matched in file content: {}",
                                    redact(m.as_str())
                                ),
                                remediation: rule.remediation.into(),
                            });
                        }
                    }
                }
                let lower_text = text.to_ascii_lowercase();
                let mut arch_keywords: Vec<String> = policy.architecture.keywords.clone();
                if arch_keywords.is_empty() {
                    arch_keywords = policy.scan.architecture_keywords.clone();
                }
                for kw in &arch_keywords {
                    if !kw.is_empty() && lower_text.contains(&kw.to_ascii_lowercase()) {
                        let recommendation = if policy.architecture.recommendation.is_empty() {
                            "Consider moving sensitive business decisions and entitlement checks server-side."
                        } else {
                            policy.architecture.recommendation.as_str()
                        };
                        findings.push(Finding {
                            id: format!("NREA-ARCH-001:{rel}"),
                            rule_id: "NREA-ARCH-001".into(),
                            title: "Possible client-side security or entitlement logic".into(),
                            severity: Severity::Low,
                            category: "architecture-advisory".into(),
                            path: rel.clone(),
                            origin: "builtin-scanner".into(),
                            evidence: format!(
                                "Policy keyword '{}' found in file content; review whether this decision belongs on a trusted server.",
                                kw
                            ),
                            remediation: recommendation.to_string(),
                        });
                        break;
                    }
                }
            }
        }

        // Java archive auditing (read-only, bounded). JAR/WAR files are binary
        // assets, so they are not treated as text or source files; findings are
        // emitted for exposed entries and class debug attributes inside them.
        if crate::jar::is_java_archive(rel) {
            match crate::jar::scan_jar_file(rel, &file.abs, policy) {
                Ok(audit) => {
                    jars_scanned += 1;
                    jar_entries += audit.entries;
                    jar_class_files += audit.class_files;
                    jar_truncated = jar_truncated || audit.truncated;
                    jar_incomplete = jar_incomplete || audit.incomplete;
                    for note in audit.notes {
                        notes.push(format!("Java archive '{rel}': {note}"));
                    }
                    findings.extend(audit.findings);
                }
                Err(e) => {
                    jar_failures += 1;
                    notes.push(format!("Java archive '{rel}' could not be inspected: {e}"));
                }
            }
        }

        // Godot PCK archive auditing (read-only, bounded). PCK files are
        // binary assets and are never extracted or rewritten.
        if crate::godot::is_godot_pck(rel) {
            match crate::godot::scan_pck_file(rel, &file.abs, policy) {
                Ok(audit) => {
                    pcks_scanned += 1;
                    pck_entries += audit.entries;
                    pck_truncated = pck_truncated || audit.truncated;
                    pck_incomplete = pck_incomplete || audit.incomplete;
                    for note in audit.notes {
                        notes.push(format!("Godot PCK '{rel}': {note}"));
                    }
                    findings.extend(audit.findings);
                }
                Err(e) => {
                    pck_failures += 1;
                    notes.push(format!("Godot PCK '{rel}' could not be inspected: {e}"));
                }
            }
        }

        // Native binary (PE/ELF/Mach-O) metadata auditing (read-only, bounded).
        // Binaries are reported, never executed or rewritten.
        if crate::native::is_native_candidate(rel) {
            match crate::native::scan_native_file(rel, &file.abs) {
                Ok(audit) => {
                    native_scanned += 1;
                    match audit.kind {
                        crate::native::NativeKind::Pe => native_pe += 1,
                        crate::native::NativeKind::Elf => native_elf += 1,
                        crate::native::NativeKind::MachO => native_macho += 1,
                    }
                    native_truncated = native_truncated || audit.truncated;
                    native_incomplete = native_incomplete || audit.incomplete;
                    native_findings += audit.findings.len();
                    for note in audit.notes {
                        notes.push(format!("Native binary '{rel}': {note}"));
                    }
                    findings.extend(audit.findings);
                }
                Err(e) => {
                    native_failures += 1;
                    notes.push(format!("Native binary '{rel}' could not be inspected: {e}"));
                }
            }
        }
    }

    if policy.scan.check_manifest && !manifest_present {
        findings.push(Finding {
            id: "NREA-INT-001:.".into(),
            rule_id: "NREA-INT-001".into(),
            title: "No NREA integrity manifest found in release root".into(),
            severity: Severity::Low,
            category: "integrity-missing".into(),
            path: ".".into(),
            origin: "builtin-scanner".into(),
            evidence: format!("{MANIFEST_FILE} was not found at the release root."),
            remediation: "Run `nrea protect <release> --output <staged>` to generate a deterministic SHA-256 manifest and optional Ed25519 signature, then verify with `nrea verify`.".into(),
        });
    }

    // Optional external adapters (gated by policy.scan.secret_scan). Missing,
    // skipped, or failed tools are reported as UNKNOWN/SKIPPED, never clean.
    let external = crate::external::run_external_adapters(root, policy.scan.secret_scan);
    findings.extend(external.findings);

    // Apply explicit policy ignore globs and record how many findings were suppressed.
    if !policy.scan.ignore_globs.is_empty() {
        let before = findings.len();
        findings.retain(|f| !any_glob(&policy.scan.ignore_globs, &f.path));
        let suppressed = before - findings.len();
        if suppressed > 0 {
            notes.push(format!(
                "{suppressed} finding(s) suppressed by policy scan.ignore_globs (review the ignore list)."
            ));
        }
    }

    // Deterministic ordering: severity (high first), then path, then rule, then id.
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.id.cmp(&b.id))
    });

    let summary = SeverityCounts::from_findings(&findings);

    // Capability statuses (honest about what ran and what did not).
    let mut capabilities = vec![
        CapabilityStatus {
            id: "exposure-scan".into(),
            name: "Built-in IP exposure scanner".into(),
            status: "supported".into(),
            detail: format!(
                "Scanned {} files ({} bytes) with {} findings.",
                walked.files.len(),
                walked.total_bytes,
                findings.len()
            ),
        },
        CapabilityStatus {
            id: "asset-inventory".into(),
            name: "Asset inventory and classification".into(),
            status: "supported".into(),
            detail: format!("Classified {} files using policy asset rules.", assets.len()),
        },
        CapabilityStatus {
            id: "jar-auditing".into(),
            name: "Java archive (JAR/WAR) auditing".into(),
            status: "supported".into(),
            detail: if jars_scanned == 0 && jar_failures == 0 {
                "No .jar/.war archives present; entry-level Java archive inspection did not run for this release.".into()
            } else {
                format!(
                    "Audited {} Java archive(s) ({} entries, {} class files; {} archive(s) could not be opened). Archives are reported, not rewritten.",
                    jars_scanned, jar_entries, jar_class_files, jar_failures
                )
            },
        },
        CapabilityStatus {
            id: "godot-pck-auditing".into(),
            name: "Godot PCK archive auditing".into(),
            status: "supported".into(),
            detail: if pcks_scanned == 0 && pck_failures == 0 {
                "No .pck archives present; Godot PCK entry-level inspection did not run for this release.".into()
            } else if pck_truncated || pck_incomplete {
                format!(
                    "Audited {} Godot PCK archive(s) ({} entries; {} archive(s) could not be opened); inspection bounds or unreadable entries made PCK results incomplete. PCK contents are reported, not rewritten.",
                    pcks_scanned, pck_entries, pck_failures
                )
            } else {
                format!(
                    "Audited {} Godot PCK archive(s) ({} entries; {} archive(s) could not be opened). PCK contents are reported, not rewritten.",
                    pcks_scanned, pck_entries, pck_failures
                )
            },
        },
        CapabilityStatus {
            id: "native-binary-metadata".into(),
            name: "Native binary (PE/ELF/Mach-O) metadata auditing".into(),
            status: "supported".into(),
            detail: if native_scanned == 0 && native_failures == 0 {
                "No native PE/ELF/Mach-O binaries with recognized extensions (.exe/.dll/.sys/.so/.elf/.out/.dylib/.macho/.bundle/.o) present; bounded PE/ELF/Mach-O metadata inspection did not run for this release.".into()
            } else if native_truncated || native_incomplete {
                format!(
                    "Inspected {native_scanned} native binary/binaries ({}; {native_failures} could not be inspected) with {native_findings} native metadata finding(s); parser bounds or inconsistent metadata made native results incomplete. Headers, section tables, load commands, debug-directory metadata, PE export-directory names, and ELF .dynsym defined exports only; binaries are not rewritten.",
                    native_kind_summary(native_pe, native_elf, native_macho)
                )
            } else {
                format!(
                    "Inspected {native_scanned} native binary/binaries ({}; {native_failures} could not be inspected) with {native_findings} native metadata finding(s). Headers, section tables, load commands, debug-directory metadata, PE export-directory names, and ELF .dynsym defined exports only; binaries are not rewritten.",
                    native_kind_summary(native_pe, native_elf, native_macho)
                )
            },
        },
        CapabilityStatus {
            id: "binary-rewriting".into(),
            name: "Native binary rewriting / virtualization".into(),
            status: "unsupported".into(),
            detail: "NREA does not rewrite native binaries or add packers. Use compiler/linker hardening and platform release settings.".into(),
        },
    ];
    capabilities.extend(external.capabilities);

    let mut limitations = vec![
        "Client-side protection cannot make software impossible to analyze. A determined analyst with the artifact can always observe its behavior.".into(),
        "NREA reports exposure and tamper evidence; it does not prove that a client is trustworthy.".into(),
        "Keep secrets and authoritative business decisions on a server you control.".into(),
        "Built-in secret detection is pattern-based and may miss novel formats; optional external adapters (gitleaks, syft, osv-scanner, trivy, cosign) only run when installed on PATH and policy.scan.secret_scan is true. Missing or skipped tools are UNKNOWN/SKIPPED, not clean.".into(),
        format!(
            "Java archive (.jar/.war) auditing is read-only and bounded (max {} MiB archive file, {} entries, {} MiB per entry, {} MiB total inspected, max {}:1 declared compression ratio for class entries). It does not decompile, deobfuscate, or rewrite archives. Class debug exposure is a constant-pool marker heuristic (SourceFile/LineNumberTable/LocalVariableTable) and may miss stripped classes or match code strings; rebuild release classes with `javac -g:none` and consider ProGuard/R8.",
            crate::jar::MAX_ARCHIVE_BYTES / (1024 * 1024),
            crate::jar::MAX_JAR_ENTRIES,
            crate::jar::MAX_ENTRY_UNCOMPRESSED_BYTES / (1024 * 1024),
            crate::jar::MAX_TOTAL_INSPECTED_BYTES / (1024 * 1024),
            crate::jar::MAX_ENTRY_COMPRESSION_RATIO
        ),
        format!(
            "Godot PCK (.pck) auditing is read-only and bounded (max {} MiB archive file, {} entries, {} byte entry paths, {} MiB per entry, {} MiB total inspected). Supported pack format versions are 1 (Godot 3.x) and 2 (Godot 4.x); encrypted directories, encrypted entries, unsupported versions/flags, and corrupt or truncated archives are not decrypted or inspected and mark the scan incomplete. NREA does not extract, repack, or rewrite PCK files.",
            crate::godot::MAX_ARCHIVE_BYTES / (1024 * 1024),
            crate::godot::MAX_PCK_ENTRIES,
            crate::godot::MAX_PATH_LENGTH,
            crate::godot::MAX_ENTRY_INSPECTED_BYTES / (1024 * 1024),
            crate::godot::MAX_TOTAL_INSPECTED_BYTES / (1024 * 1024)
        ),
        format!(
            "Native binary (PE/ELF) auditing is read-only and bounded (max {} MiB file, max {} PE sections, max {} ELF sections, max {} MiB ELF section-name table, {} PE debug-directory entries, {} byte CodeView/debuglink path reads, max {} PE export names, max {} MiB PE export directory, {} byte export-name reads, max {} ELF .dynsym symbols, max {} MiB ELF .dynstr, max {} exported names reported); Mach-O metadata auditing is read-only and bounded (max {} load commands, max {} sections, max {} MiB load-command bytes, max {} fat slices). It inspects headers, section tables, PE debug-directory CodeView records, PE export-directory exported names, ELF .symtab/.dynsym/.gnu_debuglink metadata, and Mach-O segments/sections/LC_SYMTAB/LC_UUID/LC_CODE_SIGNATURE metadata only; it does not disassemble, decompile, execute, or rewrite binaries, does not follow external PDB/debug files, does not verify code signatures, does not inspect the Mach-O exports trie, and does not detect packers or obfuscators. Extensionless native executables are not classified. Corrupt, truncated, oversized, unsupported, or inconsistent native candidates mark the scan incomplete. Stripped binaries with only undefined dynamic imports produce no native findings, while defined dynamic exports report Low advisories; stripped binaries remain executable and analyzable; rebuild releases without debug info and with a minimal exported API surface (see docs/native-hardening.md and docs/native-auditing.md).",
            crate::native::MAX_NATIVE_BYTES / (1024 * 1024),
            crate::native::MAX_PE_SECTIONS,
            crate::native::MAX_ELF_SECTIONS,
            crate::native::MAX_SHSTRTAB_BYTES / (1024 * 1024),
            crate::native::MAX_PE_DEBUG_ENTRIES,
            crate::native::MAX_DEBUG_DATA_READ_BYTES,
            crate::native::MAX_PE_EXPORT_NAMES,
            crate::native::MAX_PE_EXPORT_DIR_BYTES / (1024 * 1024),
            crate::native::MAX_EXPORT_NAME_READ_BYTES,
            crate::native::MAX_ELF_DYNSYM_SYMBOLS,
            crate::native::MAX_ELF_DYNSTR_BYTES / (1024 * 1024),
            crate::native::MAX_EXPORTED_NAMES_REPORTED,
            crate::native::MAX_MACHO_LOAD_COMMANDS,
            crate::native::MAX_MACHO_SECTIONS,
            crate::native::MAX_MACHO_LOAD_COMMAND_BYTES / (1024 * 1024),
            crate::native::MAX_MACHO_FAT_ARCHS
        ),
    ];
    if walked.truncated {
        limitations.push("Scan was truncated by policy limits; results are incomplete.".into());
        notes.push(
            "Scan hit configured depth/file/byte limits; increase limits only for trusted inputs."
                .into(),
        );
    }
    if jar_truncated {
        limitations.push(
            "Java archive inspection hit entry, byte, or compression-ratio bounds; archive findings may be incomplete."
                .into(),
        );
        notes.push(
            "Java archive inspection was truncated by the built-in entry/byte/ratio limits.".into(),
        );
    }
    if jar_failures > 0 {
        limitations.push(format!(
            "{jar_failures} Java archive(s) could not be inspected (unreadable, corrupt, empty, or larger than the {} MiB archive size limit); findings for those archives are not claimed and results are incomplete.",
            crate::jar::MAX_ARCHIVE_BYTES / (1024 * 1024)
        ));
        notes.push(format!(
            "{jar_failures} Java archive(s) could not be inspected; see completeness.notes for per-archive reasons."
        ));
    }
    if jar_incomplete {
        limitations.push(
            "Java archive inspection skipped unreadable, duplicate, encrypted, or unsupported entries; archive findings may be incomplete."
                .into(),
        );
        notes.push(
            "Java archive inspection was incomplete because one or more archive entries could not be fully inspected."
                .into(),
        );
    }
    if pck_truncated {
        limitations.push(
            "Godot PCK inspection hit entry, path, or byte bounds; PCK findings may be incomplete."
                .into(),
        );
        notes.push(
            "Godot PCK inspection was truncated by the built-in entry/path/byte limits.".into(),
        );
    }
    if pck_failures > 0 {
        limitations.push(format!(
            "{pck_failures} Godot PCK archive(s) could not be inspected (unreadable, corrupt, empty, encrypted directory, unsupported format version/flags, or larger than the {} MiB archive size limit); findings for those archives are not claimed and results are incomplete.",
            crate::godot::MAX_ARCHIVE_BYTES / (1024 * 1024)
        ));
        notes.push(format!(
            "{pck_failures} Godot PCK archive(s) could not be inspected; see completeness.notes for per-archive reasons."
        ));
    }
    if pck_incomplete {
        limitations.push(
            "Godot PCK inspection skipped unreadable, duplicate, encrypted, unsupported, removal, empty, or unsafe-path entries; PCK findings may be incomplete."
                .into(),
        );
        notes.push(
            "Godot PCK inspection was incomplete because one or more archive entries could not be fully inspected."
                .into(),
        );
    }
    if native_truncated {
        limitations.push(
            "Native binary inspection hit section, debug-directory, load-command, export, or string-table bounds; native findings may be incomplete."
                .into(),
        );
        notes.push(
            "Native binary inspection was truncated by the built-in section/debug-directory/load-command/export/string-table limits."
                .into(),
        );
    }
    if native_failures > 0 {
        limitations.push(format!(
            "{native_failures} native binary/binaries could not be inspected (unreadable, empty, corrupt, truncated, oversized, or unsupported format); findings for those binaries are not claimed and results are incomplete."
        ));
        notes.push(format!(
            "{native_failures} native binary/binaries could not be inspected; see completeness.notes for per-file reasons."
        ));
    }
    if native_incomplete {
        limitations.push(
            "Native binary inspection encountered inconsistent metadata, out-of-bounds sections/symbol/export ranges, unresolved names, or truncated debug records; native findings may be incomplete."
                .into(),
        );
        notes.push(
            "Native binary inspection was incomplete because one or more binaries had metadata that could not be fully inspected."
                .into(),
        );
    }
    if !skipped.is_empty() {
        notes.push(format!(
            "{} entries were skipped (symlinks/reparse points or limits); see completeness.skipped.",
            skipped.len()
        ));
    }

    let complete = !walked.truncated
        && !jar_truncated
        && !jar_incomplete
        && jar_failures == 0
        && !pck_truncated
        && !pck_incomplete
        && pck_failures == 0
        && !native_truncated
        && !native_incomplete
        && native_failures == 0;
    let report = ScanReport {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        tool: ToolInfo {
            name: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
        },
        generated_utc: utc_now(),
        root_label,
        profile: policy.profile.as_str().into(),
        policy_name: policy.name.clone(),
        policy_schema_version: policy.schema_version.clone(),
        files_scanned: walked.files.len(),
        directories_scanned: walked.directories,
        total_bytes: walked.total_bytes,
        findings,
        summary,
        assets,
        capabilities,
        completeness: Completeness {
            complete,
            skipped,
            notes,
        },
        limitations,
    };
    // Keep a stable index map for potential future dedupe checks.
    let mut _seen: BTreeMap<String, usize> = BTreeMap::new();
    for f in &report.findings {
        *_seen.entry(f.id.clone()).or_insert(0) += 1;
    }
    Ok(report)
}
