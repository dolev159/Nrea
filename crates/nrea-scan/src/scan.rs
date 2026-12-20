use nrea_core::fsutil::{path_label, read_text_bounded, utc_now, walk, WalkOptions, WalkedFile};
use nrea_core::glob::{any_glob, path_has_extension};
use nrea_core::json::parse_unique_json;
use nrea_core::model::{
    AssetRecord, CapabilityStatus, Completeness, Finding, ScanReport, Severity, SeverityCounts,
    SkippedItem, ToolInfo,
};
use nrea_core::policy::Policy;
use nrea_core::{MANIFEST_FILE, REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION};
use regex::Regex;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Upper bound on per-scan worker threads. Keeps parallel file inspection
/// bounded even on hosts with many logical CPUs.
const MAX_SCAN_WORKERS: usize = 8;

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
    ".plist",
    ".entitlements",
    ".npmrc",
];

/// True for root-level NREA tool metadata that must not be treated as release content.
pub fn is_nrea_tool_metadata(path: &str, metadata_prefix: &str) -> bool {
    if path.contains('/') || path.contains('\\') {
        return false;
    }
    matches!(
        path,
        nrea_core::MANIFEST_FILE | nrea_core::SIGNATURE_FILE | nrea_core::ACTIONS_FILE
    ) || (path.starts_with(metadata_prefix) && path.ends_with(".json"))
}

/// Template env files are meant to ship as documentation, not as live secrets.
/// Secret-pattern rules still inspect their contents.
pub fn is_env_template(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        name,
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist" | ".env.defaults"
    )
}

pub fn is_text_like(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".env") || lower.contains("/.env") || lower.ends_with(".env.local") {
        return true;
    }
    // Private key files: PEM/OpenSSH text under key-ish names, including the
    // extension-less OpenSSH defaults (id_rsa, id_ed25519, ...).
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".ppk")
        || lower == ".envrc"
        || name == ".envrc"
        || matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519")
    {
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
            // Require key material after the header (real or JSON-escaped line breaks, optional
            // RFC 1421 headers such as Proc-Type/DEK-Info, or a split string literal such as
            // `"...\n" + "MIIE..."`) so code that only compares against
            // the bare header string (for example a pkcs8.indexOf(header) check) is not flagged.
            r#"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\s|\\+[rn]|["'`]\s*[+,.]?\s*["'`])*(?:[A-Za-z][A-Za-z-]*:[^\r\n\\]*(?:\s|\\+[rn]|["'`]\s*[+,.]?\s*["'`])+)*[A-Za-z0-9+/]{4,}"#,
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

struct ArchKeyword {
    label: String,
    lower: String,
}

struct ScanShared<'a> {
    policy: &'a Policy,
    secrets: &'a [SecretRule],
    arch_keywords: Vec<ArchKeyword>,
    arch_recommendation: &'a str,
    iostore_allowed: std::collections::HashSet<String>,
}

impl<'a> ScanShared<'a> {
    fn new(
        policy: &'a Policy,
        secrets: &'a [SecretRule],
        iostore_allowed: std::collections::HashSet<String>,
    ) -> Self {
        let keyword_source: &[String] = if policy.architecture.keywords.is_empty() {
            &policy.scan.architecture_keywords
        } else {
            &policy.architecture.keywords
        };
        let arch_keywords = keyword_source
            .iter()
            .filter(|kw| !kw.is_empty())
            .map(|kw| ArchKeyword {
                label: kw.clone(),
                lower: kw.to_ascii_lowercase(),
            })
            .collect();
        let arch_recommendation = if policy.architecture.recommendation.is_empty() {
            "Consider moving sensitive business decisions and entitlement checks server-side."
        } else {
            policy.architecture.recommendation.as_str()
        };
        ScanShared {
            policy,
            secrets,
            arch_keywords,
            arch_recommendation,
            iostore_allowed,
        }
    }
}

#[derive(Default)]
struct FileInspection {
    asset: Option<AssetRecord>,
    findings: Vec<Finding>,
    notes: Vec<String>,
    jars_scanned: usize,
    jar_failures: usize,
    jar_entries: usize,
    jar_class_files: usize,
    jar_truncated: bool,
    jar_incomplete: bool,
    pcks_scanned: usize,
    pck_failures: usize,
    pck_entries: usize,
    pck_truncated: bool,
    pck_incomplete: bool,
    unreal_paks_scanned: usize,
    unreal_entries: usize,
    unreal_failures: usize,
    unreal_truncated: bool,
    unreal_incomplete: bool,
    unreal_iostore_scanned: usize,
    unreal_iostore_failures: usize,
    unreal_iostore_findings: usize,
    native_scanned: usize,
    native_pe: usize,
    native_elf: usize,
    native_macho: usize,
    native_failures: usize,
    native_truncated: bool,
    native_incomplete: bool,
    native_findings: usize,
    wasm_scanned: usize,
    wasm_failures: usize,
    wasm_unsupported: usize,
    packed_scanned: usize,
    packed_failures: usize,
    packed_entries: usize,
    packed_truncated: bool,
    packed_incomplete: bool,
    /// Text-like file whose content was not inspected (too large or unreadable).
    content_skipped: Option<SkippedItem>,
    /// Packed archives the built-in scanner does not inspect (APK/AAB/IPA/ASAR/ZIP).
    uninspected_archives: Vec<SkippedItem>,
}

fn inspect_wasm(file: &WalkedFile, out: &mut FileInspection) {
    let metadata = match crate::wasm::classify(&file.abs) {
        crate::wasm::WasmClass::Complete(metadata) => metadata,
        crate::wasm::WasmClass::Unsupported(reason) => {
            out.wasm_unsupported += 1;
            out.notes.push(format!(
                "WebAssembly file '{}' is unsupported: {reason}. Metadata findings are not claimed for this file.",
                file.rel
            ));
            return;
        }
        crate::wasm::WasmClass::Incomplete(reason) => {
            out.wasm_failures += 1;
            out.notes.push(format!(
                "WebAssembly metadata incomplete for '{}': {reason}.",
                file.rel
            ));
            return;
        }
    };
    out.wasm_scanned += 1;
    for (count, rule, title, severity, remediation) in [
        (metadata.names, "NREA-WASM-001", "WebAssembly name metadata present", Severity::Low,
            "Check whether diagnostic names are needed in production; keep a private symbolized build for debugging."),
        (metadata.debug, "NREA-WASM-002", "WebAssembly debug metadata present", Severity::Medium,
            "Build without embedded DWARF for distribution and retain debug artifacts privately."),
        (metadata.references, "NREA-WASM-003", "WebAssembly debug or source map reference present", Severity::Medium,
            "Review production source map and debug link settings. Keep sidecars private; a reference alone does not prove availability."),
    ] {
        if count > 0 {
            out.findings.push(Finding {
                id: format!("{rule}:{}", file.rel),
                rule_id: rule.into(),
                title: title.into(),
                severity,
                category: "wasm-metadata".into(),
                path: file.rel.clone(),
                origin: "builtin-scanner".into(),
                evidence: format!("{count} matching WebAssembly custom section(s); payloads not inspected."),
                remediation: remediation.into(),
            });
        }
    }
}

fn resolve_worker_count(files_len: usize, worker_limit: Option<usize>) -> usize {
    if files_len <= 1 {
        return 1;
    }
    let workers = match worker_limit {
        Some(limit) => limit.clamp(1, MAX_SCAN_WORKERS),
        None => std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, MAX_SCAN_WORKERS),
    };
    workers.min(files_len).max(1)
}

fn inspect_file_safely(
    file: &WalkedFile,
    shared: &ScanShared<'_>,
) -> Result<FileInspection, String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inspect_file(file, shared))) {
        Ok(inspection) => Ok(inspection),
        Err(_) => Err(format!(
            "file inspection failed unexpectedly for '{}'",
            file.rel
        )),
    }
}

/// Minimal standard base64 decoder for inline `data:` source maps. Invalid
/// input returns `None`; whitespace is ignored.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in input.as_bytes() {
        if c == b'=' {
            break;
        }
        if c.is_ascii_whitespace() {
            continue;
        }
        acc = (acc << 6) | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// NREA-MAP-002: a JavaScript or CSS file that embeds its whole source map as
/// a `data:` URL. Removing `.map` files does not remove this exposure.
fn inline_source_map_finding(rel: &str, text: &str) -> Option<Finding> {
    let lower = rel.to_ascii_lowercase();
    if ![".js", ".mjs", ".cjs", ".css"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        return None;
    }
    let marker = "sourceMappingURL=data:";
    let start = text.rfind(marker)? + marker.len();
    let rest = &text[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '*' || c == '"' || c == '\'')
        .unwrap_or(rest.len());
    let url = &rest[..end];
    let (meta, payload) = url.split_once(',').unwrap_or((url, ""));
    let decoded = if meta.ends_with(";base64") {
        decode_base64(payload)
    } else {
        Some(payload.as_bytes().to_vec())
    };
    // Only a payload that really is a source map counts; code that merely
    // builds such a comment (source-map libraries, loaders) is not exposure.
    let map = decoded
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .filter(|v| v.is_object() && (v.get("mappings").is_some() || v.get("sources").is_some()))?;
    let content_entries = map
        .get("sourcesContent")
        .and_then(|s| s.as_array())
        .map(|a| a.iter().filter(|x| x.is_string()).count())
        .unwrap_or(0);
    let embeds_source = content_entries > 0;
    Some(Finding {
        id: format!("NREA-MAP-002:{rel}"),
        rule_id: "NREA-MAP-002".into(),
        title: if embeds_source {
            "Inline source map embeds original source".into()
        } else {
            "Inline source map embedded in shipped bundle".into()
        },
        severity: if embeds_source {
            Severity::High
        } else {
            Severity::Medium
        },
        category: "source-map-exposure".into(),
        path: rel.to_string(),
        origin: "builtin-scanner".into(),
        evidence: format!(
            "sourceMappingURL data: URL of {} chars; sourcesContent entries: {content_entries}. Deleting .map files does not remove an inline map.",
            url.len()
        ),
        remediation: "Rebuild with external (or no) source maps, for example devtool 'hidden-source-map' or esbuild --sourcemap=external, and keep the maps private.".into(),
    })
}

/// NREA-DBG-002: shipped configuration that leaves a debugger or inspector
/// attachable in production. These need a rebuild, so `protect` does not
/// remove them; they stay visible until the build is fixed.
fn debug_posture_findings(rel: &str, text: &str) -> Vec<Finding> {
    let lower = rel.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    // Third-party package manifests and prose mention these flags routinely.
    if lower.contains("node_modules/") || lower.ends_with(".md") || lower.ends_with(".txt") {
        return Vec::new();
    }
    let mut hits: Vec<(&str, Severity, String)> = Vec::new();
    if lower.ends_with(".entitlements") || lower.ends_with(".plist") {
        for key in ["get-task-allow", "com.apple.security.get-task-allow"] {
            let tag = format!("<key>{key}</key>");
            if let Some(i) = text.find(&tag) {
                let after = text[i + tag.len()..].trim_start();
                if after.starts_with("<true/>") {
                    hits.push((
                        "macOS/iOS entitlement",
                        Severity::High,
                        format!("'{key}' is true: any local process can attach a debugger to the shipped app."),
                    ));
                    break;
                }
            }
        }
    }
    if file == "androidmanifest.xml" {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("android:debuggable=\"true\"") {
            hits.push((
                "Android manifest",
                Severity::High,
                "android:debuggable=\"true\" lets adb attach a debugger and read app data.".into(),
            ));
        }
    }
    if file == "package.json"
        || file == ".npmrc"
        || lower.ends_with(".env")
        || lower.ends_with(".envrc")
    {
        if let Some(flag) = ["--inspect-brk", "--inspect"]
            .into_iter()
            .find(|f| text.contains(f))
        {
            hits.push((
                "Node.js inspector",
                Severity::Medium,
                format!(
                    "Shipped launch configuration contains '{flag}', which opens the V8 inspector."
                ),
            ));
        }
    }
    let launch_config = file == "package.json"
        || file == ".npmrc"
        || lower.ends_with(".env")
        || lower.ends_with(".envrc");
    let switch_call = [
        "appendSwitch('remote-debugging-port'",
        "appendSwitch(\"remote-debugging-port\"",
    ]
    .iter()
    .any(|p| text.contains(p));
    if switch_call || (launch_config && text.contains("--remote-debugging-port")) {
        hits.push((
            "Chromium remote debugging",
            Severity::Medium,
            "Shipped code or launch configuration enables 'remote-debugging-port', which exposes the DevTools protocol."
                .into(),
        ));
    }
    hits.into_iter()
        .map(|(what, severity, evidence)| Finding {
            id: format!("NREA-DBG-002:{rel}:{what}"),
            rule_id: "NREA-DBG-002".into(),
            title: format!("Production debug posture: {what} debugger attach enabled"),
            severity,
            category: "debug-posture".into(),
            path: rel.to_string(),
            origin: "builtin-scanner".into(),
            evidence,
            remediation: "Disable the debug flag in the release build configuration and rebuild. Local attach cannot be fully prevented on a machine the user controls; keep secrets and authoritative logic on a server.".into(),
        })
        .collect()
}

fn source_finding(rel: &str, size: u64) -> Finding {
    Finding {
        id: format!("NREA-SRC-001:{rel}"),
        rule_id: "NREA-SRC-001".into(),
        title: "Source code file shipped in release artifact".into(),
        severity: Severity::High,
        category: "source-exposure".into(),
        path: rel.to_string(),
        origin: "builtin-scanner".into(),
        evidence: format!("File matches shipped-source policy ({size}-byte text source)."),
        remediation: "Remove source files from the release staging output; ship only compiled/minified runtime artifacts. Keep sources in the private repository.".into(),
    }
}

fn inspect_file(file: &WalkedFile, shared: &ScanShared<'_>) -> FileInspection {
    let policy = shared.policy;
    let mut out = FileInspection::default();
    let rel = &file.rel;
    let lower = rel.to_ascii_lowercase();
    let sha = match file.sha256.clone() {
        Some(value) => value,
        None => match nrea_core::fsutil::sha256_file(&file.abs) {
            Ok((value, _)) => value,
            Err(e) => {
                out.content_skipped = Some(SkippedItem {
                    path: rel.clone(),
                    reason: format!("unreadable: {e}"),
                });
                return out;
            }
        },
    };

    // NREA's own metadata files are not release content. Match the known
    // tool JSON names rather than every root file that shares the `nrea-`
    // prefix, so release artifacts such as `nrea-android-demo.apk` stay visible.
    if is_nrea_tool_metadata(rel, &policy.protect.metadata_prefix) {
        return out;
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
    out.asset = Some(AssetRecord {
        path: rel.clone(),
        sensitivity: sensitivity.to_string(),
        size: file.size,
        sha256: sha,
        reason: reason.to_string(),
    });
    if crate::packed::is_inspectable_packed_archive(rel) {
        match crate::packed::scan_packed_file(rel, &file.abs, policy) {
            Ok(audit) => {
                out.packed_scanned += 1;
                out.packed_entries += audit.entries;
                out.packed_truncated |= audit.truncated;
                out.packed_incomplete |= audit.incomplete;
                for note in audit.notes {
                    out.notes.push(format!("Packed archive '{rel}': {note}"));
                }
                out.findings.extend(audit.findings);
            }
            Err(e) => {
                out.packed_failures += 1;
                out.uninspected_archives.push(SkippedItem {
                    path: rel.clone(),
                    reason: format!("packed archive could not be inspected: {e}"),
                });
                out.notes.push(format!(
                    "Packed archive '{rel}' could not be inspected: {e}"
                ));
            }
        }
    } else if crate::zip_preflight::is_uninspected_packed_archive(rel) {
        out.uninspected_archives.push(SkippedItem {
            path: rel.clone(),
            reason: "packed archive is present but the built-in scanner does not inspect this compressed format; contents are unsupported/uninspected and the scan is incomplete".into(),
        });
        out.notes.push(format!(
            "Packed archive '{rel}' was not inspected by the built-in scanner; results for its contents are not claimed."
        ));
    } else if lower.ends_with(".pak") && !crate::unreal::has_unreal_pak_magic(&file.abs) {
        out.uninspected_archives.push(SkippedItem {
            path: rel.clone(),
            reason: "generic .pak file without Unreal footer magic was not inspected".into(),
        });
        out.notes.push(format!(
            "Generic pak '{rel}' was not inspected; results for its contents are not claimed."
        ));
    } else if lower.ends_with(".utoc") && !crate::unreal_iostore::has_iostore_magic(&file.abs) {
        out.uninspected_archives.push(SkippedItem {
            path: rel.clone(),
            reason: "generic .utoc file without IoStore magic was not inspected".into(),
        });
        out.notes.push(format!(
            "Generic IoStore-like file '{rel}' was not inspected; results for its contents are not claimed."
        ));
    }

    if sensitivity == "sensitive" {
        out.findings.push(Finding {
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

    // Source code exposure. Readable JavaScript is confirmed after the bounded
    // content read so collapsed production bundles are not treated as source.
    let source_path_match = crate::source::matches_shipped_source(rel, policy);
    let defer_js_source = source_path_match && crate::source::is_javascript_path(rel);
    if source_path_match && !defer_js_source {
        out.findings.push(source_finding(rel, file.size));
    }

    // Debug symbols.
    if path_has_extension(rel, &policy.scan.debug_symbol_extensions)
        || any_glob(&policy.scan.debug_symbol_globs, rel)
    {
        out.findings.push(Finding {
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
        if file.size > policy.limits.max_file_read_bytes {
            out.content_skipped = Some(SkippedItem {
                path: rel.clone(),
                reason: format!(
                    "source map content not inspected: {} bytes exceeds max_file_read_bytes {}",
                    file.size, policy.limits.max_file_read_bytes
                ),
            });
        } else if let Ok(text) = read_text_bounded(&file.abs, policy.limits.max_file_read_bytes) {
            let cleaned = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
            let (value_opt, duplicate_keys, parse_failed) = match parse_unique_json(cleaned) {
                Ok(v) => (Some(v), false, false),
                Err(e) => {
                    let duplicate = e.contains("duplicate JSON object key");
                    let lenient = if duplicate {
                        serde_json::from_str::<serde_json::Value>(cleaned).ok()
                    } else {
                        None
                    };
                    (lenient, duplicate, true)
                }
            };
            let mut found = false;
            if let Some(v) = value_opt {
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
                    let mut evidence = if has_content {
                        format!(
                            "Source map references original sources; sourcesContent entries: {content_len}."
                        )
                    } else if has_sources {
                        "Source map references original source files (no embedded sourcesContent)."
                            .to_string()
                    } else {
                        format!("Source map file present ({}-byte JSON).", file.size)
                    };
                    if duplicate_keys {
                        evidence.push_str(" Duplicate JSON object keys were present; strict parsing failed and the map is still treated as a shipped source map (fail-closed).");
                    }
                    source_map_finding = Some(Finding {
                        id: format!("NREA-MAP-001:{rel}"),
                        rule_id: "NREA-MAP-001".into(),
                        title: if has_content {
                            "Source map exposing embedded original source".into()
                        } else {
                            "Source map shipped in release artifact".into()
                        },
                        severity: if has_content {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        category: "source-map-exposure".into(),
                        path: rel.clone(),
                        origin: "builtin-scanner".into(),
                        evidence,
                        remediation: "Do not ship source maps publicly. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service.".into(),
                    });
                    found = true;
                }
            }
            if !found && parse_failed {
                let json_like = cleaned.starts_with('{');
                if duplicate_keys || json_like {
                    let evidence = if duplicate_keys {
                        "Source map JSON contains duplicate object keys; strict parsing failed but the .map JSON is treated as a shipped source map (fail-closed).".to_string()
                    } else {
                        "JSON-like .map file could not be parsed (malformed, truncated or invalid encoding); treated as a shipped source map candidate (fail-closed).".to_string()
                    };
                    source_map_finding = Some(Finding {
                        id: format!("NREA-MAP-001:{rel}"),
                        rule_id: "NREA-MAP-001".into(),
                        title: "Ambiguous or unparseable JSON source map candidate".into(),
                        severity: Severity::Medium,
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
            out.findings.push(f);
        }
    }

    // Development configurations (generic policy globs plus Java/Spring-style
    // dev config names such as application-dev.properties or config/dev.properties).
    if !is_env_template(rel)
        && (any_glob(&policy.scan.dev_config_globs, rel)
            || lower.ends_with(".env")
            || lower.ends_with(".envrc")
            || crate::jar::is_java_dev_config(rel))
    {
        out.findings.push(Finding {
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
        out.findings.push(Finding {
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
        out.findings.push(Finding {
            id: format!("NREA-META-001:{rel}"),
            rule_id: "NREA-META-001".into(),
            title: "Sensitive metadata or developer artifact shipped".into(),
            severity: Severity::Low,
            category: "metadata-exposure".into(),
            path: rel.clone(),
            origin: "builtin-scanner".into(),
            evidence: format!("Metadata file present ({}-byte).", file.size),
            remediation:
                "Exclude editor, OS, and packaging metadata from the release staging output.".into(),
        });
    }

    // Content-based checks (bounded reads only). A text-like file whose content
    // cannot be inspected makes the scan incomplete instead of silently clean.
    if is_text_like(rel) && file.size > policy.limits.max_file_read_bytes {
        out.content_skipped = Some(SkippedItem {
            path: rel.clone(),
            reason: format!(
                "content not inspected: {} bytes exceeds max_file_read_bytes {}",
                file.size, policy.limits.max_file_read_bytes
            ),
        });
        if defer_js_source {
            out.findings.push(source_finding(rel, file.size));
        }
    }
    if is_text_like(rel) && file.size > 0 && file.size <= policy.limits.max_file_read_bytes {
        let content = read_text_bounded(&file.abs, policy.limits.max_file_read_bytes);
        if let Err(e) = &content {
            out.content_skipped = Some(SkippedItem {
                path: rel.clone(),
                reason: format!("content not inspected: {e}"),
            });
        }
        if defer_js_source {
            let text = content.as_ref().ok().map(String::as_str);
            if crate::source::matches_shipped_source_content(rel, policy, text) {
                out.findings.push(source_finding(rel, file.size));
            }
        }
        if let Ok(text) = content {
            if policy.scan.secret_scan {
                for rule in shared.secrets {
                    if let Some(m) = rule.regex.find(&text) {
                        out.findings.push(Finding {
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
            if let Some(f) = inline_source_map_finding(rel, &text) {
                out.findings.push(f);
            }
            out.findings.extend(debug_posture_findings(rel, &text));
            let lower_text = text.to_ascii_lowercase();
            for kw in &shared.arch_keywords {
                if lower_text.contains(kw.lower.as_str()) {
                    out.findings.push(Finding {
                        id: format!("NREA-ARCH-001:{rel}"),
                        rule_id: "NREA-ARCH-001".into(),
                        title: "Possible client-side security or entitlement logic".into(),
                        severity: Severity::Low,
                        category: "architecture-advisory".into(),
                        path: rel.clone(),
                        origin: "builtin-scanner".into(),
                        evidence: format!(
                            "Policy keyword '{}' found in file content; review whether this decision belongs on a trusted server.",
                            kw.label
                        ),
                        remediation: shared.arch_recommendation.to_string(),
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
                out.jars_scanned += 1;
                out.jar_entries += audit.entries;
                out.jar_class_files += audit.class_files;
                out.jar_truncated |= audit.truncated;
                out.jar_incomplete |= audit.incomplete;
                for note in audit.notes {
                    out.notes.push(format!("Java archive '{rel}': {note}"));
                }
                out.findings.extend(audit.findings);
            }
            Err(e) => {
                out.jar_failures += 1;
                out.notes
                    .push(format!("Java archive '{rel}' could not be inspected: {e}"));
            }
        }
    }

    // Godot PCK archive auditing (read-only, bounded). PCK files are
    // binary assets and are never extracted or rewritten.
    if crate::godot::is_godot_pck(rel) {
        match crate::godot::scan_pck_file(rel, &file.abs, policy) {
            Ok(audit) => {
                out.pcks_scanned += 1;
                out.pck_entries += audit.entries;
                out.pck_truncated |= audit.truncated;
                out.pck_incomplete |= audit.incomplete;
                for note in audit.notes {
                    out.notes.push(format!("Godot PCK '{rel}': {note}"));
                }
                out.findings.extend(audit.findings);
            }
            Err(e) => {
                out.pck_failures += 1;
                out.notes
                    .push(format!("Godot PCK '{rel}' could not be inspected: {e}"));
            }
        }
    }

    // Unreal pak index auditing (read-only, bounded path/metadata subset).
    // Generic .pak files without Unreal footer magic stay opaque binaries.
    if crate::unreal::is_unreal_pak(rel) && crate::unreal::has_unreal_pak_magic(&file.abs) {
        let audit = crate::unreal::scan_pak_file_for_policy(rel, &file.abs, policy);
        if audit.incomplete {
            out.unreal_failures += 1;
        } else {
            out.unreal_paks_scanned += 1;
            out.unreal_entries += audit.entries;
        }
        out.unreal_truncated |= audit.truncated;
        out.unreal_incomplete |= audit.incomplete;
        for note in audit.notes {
            out.notes.push(format!("Unreal pak '{rel}': {note}"));
        }
        out.findings.extend(audit.findings);
    }

    // Unreal IoStore (.utoc) metadata auditing (read-only, bounded).
    // Generic .utoc files without IoStore magic stay opaque binaries.
    if lower.ends_with(".utoc")
        && crate::unreal_iostore::has_iostore_magic(&file.abs)
        && shared.iostore_allowed.contains(rel)
    {
        let mut limits = crate::unreal_iostore::IostoreLimits::default();
        limits.max_iostore_bytes = limits
            .max_iostore_bytes
            .min(policy.limits.max_archive_bytes);
        limits.max_iostore_read_bytes = limits
            .max_iostore_read_bytes
            .min(policy.limits.max_archive_memory_bytes);
        let audit = crate::unreal_iostore::scan_iostore_container(rel, &file.abs, &limits);
        if audit.container.error.is_some() {
            out.unreal_iostore_failures += 1;
        } else {
            out.unreal_iostore_scanned += 1;
        }
        out.unreal_iostore_findings += audit.findings.len();
        for note in audit.notes {
            out.notes.push(format!("Unreal IoStore '{rel}': {note}"));
        }
        out.findings.extend(audit.findings);
    }

    // Native binary (PE/ELF/Mach-O) metadata auditing (read-only, bounded).
    // Binaries are reported, never executed or rewritten.
    if lower.ends_with(".wasm") {
        inspect_wasm(file, &mut out);
    }
    if crate::native::is_native_candidate(rel) {
        match crate::native::scan_candidate(rel, &file.abs) {
            Ok(None) => {}
            Ok(Some(audit)) => {
                out.native_scanned += 1;
                match audit.kind {
                    crate::native::NativeKind::Pe => out.native_pe += 1,
                    crate::native::NativeKind::Elf => out.native_elf += 1,
                    crate::native::NativeKind::MachO => out.native_macho += 1,
                }
                out.native_truncated |= audit.truncated;
                out.native_incomplete |= audit.incomplete;
                out.native_findings += audit.findings.len();
                for note in audit.notes {
                    out.notes.push(format!("Native binary '{rel}': {note}"));
                }
                out.findings.extend(audit.findings);
            }
            Err(e) => {
                out.native_failures += 1;
                out.notes
                    .push(format!("Native binary '{rel}' could not be inspected: {e}"));
            }
        }
    }

    out
}

fn inspect_files(
    files: &[WalkedFile],
    shared: &ScanShared<'_>,
    worker_limit: Option<usize>,
) -> Result<Vec<FileInspection>, String> {
    let workers = resolve_worker_count(files.len(), worker_limit);
    if workers <= 1 {
        let mut inspections = Vec::with_capacity(files.len());
        for file in files {
            inspections.push(inspect_file_safely(file, shared)?);
        }
        return Ok(inspections);
    }

    let next = AtomicUsize::new(0);
    let collected: Mutex<Vec<(usize, Result<FileInspection, String>)>> =
        Mutex::new(Vec::with_capacity(files.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let next = &next;
            let collected = &collected;
            let spawn_result = std::thread::Builder::new()
                .name("nrea-scan-worker".into())
                .spawn_scoped(scope, move || {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let mut local = Vec::new();
                        loop {
                            let index = next.fetch_add(1, Ordering::Relaxed);
                            if index >= files.len() {
                                break;
                            }
                            local.push((index, inspect_file_safely(&files[index], shared)));
                        }
                        let mut guard = collected.lock().unwrap_or_else(|e| e.into_inner());
                        guard.extend(local);
                    }));
                });
            if spawn_result.is_err() {
                // Thread creation can fail under resource pressure; keep the scan
                // fail-safe by stopping further spawns and completing any unprocessed
                // slots sequentially below.
                break;
            }
        }
    });

    let mut collected = collected.into_inner().unwrap_or_else(|e| e.into_inner());
    collected.sort_by_key(|(index, _)| *index);
    let mut slots: Vec<Option<Result<FileInspection, String>>> =
        (0..files.len()).map(|_| None).collect();
    for (index, inspection) in collected {
        if index < slots.len() {
            slots[index] = Some(inspection);
        }
    }
    let mut inspections = Vec::with_capacity(files.len());
    for (index, slot) in slots.iter_mut().enumerate() {
        let inspection = match slot.take() {
            Some(inspection) => inspection?,
            None => inspect_file_safely(&files[index], shared)?,
        };
        inspections.push(inspection);
    }
    Ok(inspections)
}

pub fn scan_directory(root: &Path, policy: &Policy) -> Result<ScanReport, String> {
    scan_directory_with_worker_limit(root, policy, None)
}

fn scan_directory_with_worker_limit(
    root: &Path,
    policy: &Policy,
    worker_limit: Option<usize>,
) -> Result<ScanReport, String> {
    policy.validate()?;
    let walk_opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: false,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let walked = walk(root, &walk_opts)?;
    let root_label = path_label(root);
    let mut findings: Vec<Finding> = Vec::new();
    let mut assets: Vec<AssetRecord> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut skipped: Vec<SkippedItem> = walked
        .skipped
        .iter()
        .map(|s| SkippedItem {
            path: s.path.clone(),
            reason: s.reason.clone(),
        })
        .collect();

    let secrets = secret_rules();
    let iostore_limit = crate::unreal_iostore::IostoreLimits::default().max_containers;
    let mut iostore_candidates: Vec<String> = walked
        .files
        .iter()
        .filter(|f| {
            f.rel.to_ascii_lowercase().ends_with(".utoc")
                && crate::unreal_iostore::has_iostore_magic(&f.abs)
        })
        .map(|f| f.rel.clone())
        .collect();
    iostore_candidates.sort();
    let iostore_limit_exceeded = iostore_candidates.len() > iostore_limit;
    let iostore_allowed: std::collections::HashSet<String> =
        iostore_candidates.into_iter().take(iostore_limit).collect();
    let shared = ScanShared::new(policy, &secrets, iostore_allowed);
    let manifest_present = walked.files.iter().any(|f| f.rel == MANIFEST_FILE);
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
    let mut unreal_paks_scanned = 0usize;
    let mut unreal_entries = 0usize;
    let mut unreal_failures = 0usize;
    let mut unreal_truncated = false;
    let mut unreal_incomplete = false;
    let mut unreal_iostore_scanned = 0usize;
    let mut unreal_iostore_failures = 0usize;
    let mut unreal_iostore_findings = 0usize;
    let mut native_scanned = 0usize;
    let mut native_pe = 0usize;
    let mut native_elf = 0usize;
    let mut native_macho = 0usize;
    let mut native_failures = 0usize;
    let mut native_truncated = false;
    let mut native_incomplete = false;
    let mut native_findings = 0usize;
    let mut wasm_scanned = 0usize;
    let mut wasm_failures = 0usize;
    let mut wasm_unsupported = 0usize;
    let mut packed_scanned = 0usize;
    let mut packed_failures = 0usize;
    let mut packed_entries = 0usize;
    let mut packed_truncated = false;
    let mut packed_incomplete = false;
    let mut uninspected_archives = 0usize;

    let mut content_skipped = 0usize;
    let inspections = inspect_files(&walked.files, &shared, worker_limit)?;
    for inspection in inspections {
        if let Some(asset) = inspection.asset {
            assets.push(asset);
        }
        findings.extend(inspection.findings);
        notes.extend(inspection.notes);
        if let Some(item) = inspection.content_skipped {
            skipped.push(item);
            content_skipped += 1;
        }
        for item in inspection.uninspected_archives {
            skipped.push(item);
            uninspected_archives += 1;
        }
        jars_scanned += inspection.jars_scanned;
        jar_failures += inspection.jar_failures;
        jar_entries += inspection.jar_entries;
        jar_class_files += inspection.jar_class_files;
        jar_truncated |= inspection.jar_truncated;
        jar_incomplete |= inspection.jar_incomplete;
        pcks_scanned += inspection.pcks_scanned;
        pck_failures += inspection.pck_failures;
        pck_entries += inspection.pck_entries;
        pck_truncated |= inspection.pck_truncated;
        pck_incomplete |= inspection.pck_incomplete;
        unreal_paks_scanned += inspection.unreal_paks_scanned;
        unreal_entries += inspection.unreal_entries;
        unreal_failures += inspection.unreal_failures;
        unreal_truncated |= inspection.unreal_truncated;
        unreal_incomplete |= inspection.unreal_incomplete;
        unreal_iostore_scanned += inspection.unreal_iostore_scanned;
        unreal_iostore_failures += inspection.unreal_iostore_failures;
        unreal_iostore_findings += inspection.unreal_iostore_findings;
        native_scanned += inspection.native_scanned;
        native_pe += inspection.native_pe;
        native_elf += inspection.native_elf;
        native_macho += inspection.native_macho;
        native_failures += inspection.native_failures;
        native_truncated |= inspection.native_truncated;
        native_incomplete |= inspection.native_incomplete;
        native_findings += inspection.native_findings;
        wasm_scanned += inspection.wasm_scanned;
        wasm_failures += inspection.wasm_failures;
        wasm_unsupported += inspection.wasm_unsupported;
        packed_scanned += inspection.packed_scanned;
        packed_failures += inspection.packed_failures;
        packed_entries += inspection.packed_entries;
        packed_truncated |= inspection.packed_truncated;
        packed_incomplete |= inspection.packed_incomplete;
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
            id: "unreal-pak-auditing".into(),
            name: "Unreal Engine pak path/metadata auditing".into(),
            status: "experimental".into(),
            detail: if unreal_paks_scanned == 0 && unreal_failures == 0 {
                "No .pak archives present; Unreal pak index inspection did not run for this release.".into()
            } else if unreal_truncated || unreal_incomplete {
                format!(
                    "Audited {} Unreal pak archive(s) ({} entries; {} archive(s) could not be inspected); bounds, format errors, or uninspected compressed/encrypted entries made pak results incomplete. Path/metadata findings only; archive contents are not extracted or rewritten.",
                    unreal_paks_scanned, unreal_entries, unreal_failures
                )
            } else {
                format!(
                    "Audited {} Unreal pak archive(s) ({} entries; {} archive(s) could not be inspected). Path/metadata findings only; archive contents are not extracted or rewritten.",
                    unreal_paks_scanned, unreal_entries, unreal_failures
                )
            },
        },
        CapabilityStatus {
            id: "unreal-iostore-auditing".into(),
            name: "Unreal Engine IoStore (.utoc) metadata auditing".into(),
            status: "experimental".into(),
            detail: if unreal_iostore_scanned == 0 && unreal_iostore_failures == 0 {
                "No .utoc containers present; Unreal IoStore metadata inspection did not run for this release.".into()
            } else {
                format!(
                    "Audited {} Unreal IoStore container(s) with {} finding(s); {} container(s) could not be inspected. Header/compression-method metadata only; chunk payloads and paired .ucas content are not read or rewritten.",
                    unreal_iostore_scanned, unreal_iostore_findings, unreal_iostore_failures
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
    if wasm_scanned + wasm_failures + wasm_unsupported > 0 {
        capabilities.push(CapabilityStatus {
            id: "wasm-metadata".into(),
            name: "WebAssembly custom section metadata".into(),
            status: "experimental".into(),
            detail: format!("Inspected {wasm_scanned} core module(s); {wasm_failures} incomplete; {wasm_unsupported} unsupported. Section headers and custom section names only; no payload validation or execution."),
        });
    }
    if packed_scanned + packed_failures > 0 {
        capabilities.push(CapabilityStatus {
            id: "packed-archive-auditing".into(),
            name: "ZIP/APK/AAB/IPA/ASAR/TAR archive auditing".into(),
            status: "supported".into(),
            detail: format!(
                "Audited {packed_scanned} packed archive(s) ({packed_entries} entries); {packed_failures} archive(s) could not be inspected. Encrypted or unsupported members are reported and never extracted."
            ),
        });
    }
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
            "Godot PCK (.pck) auditing is read-only and bounded (max {} MiB archive file, {} entries, {} byte entry paths, {} MiB per entry, {} MiB total inspected). Supported pack format versions are 1 (Godot 3.x), 2 (Godot 4.x), and 4 (Godot 4.7+); encrypted directories, encrypted entries, sparse bundles, delta patches, unsupported versions/flags, overlapping or out-of-bounds format 4 entry ranges, and corrupt or truncated archives are not decrypted or inspected and mark the scan incomplete. NREA reads header/directory metadata and bounded text-entry byte ranges only; it does not extract, repack, or rewrite PCK files.",
            crate::godot::MAX_ARCHIVE_BYTES / (1024 * 1024),
            crate::godot::MAX_PCK_ENTRIES,
            crate::godot::MAX_PATH_LENGTH,
            crate::godot::MAX_ENTRY_INSPECTED_BYTES / (1024 * 1024),
            crate::godot::MAX_TOTAL_INSPECTED_BYTES / (1024 * 1024)
        ),
        format!(
            "Native binary (PE/ELF) auditing is read-only and bounded (max {} MiB file, max {} PE sections, max {} ELF sections, max {} MiB ELF section-name table, {} PE debug-directory entries, {} byte CodeView/debuglink path reads, max {} PE export names, max {} MiB PE export directory, {} byte export-name reads, max {} ELF .dynsym symbols, max {} MiB ELF .dynstr, max {} exported names reported); Mach-O metadata auditing is read-only and bounded (max {} load commands, max {} sections, max {} MiB load-command bytes, max {} fat slices). It inspects headers, section tables, PE debug-directory CodeView records, PE export-directory exported names, ELF .symtab/.dynsym/.gnu_debuglink metadata, and Mach-O segments/sections/LC_SYMTAB/LC_UUID/LC_CODE_SIGNATURE metadata only; it does not disassemble, decompile, execute, or rewrite binaries, does not follow external PDB/debug files, does not verify code signatures, does not inspect the Mach-O exports trie, and does not detect packers or obfuscators. Extensionless files are only checked for Mach-O magic directly under Contents/MacOS at the scan root or in an .app bundle. Corrupt, truncated, oversized, unsupported, or inconsistent native candidates mark the scan incomplete. Stripped binaries with only undefined dynamic imports produce no native findings, while defined dynamic exports report Low advisories; stripped binaries remain executable and analyzable; rebuild releases without debug info and with a minimal exported API surface (see docs/native-hardening.md and docs/native-auditing.md).",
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
    if wasm_scanned + wasm_failures + wasm_unsupported > 0 {
        limitations.push("WebAssembly inspection is limited to .wasm core module framing and recognized custom section names. No module validation, source map lookup, execution or rewriting. Incomplete modules contribute no WebAssembly findings. Unsupported versions are classified without treating the rest of the scan as incomplete.".into());
    }
    if packed_truncated || packed_incomplete || packed_failures > 0 {
        limitations.push(
            "Packed ZIP/APK/AAB/IPA/ASAR/TAR inspection hit bounds or encountered encrypted, nested, or unreadable members; archive findings may be incomplete."
                .into(),
        );
        notes.push(
            "Packed archive inspection was incomplete or truncated; see completeness notes.".into(),
        );
    }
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
            "{pck_failures} Godot PCK archive(s) could not be inspected (unreadable, corrupt, empty, encrypted directory, sparse bundle, unsupported format version/flags, or larger than the {} MiB archive size limit); findings for those archives are not claimed and results are incomplete.",
            crate::godot::MAX_ARCHIVE_BYTES / (1024 * 1024)
        ));
        notes.push(format!(
            "{pck_failures} Godot PCK archive(s) could not be inspected; see completeness.notes for per-archive reasons."
        ));
    }
    if pck_incomplete {
        limitations.push(
            "Godot PCK inspection skipped unreadable, duplicate, encrypted, delta, unsupported, removal, overlapping, out-of-bounds, empty, or unsafe-path entries; PCK findings may be incomplete."
                .into(),
        );
        notes.push(
            "Godot PCK inspection was incomplete because one or more archive entries could not be fully inspected."
                .into(),
        );
    }
    if unreal_truncated {
        limitations.push(
            "Unreal pak inspection hit entry or index bounds; pak findings may be incomplete."
                .into(),
        );
        notes
            .push("Unreal pak inspection was truncated by the built-in entry/index limits.".into());
    }
    if unreal_failures > 0 {
        limitations.push(format!(
            "{unreal_failures} Unreal pak archive(s) could not be inspected (unreadable, corrupt, encrypted index, unsupported version, or larger than the {} MiB archive size limit); findings for those archives are not claimed and results are incomplete.",
            crate::unreal::MAX_ARCHIVE_BYTES / (1024 * 1024)
        ));
        notes.push(format!(
            "{unreal_failures} Unreal pak archive(s) could not be inspected; see completeness.notes for per-archive reasons."
        ));
    }
    if unreal_paks_scanned + unreal_failures > 0 {
        limitations.push(
            "Built-in Unreal pak auditing inspects bounded path/metadata entries and bounded unencrypted, uncompressed text-like entries (NREA-PAK-001..010); compressed/encrypted entries are not extracted and .ucas chunk payloads are not read; no decryption or rewriting is performed.".into(),
        );
    }
    if unreal_iostore_failures > 0 {
        limitations.push(format!(
            "{unreal_iostore_failures} Unreal IoStore (.utoc) container(s) could not be inspected (unreadable, corrupt, truncated, unsupported version/encryption, or larger than the built-in limit); findings for those containers are not claimed and results are incomplete."
        ));
        notes.push(format!(
            "{unreal_iostore_failures} Unreal IoStore container(s) could not be inspected; see completeness.notes for per-container reasons."
        ));
    }
    if iostore_limit_exceeded {
        limitations.push(format!(
            "More than {iostore_limit} Unreal IoStore (.utoc) containers were present; only the first {iostore_limit} sorted paths were inspected and results are incomplete."
        ));
        notes.push(format!(
            "Unreal IoStore container inspection was limited to {iostore_limit} containers; remaining containers were not inspected."
        ));
    }
    if unreal_iostore_scanned + unreal_iostore_failures > 0 {
        limitations.push(
            "Built-in Unreal IoStore auditing reads only bounded .utoc header and compression-method metadata (NREA-IOSTORE-001..003); it never reads, extracts or decrypts .ucas chunk payloads and does not validate container signatures.".into(),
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
    if uninspected_archives > 0 {
        limitations.push(format!(
            "{uninspected_archives} packed archive(s) were present but not inspected by the built-in scanner (corrupt ZIP-family/ASAR/TAR, or unrecognized pak/utoc). Their contents are unsupported/uninspected; the scan is incomplete and is not reported as fully clean."
        ));
        notes.push(format!(
            "{uninspected_archives} packed archive(s) were not inspected; see completeness.skipped."
        ));
    }
    if !skipped.is_empty() {
        notes.push(format!(
            "{} entries were skipped (symlinks/reparse points, limits, unreadable or uninspected content); see completeness.skipped.",
            skipped.len()
        ));
    }

    let complete = !walked.is_partial()
        && content_skipped == 0
        && uninspected_archives == 0
        && !jar_truncated
        && !jar_incomplete
        && jar_failures == 0
        && !pck_truncated
        && !pck_incomplete
        && pck_failures == 0
        && !unreal_truncated
        && !unreal_incomplete
        && unreal_failures == 0
        && unreal_iostore_failures == 0
        && !iostore_limit_exceeded
        && !native_truncated
        && !native_incomplete
        && native_failures == 0
        && wasm_failures == 0
        && packed_failures == 0
        && !packed_truncated
        && !packed_incomplete;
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
        external_sbom: external.sbom,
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

#[cfg(test)]
mod tests {
    use super::*;
    use nrea_core::policy::Profile;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Python 3 for fixture generation; `python3` on Windows may be the Store stub.
    fn python_cmd() -> std::process::Command {
        for name in ["python3", "python"] {
            let ok = std::process::Command::new(name)
                .args(["-c", "import sys; assert sys.version_info[0] == 3"])
                .output()
                .is_ok_and(|o| o.status.success());
            if ok {
                return std::process::Command::new(name);
            }
        }
        std::process::Command::new("python3")
    }

    static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "nrea-scan-unit-{}-{}-{}-{}",
                tag,
                std::process::id(),
                nanos,
                seq
            ));
            fs::create_dir_all(&path).unwrap();
            TempDir { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn scan_normalized(root: &Path, policy: &Policy, workers: Option<usize>) -> ScanReport {
        let mut report = scan_directory_with_worker_limit(root, policy, workers).unwrap();
        report.generated_utc.clear();
        report
    }

    fn assert_reports_identical(left: &ScanReport, right: &ScanReport) {
        assert_eq!(left, right);
        let left_json = serde_json::to_string(left).unwrap();
        let right_json = serde_json::to_string(right).unwrap();
        assert_eq!(left_json, right_json);
    }

    #[test]
    fn wasm_metadata_is_redacted_aggregated_and_incomplete_on_framing_errors() {
        let tmp = TempDir::new("wasm");
        let mut policy = Policy::for_profile(Profile::Standard);
        policy.scan.secret_scan = false;
        let mut module = b"\0asm\x01\0\0\0".to_vec();
        for label in ["name", "name", ".debug_private", "sourceMappingURL"] {
            let payload = b"private-payload";
            module.extend([
                0,
                (1 + label.len() + payload.len()) as u8,
                label.len() as u8,
            ]);
            module.extend(label.as_bytes());
            module.extend(payload);
        }
        fs::write(tmp.path.join("demo.WASM"), &module).unwrap();
        let report = scan_normalized(&tmp.path, &policy, Some(1));
        assert!(report.completeness.complete);
        let findings: Vec<_> = report
            .findings
            .iter()
            .filter(|item| item.category == "wasm-metadata")
            .collect();
        assert_eq!(findings.len(), 3);
        for (rule, severity, count) in [
            ("NREA-WASM-001", Severity::Low, 2),
            ("NREA-WASM-002", Severity::Medium, 1),
            ("NREA-WASM-003", Severity::Medium, 1),
        ] {
            let item = findings.iter().find(|item| item.rule_id == rule).unwrap();
            assert_eq!(item.id, format!("{rule}:demo.WASM"));
            assert_eq!(item.severity, severity);
            assert!(item.evidence.starts_with(&format!("{count} matching")));
        }
        module.extend([0, 128]);
        fs::write(tmp.path.join("broken.wasm"), module).unwrap();
        let mixed = scan_normalized(&tmp.path, &policy, Some(2));
        assert!(!mixed.completeness.complete);
        assert_eq!(mixed.findings, report.findings);
        assert!(mixed
            .capabilities
            .iter()
            .any(|item| item.id == "wasm-metadata" && item.detail.contains("1 incomplete")));
        let json = serde_json::to_string(&mixed).unwrap();
        assert!(json.contains("broken.wasm"));
        assert!(!json.contains(".debug_private"));
        assert!(!json.contains("private-payload"));
        assert_reports_identical(&mixed, &scan_normalized(&tmp.path, &policy, Some(1)));
    }

    #[test]
    fn worker_count_is_bounded_and_small_trees_are_sequential() {
        assert_eq!(resolve_worker_count(0, None), 1);
        assert_eq!(resolve_worker_count(1, None), 1);
        assert_eq!(resolve_worker_count(100, Some(0)), 1);
        assert_eq!(resolve_worker_count(100, Some(1)), 1);
        assert_eq!(resolve_worker_count(100, Some(3)), 3);
        assert_eq!(resolve_worker_count(2, Some(8)), 2);
        assert_eq!(resolve_worker_count(100, Some(100)), MAX_SCAN_WORKERS);
        let auto = resolve_worker_count(100, None);
        assert!((1..=MAX_SCAN_WORKERS).contains(&auto));
    }

    #[test]
    fn empty_and_small_trees_match_between_sequential_and_parallel() {
        let tmp = TempDir::new("small");
        let policy = Policy::for_profile(Profile::Standard);

        let empty = tmp.path.join("empty");
        fs::create_dir_all(&empty).unwrap();
        let empty_seq = scan_normalized(&empty, &policy, Some(1));
        let empty_par = scan_normalized(&empty, &policy, Some(8));
        assert_reports_identical(&empty_seq, &empty_par);
        assert_eq!(empty_seq.files_scanned, 0);
        assert!(empty_seq.assets.is_empty());
        assert!(empty_seq
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-INT-001"));

        let small = tmp.path.join("small");
        write_file(&small.join("a.txt"), "hello\n");
        write_file(&small.join("b.txt"), "world\n");
        let small_seq = scan_normalized(&small, &policy, Some(1));
        let small_par = scan_normalized(&small, &policy, Some(2));
        let small_auto = scan_normalized(&small, &policy, None);
        assert_reports_identical(&small_seq, &small_par);
        assert_reports_identical(&small_seq, &small_auto);
        assert_eq!(small_seq.files_scanned, 2);
        assert_eq!(small_seq.assets.len(), 2);
    }

    #[test]
    fn parallel_scan_matches_sequential_on_many_files_and_error_paths() {
        let tmp = TempDir::new("parallel");
        let rel = tmp.path.join("release");
        write_file(&rel.join("nrea-manifest.json"), "{}\n");
        write_file(&rel.join("README.txt"), "public readme\n");
        write_file(&rel.join("src/main.ts"), "export const value = 1;\n");
        write_file(
            &rel.join("src/client.ts"),
            "function checkEntitlement() { return entitlement; }\n",
        );
        write_file(
            &rel.join("src/secrets.txt"),
            "api_key = \"ABCDEFGHIJKLMNOPQRSTUV\"\n",
        );
        write_file(
            &rel.join("dist/app.js.map"),
            r#"{"version":3,"sources":["src/app.ts"],"sourcesContent":["const rate = 1;"],"mappings":""}"#,
        );
        write_file(&rel.join("debug/app.pdb"), "pdb placeholder\n");
        write_file(
            &rel.join("config/settings.Development.json"),
            r#"{"environment":"development"}"#,
        );
        write_file(
            &rel.join("docs/design-notes.md"),
            "# internal design notes\n",
        );
        write_file(
            &rel.join("assets/private-proprietary.bin"),
            "sensitive asset placeholder\n",
        );
        write_file(&rel.join("bin/corrupt.exe"), "not a native binary\n");
        write_file(&rel.join("game/corrupt.pck"), "not a godot pck\n");
        write_file(&rel.join("lib/corrupt.jar"), "not a jar archive\n");
        for i in 0..80 {
            write_file(
                &rel.join(format!("dist/chunks/chunk-{i:03}.js")),
                &format!("function chunk{i}() {{ return {i}; }}\n"),
            );
        }

        let policy = Policy::for_profile(Profile::Standard);
        let sequential = scan_normalized(&rel, &policy, Some(1));
        assert!(!sequential.completeness.complete);
        assert!(sequential
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-SEC-004"));
        assert!(sequential
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-ARCH-001"));
        assert!(sequential
            .completeness
            .notes
            .iter()
            .any(|n| n.contains("bin/corrupt.exe")));
        assert!(sequential
            .completeness
            .notes
            .iter()
            .any(|n| n.contains("game/corrupt.pck")));
        assert!(sequential
            .completeness
            .notes
            .iter()
            .any(|n| n.contains("lib/corrupt.jar")));

        let notes = &sequential.completeness.notes;
        let native_pos = notes
            .iter()
            .position(|n| n.contains("bin/corrupt.exe"))
            .unwrap();
        let pck_pos = notes
            .iter()
            .position(|n| n.contains("game/corrupt.pck"))
            .unwrap();
        let jar_pos = notes
            .iter()
            .position(|n| n.contains("lib/corrupt.jar"))
            .unwrap();
        assert!(native_pos < pck_pos && pck_pos < jar_pos);

        let two = scan_normalized(&rel, &policy, Some(2));
        let four = scan_normalized(&rel, &policy, Some(4));
        let eight = scan_normalized(&rel, &policy, Some(8));
        let repeated = scan_normalized(&rel, &policy, Some(8));
        let automatic = scan_normalized(&rel, &policy, None);
        assert_reports_identical(&sequential, &two);
        assert_reports_identical(&sequential, &four);
        assert_reports_identical(&sequential, &eight);
        assert_reports_identical(&sequential, &repeated);
        assert_reports_identical(&sequential, &automatic);

        let asset_paths: Vec<&str> = sequential.assets.iter().map(|a| a.path.as_str()).collect();
        let mut sorted_paths = asset_paths.clone();
        sorted_paths.sort_unstable();
        assert_eq!(asset_paths, sorted_paths);
        assert_eq!(sequential.files_scanned, 93);
        assert_eq!(sequential.assets.len(), 92);
    }

    #[test]
    fn inline_source_maps_and_debug_posture_are_reported() {
        let tmp = TempDir::new("posture");
        let policy = Policy::for_profile(Profile::Standard);
        let rel = tmp.path.join("release");
        // {"version":3,"sources":["a.ts"],"sourcesContent":["secret()"],"mappings":""}
        let map = "eyJ2ZXJzaW9uIjozLCJzb3VyY2VzIjpbImEudHMiXSwic291cmNlc0NvbnRlbnQiOlsic2VjcmV0KCkiXSwibWFwcGluZ3MiOiIifQ==";
        write_file(
            &rel.join("app.js"),
            &format!(
                "run();\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{map}\n"
            ),
        );
        write_file(
            &rel.join("clean.js"),
            "run();\n//# sourceMappingURL=app.js.map\n",
        );
        write_file(
            &rel.join("App.app/Contents/App.entitlements"),
            "<plist><dict><key>com.apple.security.get-task-allow</key>\n  <true/></dict></plist>",
        );
        write_file(
            &rel.join("Off.entitlements"),
            "<dict><key>get-task-allow</key><false/></dict>",
        );
        write_file(
            &rel.join("android/AndroidManifest.xml"),
            "<application android:debuggable = \"true\" />",
        );
        write_file(
            &rel.join("resources/app/package.json"),
            r#"{"main":"main.js","scripts":{"start":"electron --inspect=9229 ."}}"#,
        );
        write_file(
            &rel.join("resources/app/main.js"),
            "app.commandLine.appendSwitch('remote-debugging-port', '9222');",
        );
        write_file(
            &rel.join("resources/app/node_modules/x/package.json"),
            r#"{"scripts":{"debug":"node --inspect-brk x.js"}}"#,
        );
        write_file(
            &rel.join("NOTES.md"),
            "use --remote-debugging-port to debug",
        );
        // Mentions in code are not exposure: a library that builds the comment,
        // and an automation tool that passes the flag to another browser.
        write_file(
            &rel.join("lib/convert.js"),
            "return '//# sourceMappingURL=data:application/json;base64,' + b64;\n",
        );
        write_file(
            &rel.join("lib/launch.js"),
            "args.push(`--remote-debugging-port=${port}`);\n",
        );
        let report = scan_normalized(&rel, &policy, Some(1));
        let hits = |rule: &str| -> Vec<(String, Severity)> {
            let mut v: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule_id == rule)
                .map(|f| (f.path.clone(), f.severity))
                .collect();
            v.sort_by(|a, b| a.0.cmp(&b.0));
            v
        };
        assert_eq!(
            hits("NREA-MAP-002"),
            vec![("app.js".to_string(), Severity::High)]
        );
        let dbg: Vec<String> = hits("NREA-DBG-002").into_iter().map(|h| h.0).collect();
        assert_eq!(
            dbg,
            vec![
                "App.app/Contents/App.entitlements",
                "android/AndroidManifest.xml",
                "resources/app/main.js",
                "resources/app/package.json",
            ]
        );
        assert!(report.completeness.complete);
    }

    #[test]
    fn private_key_rule_requires_key_material_after_the_header() {
        let rule = secret_rules()
            .into_iter()
            .find(|r| r.rule_id == "NREA-SEC-001")
            .expect("private key rule");
        let header = |kind: &str| format!("-----BEGIN {kind}-----");
        let flagged = [
            format!(
                "{}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n",
                header("PRIVATE KEY")
            ),
            format!("{}\r\nAAAA\r\n", header("OPENSSH PRIVATE KEY")),
            format!(
                r#"{{"key":"{}\nMIIEowIBAAKCAQEA\n"}}"#,
                header("RSA PRIVATE KEY")
            ),
            format!(
                "{}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011AABB\n\nMIIEpAIBAAKC\n",
                header("RSA PRIVATE KEY")
            ),
            format!("{} MIIEvQIBADANBgkq -----END", header("EC PRIVATE KEY")),
            format!(
                "const k = \"{}\\n\" +\n  \"MIIEowIBAAKCAQEA\\n\";",
                header("RSA PRIVATE KEY")
            ),
            format!(
                "KEY = (\"{}\\n\"\n       \"MIIEowIBAAKC\\n\")",
                header("RSA PRIVATE KEY")
            ),
            format!("$k = '{}\\n' . 'MIIEowIBAAKC';", header("RSA PRIVATE KEY")),
            format!(r#"{{"k":"{}\\nMIIEowIBAAKC"}}"#, header("PRIVATE KEY")),
            format!("{}MIIEvQIBADANBgkq", header("PRIVATE KEY")),
        ];
        for text in &flagged {
            assert!(rule.regex.is_match(text), "should flag: {text:?}");
        }
        let ignored = [
            format!(
                "if (pkcs8.indexOf('{}') !== 0) throw err;",
                header("PRIVATE KEY")
            ),
            format!("const PEM = \"{}\\n\" + body;", header("PRIVATE KEY")),
            format!("Paste your key:\n{}\n...\n", header("PRIVATE KEY")),
            format!("{}\n\n", header("PRIVATE KEY")),
        ];
        for text in &ignored {
            assert!(!rule.regex.is_match(text), "should ignore: {text:?}");
        }
    }

    #[test]
    fn key_files_envrc_and_writeups_are_reported() {
        let tmp = TempDir::new("keys");
        let policy = Policy::for_profile(Profile::Standard);
        let rel = tmp.path.join("release");
        let pem = format!(
            "-----BEGIN {}-----\nAAAA\n-----END {}-----\n",
            "PRIVATE KEY", "PRIVATE KEY"
        );
        let ssh = format!("-----BEGIN {}-----\nAAAA\n", "OPENSSH PRIVATE KEY");
        write_file(&rel.join("keys/server.key"), &pem);
        write_file(
            &rel.join("keys/late.pem"),
            &format!("{}{pem}", "# pad\n".repeat(900)),
        );
        write_file(&rel.join("home/.ssh/id_ed25519"), &ssh);
        write_file(
            &rel.join("certs/ca.pem"),
            &format!("-----BEGIN {}-----\nAAAA\n", "CERTIFICATE"),
        );
        write_file(&rel.join(".envrc"), "export NODE_OPTIONS=--inspect\n");
        write_file(&rel.join("docs/Writeup.md"), "how the check was bypassed\n");
        write_file(&rel.join("SOLUTION.md"), "step 1\n");
        write_file(&rel.join("README.md"), "see the writeup for details\n");
        let report = scan_normalized(&rel, &policy, Some(1));
        let paths = |rule: &str| -> Vec<String> {
            let mut v: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule_id == rule)
                .map(|f| f.path.clone())
                .collect();
            v.sort();
            v
        };
        assert_eq!(
            paths("NREA-SEC-001"),
            vec!["home/.ssh/id_ed25519", "keys/late.pem", "keys/server.key"]
        );
        assert_eq!(paths("NREA-CFG-001"), vec![".envrc"]);
        assert_eq!(paths("NREA-DBG-002"), vec![".envrc"]);
        assert_eq!(
            paths("NREA-DOC-001"),
            vec!["SOLUTION.md", "docs/Writeup.md"]
        );
        assert!(report.completeness.complete);
    }

    #[test]
    fn env_templates_are_not_development_config_findings() {
        let tmp = TempDir::new("env-template");
        let policy = Policy::for_profile(Profile::Standard);
        let rel = tmp.path.join("release");
        write_file(&rel.join(".env.example"), "API_KEY=changeme\n");
        write_file(&rel.join(".env.sample"), "TOKEN=\n");
        write_file(&rel.join(".env"), "APP_MODE=dev\n");
        write_file(&rel.join(".env.local"), "APP_MODE=dev\n");
        let report = scan_normalized(&rel, &policy, Some(1));
        let mut paths: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "NREA-CFG-001")
            .map(|f| f.path.clone())
            .collect();
        paths.sort();
        assert_eq!(paths, vec![".env", ".env.local"]);
    }

    #[test]
    fn base64_decoder_handles_padding_and_rejects_garbage() {
        assert_eq!(decode_base64("aGk=").unwrap(), b"hi");
        assert_eq!(decode_base64("aGVsbG8").unwrap(), b"hello");
        assert!(decode_base64("a$b").is_none());
    }

    #[test]
    fn readable_js_and_godot_scripts_are_source_but_minified_runtime_is_not() {
        let tmp = TempDir::new("src-js");
        let policy = Policy::for_profile(Profile::Standard);
        let rel = tmp.path.join("release");
        write_file(
            &rel.join("lib/engine.js"),
            "export function engine(){ return 7; }\n",
        );
        write_file(&rel.join("dist/runtime.js"), "export const ready=true;\n");
        write_file(&rel.join("dist/app.min.js"), "function n(){return 1}\n");
        write_file(
            &rel.join("scripts/Main.gd"),
            "extends Node\nfunc _ready():\n\tpass\n",
        );
        write_file(
            &rel.join("resources/app/main.js"),
            "const {app}=require('electron');\napp.whenReady();\n",
        );
        let report = scan_normalized(&rel, &policy, Some(2));
        let src: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "NREA-SRC-001")
            .map(|f| f.path.clone())
            .collect();
        assert!(src.iter().any(|p| p == "lib/engine.js"), "{src:?}");
        assert!(src.iter().any(|p| p == "dist/runtime.js"), "{src:?}");
        assert!(src.iter().any(|p| p == "scripts/Main.gd"), "{src:?}");
        assert!(src.iter().any(|p| p == "resources/app/main.js"), "{src:?}");
        assert!(!src.iter().any(|p| p == "dist/app.min.js"), "{src:?}");
        write_file(
            &rel.join("app.js"),
            "const MEMBER_DISCOUNT_RATE=.15;function calculateTotal(t,e){const n=Math.max(0,Math.round(Number(t)||0)),o=e?Math.round(n*MEMBER_DISCOUNT_RATE):0;return{subtotal:n,discount:o,total:n-o}}\"undefined\"!=typeof module&&module.exports&&(module.exports={MEMBER_DISCOUNT_RATE,calculateTotal});\n//# sourceMappingURL=app.js.map\n",
        );
        let bundled = scan_normalized(&rel, &policy, Some(1));
        assert!(
            !bundled
                .findings
                .iter()
                .any(|f| f.rule_id == "NREA-SRC-001" && f.path == "app.js"),
            "{:?}",
            bundled.findings
        );
    }

    #[test]
    fn root_apk_with_nrea_prefix_is_still_inspected() {
        let tmp = TempDir::new("nrea-apk");
        let policy = Policy::for_profile(Profile::Standard);
        let rel = tmp.path.join("release");
        fs::create_dir_all(&rel).unwrap();
        let apk = rel.join("nrea-android-demo.apk");
        let status = python_cmd()
            .args([
                "-c",
                &format!(
                    "import zipfile; z=zipfile.ZipFile(r'{}','w'); z.writestr('assets/src/Main.java','class Main {{}}\\n'); z.close()",
                    apk.display()
                ),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let report = scan_normalized(&rel, &policy, Some(1));
        assert!(
            report.findings.iter().any(|f| f.rule_id == "NREA-SRC-001"
                && f.path == "nrea-android-demo.apk!assets/src/Main.java"),
            "{:?}",
            report.findings
        );
        assert!(report.completeness.complete, "{:?}", report.completeness);
    }

    #[test]
    fn wasm_v13_is_unsupported_without_failing_the_rest_of_the_scan() {
        let tmp = TempDir::new("wasm-v13");
        let mut policy = Policy::for_profile(Profile::Standard);
        policy.scan.secret_scan = false;
        let rel = tmp.path.join("release");
        fs::create_dir_all(rel.join("bin")).unwrap();
        fs::write(rel.join("readme.txt"), "ok\n").unwrap();
        fs::write(rel.join("bin/legacy-v13.wasm"), b"\0asm\x0d\0\0\0").unwrap();
        let report = scan_normalized(&rel, &policy, Some(1));
        assert!(report.completeness.complete, "{:?}", report.completeness);
        assert!(report
            .completeness
            .notes
            .iter()
            .any(|n| n.contains("legacy-v13.wasm") && n.contains("unsupported")));
        fs::write(rel.join("bin/truncated.wasm"), b"\0asm\x01\0").unwrap();
        let mixed = scan_normalized(&rel, &policy, Some(1));
        assert!(!mixed.completeness.complete);
    }
}
