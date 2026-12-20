//! Built-in Java archive (`.jar` / `.war`) auditing.
//!
//! NREA inspects ZIP central-directory entries with strict bounds and reports:
//! - shipped source entries inside archives (`NREA-JAR-001`),
//! - compiled classes that still carry debug attributes (`NREA-JAR-002`),
//! - development configuration entries inside archives (`NREA-JAR-003`),
//! - internal documentation entries inside archives (`NREA-JAR-004`),
//! - debug symbol / source map entries inside archives (`NREA-JAR-005`).
//!
//! Archives are read only. NREA never decompiles, deobfuscates, extracts, or
//! rewrites JAR/WAR contents. Class debug detection parses the constant pool
//! and looks for the standard attribute names `SourceFile`,
//! `LineNumberTable`, and `LocalVariableTable`; this is a bounded heuristic
//! (see `docs/java-auditing.md`).

use nrea_core::glob::{any_glob, path_has_extension};
use nrea_core::model::{Finding, Severity};
use nrea_core::policy::Policy;
use std::collections::HashSet;
use std::fs::File;
use std::io::{Cursor, Read, Seek};
use std::path::Path;
use zip::ZipArchive;

/// Hard cap on the archive file size, checked before opening/parsing the ZIP
/// central directory. Archives above this limit are reported as uninspectable
/// and mark the scan incomplete. Policy `limits.max_archive_bytes` can lower
/// this ceiling; it cannot raise it above the built-in cap.
pub const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
/// Hard cap on central-directory entries inspected per archive.
pub const MAX_JAR_ENTRIES: usize = 10_000;
/// Hard cap on uncompressed bytes read from a single archive entry.
pub const MAX_ENTRY_UNCOMPRESSED_BYTES: u64 = 4 * 1024 * 1024;
/// Hard cap on total uncompressed bytes read while inspecting one archive.
pub const MAX_TOTAL_INSPECTED_BYTES: u64 = 32 * 1024 * 1024;
/// Hard cap on the declared uncompressed/compressed size ratio for a single
/// inspected entry. Entries above this ratio are treated as potential
/// decompression bombs and skipped without reading their content.
pub const MAX_ENTRY_COMPRESSION_RATIO: u64 = 100;

const MAX_EVIDENCE_CLASS_NAMES: usize = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClassDebugAttributes {
    pub source_file: bool,
    pub line_number_table: bool,
    pub local_variable_table: bool,
}

impl ClassDebugAttributes {
    pub fn any(&self) -> bool {
        self.source_file || self.line_number_table || self.local_variable_table
    }
}

#[derive(Debug, Default)]
pub struct JarAudit {
    /// Non-directory entries seen (up to the configured entry cap).
    pub entries: usize,
    /// Entries whose contents were actually read for inspection.
    pub inspected_entries: usize,
    /// `.class` entries encountered (up to the entry cap).
    pub class_files: usize,
    /// `.class` entries containing debug constant-pool attribute names.
    pub debug_classes: usize,
    pub findings: Vec<Finding>,
    /// True when entry/byte/ratio bounds stopped inspection early.
    pub truncated: bool,
    /// True when one or more entries could not be inspected (corrupt entry
    /// headers, undecodable or duplicate names, encrypted or unsupported
    /// compression for a class entry).
    pub incomplete: bool,
    pub notes: Vec<String>,
}

/// Returns true for archive extensions NREA audits as Java archives.
pub fn is_java_archive(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".jar") || lower.ends_with(".war")
}

/// Java/Spring-style development configuration names that the generic policy
/// globs do not cover (for example `application-dev.properties` or
/// `config/dev.properties`). Used both for loose release files and for entries
/// inside JAR/WAR archives.
pub fn is_java_dev_config(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let file = normalized.rsplit('/').next().unwrap_or(&normalized);
    if !file.ends_with(".properties") {
        return false;
    }
    if matches!(
        file,
        "application-dev.properties"
            | "application-development.properties"
            | "dev.properties"
            | "development.properties"
    ) {
        return true;
    }
    if file.starts_with("application-")
        && (file.contains("-dev.") || file.contains("-development."))
    {
        return true;
    }
    if file.ends_with(".dev.properties") {
        return true;
    }
    let lower = normalized.as_str();
    lower == "config/dev.properties"
        || lower.ends_with("/config/dev.properties")
        || lower == "config/development.properties"
        || lower.ends_with("/config/development.properties")
}

/// Sanitize a ZIP entry name for display and matching: forward slashes only,
/// no leading root, no `.`/`..` segments, no control characters or colons
/// (avoids absolute/drive-like paths and NTFS alternate-stream forms), and a
/// bounded length. Never returns an absolute path.
pub fn sanitize_entry_name(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    // Drop a leading Windows drive prefix (for example `C:/...`).
    let replaced = if replaced.len() >= 2
        && replaced.as_bytes()[0].is_ascii_alphabetic()
        && replaced.as_bytes()[1] == b':'
    {
        &replaced[2..]
    } else {
        replaced.as_str()
    };
    let mut parts: Vec<String> = Vec::new();
    for seg in replaced.split('/') {
        let seg = seg.trim();
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        let cleaned: String = seg
            .chars()
            .filter(|c| !c.is_control() && *c != ':')
            .collect();
        let cleaned = cleaned.trim();
        if cleaned.is_empty() {
            continue;
        }
        parts.push(cleaned.to_string());
    }
    if parts.is_empty() {
        return "(unnamed)".to_string();
    }
    let joined = parts.join("/");
    let mut out: String = joined.chars().take(512).collect();
    if out.is_empty() {
        out = "(unnamed)".to_string();
    }
    out
}

fn read_u2(data: &[u8], pos: usize) -> Option<u16> {
    let hi = *data.get(pos)? as u16;
    let lo = *data.get(pos + 1)? as u16;
    Some((hi << 8) | lo)
}

fn advance(data: &[u8], pos: usize, n: usize) -> Option<usize> {
    let next = pos.checked_add(n)?;
    if next > data.len() {
        None
    } else {
        Some(next)
    }
}

/// Minimal bounded Java class-file constant-pool parser. Returns which debug
/// attribute names appear as UTF-8 constant-pool entries. Malformed or
/// truncated class data yields the default (no attributes detected).
pub fn class_debug_attributes(data: &[u8]) -> ClassDebugAttributes {
    let mut attrs = ClassDebugAttributes::default();
    if data.len() < 10 || data[0..4] != [0xCA, 0xFE, 0xBA, 0xBE] {
        return attrs;
    }
    let Some(cp_count) = read_u2(data, 8) else {
        return attrs;
    };
    let mut pos = 10usize;
    let mut idx: usize = 1;
    while idx < cp_count as usize {
        let Some(&tag) = data.get(pos) else {
            return ClassDebugAttributes::default();
        };
        pos += 1;
        match tag {
            1 => {
                // CONSTANT_Utf8: u2 length + bytes (modified UTF-8; compare raw bytes).
                let Some(len) = read_u2(data, pos).map(|v| v as usize) else {
                    return ClassDebugAttributes::default();
                };
                let Some(start) = advance(data, pos, 2) else {
                    return ClassDebugAttributes::default();
                };
                let Some(end) = advance(data, start, len) else {
                    return ClassDebugAttributes::default();
                };
                match &data[start..end] {
                    b"SourceFile" => attrs.source_file = true,
                    b"LineNumberTable" => attrs.line_number_table = true,
                    b"LocalVariableTable" => attrs.local_variable_table = true,
                    _ => {}
                }
                pos = end;
            }
            3 | 4 => {
                // Integer, Float.
                let Some(next) = advance(data, pos, 4) else {
                    return ClassDebugAttributes::default();
                };
                pos = next;
            }
            5 | 6 => {
                // Long, Double: take two constant-pool slots.
                let Some(next) = advance(data, pos, 8) else {
                    return ClassDebugAttributes::default();
                };
                pos = next;
                idx = idx.saturating_add(1);
            }
            7 | 8 | 16 | 19 | 20 => {
                // Class, String, MethodType, Module, Package.
                let Some(next) = advance(data, pos, 2) else {
                    return ClassDebugAttributes::default();
                };
                pos = next;
            }
            9 | 10 | 11 | 12 | 17 | 18 => {
                // Fieldref, Methodref, InterfaceMethodref, NameAndType,
                // Dynamic, InvokeDynamic.
                let Some(next) = advance(data, pos, 4) else {
                    return ClassDebugAttributes::default();
                };
                pos = next;
            }
            15 => {
                // MethodHandle.
                let Some(next) = advance(data, pos, 3) else {
                    return ClassDebugAttributes::default();
                };
                pos = next;
            }
            _ => return ClassDebugAttributes::default(),
        }
        idx = idx.saturating_add(1);
    }
    attrs
}

struct EntryRule {
    rule_id: &'static str,
    title: &'static str,
    severity: Severity,
    category: &'static str,
    remediation: &'static str,
}

const RULE_SOURCE: EntryRule = EntryRule {
    rule_id: "NREA-JAR-001",
    title: "Java source file shipped inside archive",
    severity: Severity::High,
    category: "source-exposure",
    remediation: "Exclude source entries from the archive before release (remove src/** and **/*.java from the JAR/WAR contents). Ship only compiled classes.",
};

const RULE_DEV_CONFIG: EntryRule = EntryRule {
    rule_id: "NREA-JAR-003",
    title: "Development configuration shipped inside Java archive",
    severity: Severity::High,
    category: "config-exposure",
    remediation: "Exclude development configuration (application-dev.properties, config/dev.properties, .env*) from packaged archives; package only production configuration without secrets.",
};

const RULE_INTERNAL_DOC: EntryRule = EntryRule {
    rule_id: "NREA-JAR-004",
    title: "Internal documentation shipped inside Java archive",
    severity: Severity::Medium,
    category: "documentation-exposure",
    remediation: "Exclude internal design and developer notes from packaged archives; keep them in the private repository.",
};

const RULE_DEBUG_SYMBOL: EntryRule = EntryRule {
    rule_id: "NREA-JAR-005",
    title: "Debug symbol or source map entry inside Java archive",
    severity: Severity::Medium,
    category: "debug-symbol-exposure",
    remediation: "Exclude .pdb/.map/debug symbol files from release archives and archive them privately outside the public artifact for symbolication.",
};

fn entry_finding(rule: &EntryRule, jar_rel: &str, entry_name: &str, evidence: String) -> Finding {
    let path = format!("{jar_rel}!{entry_name}");
    Finding {
        id: format!("{}:{path}", rule.rule_id),
        rule_id: rule.rule_id.into(),
        title: rule.title.into(),
        severity: rule.severity,
        category: rule.category.into(),
        path,
        origin: "builtin-scanner".into(),
        evidence,
        remediation: rule.remediation.into(),
    }
}

fn effective_entry_limit(policy: &Policy) -> usize {
    MAX_JAR_ENTRIES.min(policy.limits.max_archive_entries)
}

fn effective_archive_bytes(policy: &Policy) -> u64 {
    MAX_ARCHIVE_BYTES.min(policy.limits.max_archive_bytes)
}

fn effective_entry_bytes(policy: &Policy) -> u64 {
    MAX_ENTRY_UNCOMPRESSED_BYTES.min(policy.limits.max_archive_entry_bytes)
}

fn audit_archive<R: Read + Seek>(
    jar_rel: &str,
    archive: &mut ZipArchive<R>,
    policy: &Policy,
) -> JarAudit {
    audit_archive_at_depth(jar_rel, archive, policy, 0)
}

fn audit_archive_at_depth<R: Read + Seek>(
    jar_rel: &str,
    archive: &mut ZipArchive<R>,
    policy: &Policy,
    depth: usize,
) -> JarAudit {
    let mut audit = JarAudit::default();
    let total_entries = archive.len();
    let entry_limit = effective_entry_limit(policy);
    let limit = total_entries.min(entry_limit);
    if total_entries > entry_limit {
        audit.truncated = true;
        audit.notes.push(format!(
            "archive has {total_entries} entries; inspection capped at {entry_limit}"
        ));
    }
    if archive.has_duplicate_names() {
        audit.incomplete = true;
        audit.notes.push(
            "central directory contains duplicate entry names; duplicate entries are ambiguous across ZIP readers"
                .into(),
        );
    } else {
        // Detects overlapping entries, local/central header mismatches, and
        // unlisted local headers hidden between entries. The archive is
        // already bounded by MAX_ARCHIVE_BYTES before this runs. Validation
        // still runs when the entry-inspection cap is exceeded so oversized
        // archives cannot skip consistency checks.
        if let Err(e) = archive.validate_header_consistency() {
            audit.incomplete = true;
            audit.notes.push(format!(
                "archive failed ZIP header consistency validation: {e}"
            ));
        }
    }

    let mut budget: u64 = MAX_TOTAL_INSPECTED_BYTES;
    let mut budget_exhausted_noted = false;
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut debug_class_names: Vec<String> = Vec::new();
    let mut debug_with_source_file = 0usize;
    let mut debug_with_line_table = 0usize;
    let mut debug_with_local_vars = 0usize;
    let mut entry_findings: Vec<Finding> = Vec::new();

    for i in 0..limit {
        let (raw_name, declared_size, compressed_size, encrypted, compression) = {
            let meta = match archive.by_index_data(i) {
                Ok(m) => m,
                Err(e) => {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "entry #{i} could not be read from central directory: {e}"
                    ));
                    continue;
                }
            };
            if meta.is_dir() {
                continue;
            }
            let raw_name = match meta.name() {
                Ok(n) => n.into_owned(),
                Err(_) => {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "entry #{i} has an undecodable name and was skipped"
                    ));
                    continue;
                }
            };
            (
                raw_name,
                meta.size(),
                meta.compressed_size(),
                meta.encrypted(),
                meta.compression(),
            )
        };
        let entry_name = sanitize_entry_name(&raw_name);
        if !seen_names.insert(entry_name.clone()) {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry #{i} duplicates sanitized entry name '{entry_name}'; colliding names are ambiguous"
            ));
        }
        let entry_lower = entry_name.to_ascii_lowercase();
        audit.entries += 1;
        if crate::zip_preflight::is_nested_archive_entry(&entry_lower) {
            inspect_nested_jar_entry(
                jar_rel,
                archive,
                i,
                &entry_name,
                declared_size,
                compressed_size,
                encrypted,
                compression,
                policy,
                depth,
                &mut budget,
                &mut audit,
            );
            continue;
        }

        let is_source = crate::source::matches_shipped_source(&entry_lower, policy)
            || entry_lower.ends_with(".java");
        if is_source {
            entry_findings.push(entry_finding(
                &RULE_SOURCE,
                jar_rel,
                &entry_name,
                format!(
                    "Archive entry '{entry_name}' matches shipped-source rules ({declared_size} bytes uncompressed); source inside a release JAR/WAR can be read directly."
                ),
            ));
        } else if any_glob(&policy.scan.dev_config_globs, &entry_lower)
            || is_java_dev_config(&entry_lower)
        {
            entry_findings.push(entry_finding(
                &RULE_DEV_CONFIG,
                jar_rel,
                &entry_name,
                format!(
                    "Development configuration entry '{entry_name}' is present inside the archive ({declared_size} bytes uncompressed). Dev configs often carry internal endpoints, flags, or placeholder credentials."
                ),
            ));
        } else if any_glob(&policy.scan.internal_doc_globs, &entry_lower) {
            entry_findings.push(entry_finding(
                &RULE_INTERNAL_DOC,
                jar_rel,
                &entry_name,
                format!(
                    "Internal document entry '{entry_name}' is present inside the archive ({declared_size} bytes uncompressed); design notes reveal business rules to human and AI analysts."
                ),
            ));
        } else if path_has_extension(&entry_lower, &policy.scan.debug_symbol_extensions)
            || any_glob(&policy.scan.debug_symbol_globs, &entry_lower)
            || path_has_extension(&entry_lower, &policy.scan.source_map_extensions)
        {
            entry_findings.push(entry_finding(
                &RULE_DEBUG_SYMBOL,
                jar_rel,
                &entry_name,
                format!(
                    "Debug symbol or source map entry '{entry_name}' is present inside the archive ({declared_size} bytes uncompressed); symbols and maps ease function and variable reconstruction."
                ),
            ));
        }

        if entry_lower.ends_with(".class") {
            audit.class_files += 1;
            if encrypted {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "class entry '{entry_name}' is encrypted; content inspection skipped"
                ));
                continue;
            }
            if !matches!(
                compression,
                zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
            ) {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "class entry '{entry_name}' uses unsupported compression {compression:?}; content inspection skipped"
                ));
                continue;
            }
            let suspicious_ratio = if declared_size == 0 {
                false
            } else if compressed_size == 0 {
                true
            } else {
                declared_size > compressed_size.saturating_mul(MAX_ENTRY_COMPRESSION_RATIO)
            };
            if suspicious_ratio {
                audit.truncated = true;
                audit.notes.push(format!(
                    "class entry '{entry_name}' skipped: declared compression ratio ({declared_size} uncompressed bytes from {compressed_size} compressed bytes) exceeds limit {MAX_ENTRY_COMPRESSION_RATIO}:1"
                ));
                continue;
            }
            if budget == 0 {
                audit.truncated = true;
                audit.incomplete = true;
                if !budget_exhausted_noted {
                    budget_exhausted_noted = true;
                    audit.notes.push(
                        "class inspection budget exhausted; remaining class entries were not read"
                            .to_string(),
                    );
                }
                continue;
            }
            let cap = budget.min(effective_entry_bytes(policy));
            if declared_size > cap {
                audit.truncated = true;
                audit.notes.push(format!(
                    "class entry '{entry_name}' skipped: declared size {declared_size} exceeds remaining inspection budget {cap} bytes"
                ));
                continue;
            }
            let mut entry = match archive.by_index(i) {
                Ok(e) => e,
                Err(e) => {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "class entry '{entry_name}' could not be opened: {e}"
                    ));
                    continue;
                }
            };
            let mut data: Vec<u8> = Vec::with_capacity(declared_size.min(1024 * 1024) as usize);
            let read_result = entry
                .by_ref()
                .take(cap.saturating_add(1))
                .read_to_end(&mut data);
            match read_result {
                Ok(_) => {}
                Err(e) => {
                    audit.incomplete = true;
                    audit
                        .notes
                        .push(format!("class entry '{entry_name}' could not be read: {e}"));
                    // Count bytes actually decompressed before the error against the shared
                    // budget so failing entries cannot bypass the total inspection cap.
                    if data.len() as u64 > cap {
                        audit.truncated = true;
                        budget = 0;
                    } else {
                        budget = budget.saturating_sub(data.len() as u64);
                    }
                    continue;
                }
            }
            if data.len() as u64 > cap {
                audit.truncated = true;
                audit.incomplete = true;
                audit.notes.push(format!(
                    "class entry '{entry_name}' exceeds remaining inspection budget {cap} bytes; remaining budget exhausted"
                ));
                // A lying declared size must not allow repeated decompression work: stop further reads.
                budget = 0;
                continue;
            }
            budget = budget.saturating_sub(data.len() as u64);
            audit.inspected_entries += 1;
            let attrs = class_debug_attributes(&data);
            if attrs.any() {
                audit.debug_classes += 1;
                debug_class_names.push(entry_name.clone());
                if attrs.source_file {
                    debug_with_source_file += 1;
                }
                if attrs.line_number_table {
                    debug_with_line_table += 1;
                }
                if attrs.local_variable_table {
                    debug_with_local_vars += 1;
                }
            }
        }
    }

    if audit.debug_classes > 0 {
        debug_class_names.sort();
        debug_class_names.dedup();
        let shown = debug_class_names
            .iter()
            .take(MAX_EVIDENCE_CLASS_NAMES)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let extra = debug_class_names
            .len()
            .saturating_sub(MAX_EVIDENCE_CLASS_NAMES);
        let classes_text = if extra > 0 {
            format!("{shown}, ... (+{extra} more)")
        } else {
            shown
        };
        audit.findings.push(Finding {
            id: format!("NREA-JAR-002:{jar_rel}"),
            rule_id: "NREA-JAR-002".into(),
            title: "Java class files contain debug attributes".into(),
            severity: Severity::Medium,
            category: "debug-symbol-exposure".into(),
            path: jar_rel.to_string(),
            origin: "builtin-scanner".into(),
            evidence: format!(
                "{} of {} .class entries contain debug constant-pool attributes (SourceFile: {}, LineNumberTable: {}, LocalVariableTable: {}). Classes: {}",
                audit.debug_classes,
                audit.class_files,
                debug_with_source_file,
                debug_with_line_table,
                debug_with_local_vars,
                classes_text
            ),
            remediation: "Rebuild release classes with `javac -g:none` (no debug info) and consider ProGuard/R8 shrinking or obfuscation with mapping files kept private. NREA reports this exposure but does not rewrite JAR/WAR contents.".into(),
        });
    }

    entry_findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.id.cmp(&b.id))
    });
    entry_findings.dedup_by(|a, b| a.id == b.id && a.path == b.path && a.rule_id == b.rule_id);
    audit.findings.extend(entry_findings);
    audit.findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.id.cmp(&b.id))
    });
    audit
}

fn check_archive_size(len: u64, max_archive_bytes: u64) -> Result<(), String> {
    if len == 0 {
        return Err("archive file is empty (not a readable zip/jar archive)".into());
    }
    if len > max_archive_bytes {
        return Err(format!(
            "archive file size {len} bytes exceeds limit {max_archive_bytes} bytes"
        ));
    }
    Ok(())
}

/// Audit a `.jar`/`.war` file on disk. Returns an error when the archive
/// itself is empty, over the archive size limit, exceeds entry/memory bounds
/// declared in the ZIP directory, or cannot be opened as a ZIP archive;
/// entry-level problems are recorded in `JarAudit.notes`.
pub fn scan_jar_file(jar_rel: &str, jar_abs: &Path, policy: &Policy) -> Result<JarAudit, String> {
    let file = File::open(jar_abs).map_err(|e| format!("open archive: {e}"))?;
    let metadata = file.metadata().map_err(|e| format!("stat archive: {e}"))?;
    if !metadata.is_file() {
        return Err("archive path is not a regular file".into());
    }
    let max_bytes = effective_archive_bytes(policy);
    check_archive_size(metadata.len(), max_bytes)?;
    crate::zip_preflight::preflight_zip_file(
        jar_abs,
        max_bytes,
        effective_entry_limit(policy) as u64,
        policy.limits.max_archive_memory_bytes,
    )?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("not a readable zip/jar archive: {e}"))?;
    Ok(audit_archive(jar_rel, &mut archive, policy))
}

/// Audit nested JAR/WAR bytes extracted from a parent archive.
pub fn scan_jar_bytes(
    jar_rel: &str,
    bytes: &[u8],
    policy: &Policy,
    depth: usize,
) -> Result<JarAudit, String> {
    let max_bytes = effective_archive_bytes(policy);
    check_archive_size(bytes.len() as u64, max_bytes)?;
    crate::zip_preflight::preflight_zip_bytes(
        bytes,
        max_bytes,
        effective_entry_limit(policy) as u64,
        policy.limits.max_archive_memory_bytes,
    )?;
    let mut archive = ZipArchive::new(Cursor::new(bytes.to_vec()))
        .map_err(|e| format!("not a readable zip/jar archive: {e}"))?;
    Ok(audit_archive_at_depth(jar_rel, &mut archive, policy, depth))
}

#[allow(clippy::too_many_arguments)]
fn inspect_nested_jar_entry<R: Read + Seek>(
    jar_rel: &str,
    archive: &mut ZipArchive<R>,
    index: usize,
    entry_name: &str,
    declared_size: u64,
    compressed_size: u64,
    encrypted: bool,
    compression: zip::CompressionMethod,
    policy: &Policy,
    depth: usize,
    budget: &mut u64,
    audit: &mut JarAudit,
) {
    const MAX_NESTED_DEPTH: usize = 3;
    if encrypted {
        audit.incomplete = true;
        audit.notes.push(format!(
            "nested archive entry '{entry_name}' is encrypted; contents were not inspected"
        ));
        return;
    }
    if !matches!(
        compression,
        zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
    ) {
        audit.incomplete = true;
        audit.notes.push(format!(
            "nested archive entry '{entry_name}' uses unsupported compression {compression:?}; contents were not inspected"
        ));
        return;
    }
    if depth >= MAX_NESTED_DEPTH {
        audit.incomplete = true;
        audit.notes.push(format!(
            "nested archive entry '{entry_name}' exceeded nesting depth {MAX_NESTED_DEPTH}"
        ));
        return;
    }
    let suspicious = declared_size > 0
        && (compressed_size == 0
            || declared_size > compressed_size.saturating_mul(MAX_ENTRY_COMPRESSION_RATIO));
    if suspicious {
        audit.truncated = true;
        audit.notes.push(format!(
            "nested archive entry '{entry_name}' skipped: declared compression ratio exceeds limit {MAX_ENTRY_COMPRESSION_RATIO}:1"
        ));
        return;
    }
    let cap = (*budget).min(effective_archive_bytes(policy));
    if declared_size > cap {
        audit.truncated = true;
        audit.notes.push(format!(
            "nested archive entry '{entry_name}' skipped: declared size {declared_size} exceeds remaining inspection budget {cap} bytes"
        ));
        return;
    }
    let mut member = match archive.by_index(index) {
        Ok(m) => m,
        Err(e) => {
            audit.incomplete = true;
            audit.notes.push(format!(
                "nested archive entry '{entry_name}' could not be opened: {e}"
            ));
            return;
        }
    };
    let mut data = Vec::new();
    if member
        .by_ref()
        .take(cap.saturating_add(1))
        .read_to_end(&mut data)
        .is_err()
    {
        audit.incomplete = true;
        audit.notes.push(format!(
            "nested archive entry '{entry_name}' could not be read"
        ));
        return;
    }
    if data.len() as u64 > cap {
        audit.truncated = true;
        return;
    }
    *budget = budget.saturating_sub(data.len() as u64);
    let nested_rel = format!("{jar_rel}!{entry_name}");
    let nested_lower = entry_name.to_ascii_lowercase();
    if crate::jar::is_java_archive(&nested_lower) {
        match scan_jar_bytes(&nested_rel, &data, policy, depth + 1) {
            Ok(nested) => {
                audit.entries = audit.entries.saturating_add(nested.entries);
                audit.inspected_entries = audit
                    .inspected_entries
                    .saturating_add(nested.inspected_entries);
                audit.class_files = audit.class_files.saturating_add(nested.class_files);
                audit.debug_classes = audit.debug_classes.saturating_add(nested.debug_classes);
                audit.truncated |= nested.truncated;
                audit.incomplete |= nested.incomplete;
                for note in nested.notes {
                    audit
                        .notes
                        .push(format!("nested archive '{entry_name}': {note}"));
                }
                audit.findings.extend(nested.findings);
            }
            Err(e) => {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "nested archive entry '{entry_name}' could not be inspected: {e}"
                ));
            }
        }
        return;
    }
    match crate::packed::scan_packed_bytes(&nested_rel, &data, policy, depth + 1) {
        Ok(nested) => {
            audit.entries = audit.entries.saturating_add(nested.entries);
            audit.truncated |= nested.truncated;
            audit.incomplete |= nested.incomplete;
            for note in nested.notes {
                audit
                    .notes
                    .push(format!("nested archive '{entry_name}': {note}"));
            }
            audit.findings.extend(nested.findings);
        }
        Err(e) => {
            audit.incomplete = true;
            audit.notes.push(format!(
                "nested archive entry '{entry_name}' could not be inspected: {e}"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Cursor, Write};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn minimal_class(utf8_entries: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        out.extend_from_slice(&[0, 0]); // minor
        out.extend_from_slice(&[0, 65]); // major (Java 21)
        let cp_count = utf8_entries.len() as u16 + 1;
        out.extend_from_slice(&cp_count.to_be_bytes());
        for s in utf8_entries {
            out.push(1); // CONSTANT_Utf8
            out.extend_from_slice(&(s.len() as u16).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        // Remaining class structure is irrelevant to constant-pool marker detection.
        out
    }

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let with_methods: Vec<(&str, &[u8], zip::CompressionMethod)> = entries
            .iter()
            .map(|(name, data)| (*name, *data, zip::CompressionMethod::Stored))
            .collect();
        build_zip_with(&with_methods)
    }

    fn build_zip_with(entries: &[(&str, &[u8], zip::CompressionMethod)]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            for (name, data, method) in entries {
                let options = SimpleFileOptions::default().compression_method(*method);
                writer.start_file(*name, options).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nrea-jar-unit-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Sets the ZIP "encrypted" general-purpose flag bit on the local and
    /// central headers of a single-entry archive (no encryption feature is
    /// needed to construct the hostile metadata).
    fn patch_encrypted_flag(mut bytes: Vec<u8>) -> Vec<u8> {
        let mut patched_local = false;
        let mut i = 0usize;
        while i + 10 <= bytes.len() {
            if bytes[i..i + 4] == [0x50, 0x4b, 0x03, 0x04] && !patched_local {
                bytes[i + 6] |= 1;
                patched_local = true;
            } else if bytes[i..i + 4] == [0x50, 0x4b, 0x01, 0x02] {
                bytes[i + 8] |= 1;
            }
            i += 1;
        }
        assert!(patched_local, "local header not found");
        bytes
    }

    /// Patches the compression method in local and central headers.
    fn patch_compression_method(mut bytes: Vec<u8>, method: u16) -> Vec<u8> {
        let mut patched_local = false;
        let mut i = 0usize;
        while i + 12 <= bytes.len() {
            if bytes[i..i + 4] == [0x50, 0x4b, 0x03, 0x04] && !patched_local {
                bytes[i + 8..i + 10].copy_from_slice(&method.to_le_bytes());
                patched_local = true;
            } else if bytes[i..i + 4] == [0x50, 0x4b, 0x01, 0x02] {
                bytes[i + 10..i + 12].copy_from_slice(&method.to_le_bytes());
            }
            i += 1;
        }
        assert!(patched_local, "local header not found");
        bytes
    }

    fn rename_entry_bytes(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        assert_eq!(from.len(), to.len());
        let mut out = bytes.to_vec();
        let mut replaced = 0usize;
        let mut i = 0usize;
        while i + from.len() <= out.len() {
            if &out[i..i + from.len()] == from {
                out[i..i + from.len()].copy_from_slice(to);
                replaced += 1;
                i += from.len();
            } else {
                i += 1;
            }
        }
        assert!(
            replaced >= 2,
            "expected local and central name occurrences, got {replaced}"
        );
        out
    }

    #[test]
    fn class_debug_attributes_detects_markers() {
        let debug = minimal_class(&[
            "demo/Main",
            "java/lang/Object",
            "SourceFile",
            "LineNumberTable",
            "LocalVariableTable",
        ]);
        let attrs = class_debug_attributes(&debug);
        assert!(attrs.source_file);
        assert!(attrs.line_number_table);
        assert!(attrs.local_variable_table);
        assert!(attrs.any());
    }

    #[test]
    fn class_debug_attributes_stripped_and_malformed() {
        let stripped = minimal_class(&["demo/Main", "java/lang/Object", "Code"]);
        let attrs = class_debug_attributes(&stripped);
        assert!(!attrs.any());

        assert!(!class_debug_attributes(b"").any());
        assert!(!class_debug_attributes(b"not a class file at all").any());
        // Truncated after magic + version + count but missing the pool entry.
        let truncated = &minimal_class(&["SourceFile"])[..11];
        assert!(!class_debug_attributes(truncated).any());
        // Valid header with unknown constant-pool tag fails closed.
        let bad_tag = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 65, 0, 2, 99, 0, 0];
        assert!(!class_debug_attributes(&bad_tag).any());
    }

    #[test]
    fn repacked_java_fixture_preserves_findings() {
        let original = include_bytes!("../../../fixtures/java-demo/release/app.jar");
        let mut source = ZipArchive::new(Cursor::new(original.as_slice())).unwrap();
        let mut files = Vec::new();
        for index in 0..source.len() {
            let metadata = source.by_index_data(index).unwrap();
            if metadata.is_dir() {
                continue;
            }
            let name = metadata.name().unwrap().into_owned();
            let entry = source.by_index(index).unwrap();
            let mut bytes = Vec::new();
            entry.take(8193).read_to_end(&mut bytes).unwrap();
            assert!(bytes.len() <= 8192);
            files.push((name, bytes));
        }
        assert_eq!(files.len(), 7);
        let policy = Policy::default();
        let baseline = audit_archive("app.jar", &mut source, &policy);
        assert!(!baseline.incomplete && !baseline.truncated);
        let identities = |audit: &JarAudit| {
            let mut findings: Vec<_> = audit
                .findings
                .iter()
                .map(|finding| finding.id.clone())
                .collect();
            findings.sort();
            findings
        };
        let expected = identities(&baseline);
        assert_eq!(expected.len(), 4);
        for method in [
            zip::CompressionMethod::Stored,
            zip::CompressionMethod::Deflated,
        ] {
            for _ in 0..2 {
                files.reverse();
                let entries: Vec<_> = files
                    .iter()
                    .map(|(name, data)| (name.as_str(), data.as_slice(), method))
                    .collect();
                let bytes = build_zip_with(&entries);
                let mut repacked = ZipArchive::new(Cursor::new(bytes)).unwrap();
                let audit = audit_archive("app.jar", &mut repacked, &policy);
                assert!(!audit.incomplete && !audit.truncated, "{:?}", audit.notes);
                assert_eq!(audit.entries, 7);
                assert_eq!(
                    (
                        audit.inspected_entries,
                        audit.class_files,
                        audit.debug_classes
                    ),
                    (3, 3, 3)
                );
                assert_eq!(identities(&audit), expected);
            }
        }
    }

    #[test]
    fn java_source_and_dev_config_inside_jar_are_reported() {
        let policy = Policy::default();
        let debug_class = minimal_class(&["demo/Main", "SourceFile", "LineNumberTable"]);
        let stripped_class = minimal_class(&["demo/PricingEngine", "Code"]);
        let bytes = build_zip(&[
            (
                "META-INF/MANIFEST.MF",
                b"Manifest-Version: 1.0\nMain-Class: demo.Main\n",
            ),
            ("demo/Main.class", &debug_class),
            ("demo/PricingEngine.class", &stripped_class),
            ("source/demo/Main.java", b"class Main {}\n"),
            (
                "config/application-dev.properties",
                b"demoMarker=DEMO_ONLY_NOT_A_REAL_SECRET_0000\n",
            ),
            ("docs/design-notes.md", b"# internal notes\n"),
            ("debug/app.pdb", b"placeholder\n"),
        ]);
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let audit = audit_archive("app.jar", &mut archive, &policy);

        assert_eq!(audit.entries, 7);
        assert_eq!(audit.class_files, 2);
        assert_eq!(audit.debug_classes, 1);
        assert!(!audit.truncated);

        let rules: Vec<&str> = audit.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains(&"NREA-JAR-001"), "rules: {rules:?}");
        assert!(rules.contains(&"NREA-JAR-002"), "rules: {rules:?}");
        assert!(rules.contains(&"NREA-JAR-003"), "rules: {rules:?}");
        assert!(rules.contains(&"NREA-JAR-004"), "rules: {rules:?}");
        assert!(rules.contains(&"NREA-JAR-005"), "rules: {rules:?}");

        let source = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-JAR-001")
            .unwrap();
        assert_eq!(source.path, "app.jar!source/demo/Main.java");
        assert_eq!(source.severity, Severity::High);

        let debug = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-JAR-002")
            .unwrap();
        assert_eq!(debug.path, "app.jar");
        assert!(debug.evidence.contains("1 of 2 .class entries"));
        assert!(debug.evidence.contains("demo/Main.class"));
        assert!(!debug.evidence.contains("demo/PricingEngine.class"));
    }

    #[test]
    fn clean_jar_has_no_findings_and_entry_names_are_sanitized() {
        let policy = Policy::default();
        let stripped = minimal_class(&["demo/Main", "Code"]);
        let bytes = build_zip(&[("demo/Main.class", &stripped)]);
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let audit = audit_archive("clean.jar", &mut archive, &policy);
        assert!(audit.findings.is_empty());
        assert_eq!(audit.entries, 1);

        assert_eq!(
            sanitize_entry_name("/abs/path/../../x.java"),
            "abs/path/x.java"
        );
        assert_eq!(
            sanitize_entry_name("Q:\\project\\Main.java"),
            "project/Main.java"
        );
        assert_eq!(sanitize_entry_name("a\\b\\c.txt"), "a/b/c.txt");
        assert_eq!(sanitize_entry_name(""), "(unnamed)");
    }

    #[test]
    fn java_dev_config_heuristic_matches_common_names() {
        for yes in [
            "config/dev.properties",
            "release/config/dev.properties",
            "config/application-dev.properties",
            "application-dev.properties",
            "application-prod-development.properties",
            "application.dev.properties",
        ] {
            assert!(is_java_dev_config(yes), "expected dev config: {yes}");
        }
        for no in [
            "application.properties",
            "application-prod.properties",
            "config/prod.properties",
            "docs/dev-notes.md",
        ] {
            assert!(!is_java_dev_config(no), "unexpected dev config: {no}");
        }
    }

    #[test]
    fn archive_size_guard_rejects_empty_and_oversized_files() {
        assert!(check_archive_size(0, MAX_ARCHIVE_BYTES).is_err());
        assert!(check_archive_size(1, MAX_ARCHIVE_BYTES).is_ok());
        assert!(check_archive_size(MAX_ARCHIVE_BYTES, MAX_ARCHIVE_BYTES).is_ok());
        let err = check_archive_size(MAX_ARCHIVE_BYTES + 1, MAX_ARCHIVE_BYTES).unwrap_err();
        assert!(err.contains("exceeds limit"), "{err}");
    }

    #[test]
    fn scan_jar_file_rejects_corrupt_truncated_empty_and_oversized_archives() {
        let policy = Policy::default();

        let dir = temp_dir("corrupt");
        let corrupt = dir.join("corrupt.jar");
        fs::write(&corrupt, b"this is not a zip archive at all").unwrap();
        let err = scan_jar_file("corrupt.jar", &corrupt, &policy).unwrap_err();
        assert!(err.contains("not a readable zip/jar archive"), "{err}");
        let _ = fs::remove_dir_all(&dir);

        let dir = temp_dir("empty");
        let empty = dir.join("empty.jar");
        fs::write(&empty, b"").unwrap();
        let err = scan_jar_file("empty.jar", &empty, &policy).unwrap_err();
        assert!(err.contains("empty"), "{err}");
        let _ = fs::remove_dir_all(&dir);

        let dir = temp_dir("truncated");
        let truncated = dir.join("truncated.war");
        let stripped = minimal_class(&["demo/Main", "Code"]);
        let bytes = build_zip(&[("demo/Main.class", &stripped)]);
        fs::write(&truncated, &bytes[..bytes.len() / 2]).unwrap();
        let err = scan_jar_file("truncated.war", &truncated, &policy).unwrap_err();
        assert!(err.contains("not a readable zip/jar archive"), "{err}");
        let _ = fs::remove_dir_all(&dir);

        let dir = temp_dir("oversized");
        let oversized = dir.join("huge.jar");
        let file = File::create(&oversized).unwrap();
        file.set_len(MAX_ARCHIVE_BYTES + 1).unwrap();
        drop(file);
        let err = scan_jar_file("huge.jar", &oversized, &policy).unwrap_err();
        assert!(err.contains("exceeds limit"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn jar_contract_complete_archives_and_strict_prefixes() {
        use zip::CompressionMethod::{Deflated, Stored};

        let policy = Policy::default();
        let class = minimal_class(&["demo/Main", "SourceFile"]);
        for method in [Stored, Deflated] {
            let bytes = build_zip_with(&[("demo/Main.class", &class, method)]);
            let mut archive = ZipArchive::new(Cursor::new(&bytes)).unwrap();
            let audit = audit_archive("demo.jar", &mut archive, &policy);
            assert!(!audit.incomplete && !audit.truncated, "{:?}", audit.notes);
            assert_eq!(audit.entries, 1);
            assert_eq!(audit.inspected_entries, 1);
            assert_eq!(audit.debug_classes, 1);
            for end in 0..bytes.len() {
                let prefix = Cursor::new(&bytes[..end]);
                assert!(ZipArchive::new(prefix).is_err(), "{method:?}, end={end}");
            }
        }
    }

    #[test]
    fn jar_contract_damaged_class_never_counts_as_inspected() {
        let policy = Policy::default();
        let first = minimal_class(&["demo/First", "SourceFile"]);
        let second = minimal_class(&["demo/Second", "LineNumberTable"]);
        let mut bytes = build_zip(&[("First.class", &first), ("Second.class", &second)]);
        let start = bytes
            .windows(first.len())
            .position(|window| window == first)
            .unwrap();
        for offset in start..start + first.len() {
            bytes[offset] ^= 1;
            let mut archive = ZipArchive::new(Cursor::new(&bytes)).unwrap();
            let audit = audit_archive("demo.jar", &mut archive, &policy);
            assert!(audit.incomplete, "offset={offset}");
            assert!(!audit.truncated);
            assert_eq!(audit.class_files, 2);
            assert_eq!(audit.inspected_entries, 1);
            assert_eq!(audit.debug_classes, 1);
            assert_eq!(audit.findings.len(), 1);
            assert!(audit.findings[0].evidence.contains("Second.class"));
            assert!(!audit.findings[0].evidence.contains("First.class"));
            bytes[offset] ^= 1;
        }
    }

    #[test]
    fn decompression_bomb_class_entry_is_skipped_without_reading() {
        let policy = Policy::default();
        let mut bomb = minimal_class(&["demo/Main", "SourceFile", "LineNumberTable"]);
        bomb.resize(1024 * 1024, 0);
        let bytes = build_zip_with(&[("demo/Bomb.class", &bomb, zip::CompressionMethod::Deflated)]);
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let audit = audit_archive("bomb.jar", &mut archive, &policy);

        assert!(audit.truncated);
        assert_eq!(audit.class_files, 1);
        assert_eq!(audit.inspected_entries, 0);
        assert_eq!(audit.debug_classes, 0);
        assert!(audit.findings.is_empty());
        assert!(
            audit.notes.iter().any(|n| n.contains("compression ratio")),
            "notes: {:?}",
            audit.notes
        );
    }

    #[test]
    fn oversized_class_entry_is_skipped_without_reading() {
        let policy = Policy::default();
        let oversized = vec![0u8; (MAX_ENTRY_UNCOMPRESSED_BYTES + 1) as usize];
        let bytes = build_zip_with(&[(
            "demo/Huge.class",
            &oversized,
            zip::CompressionMethod::Stored,
        )]);
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let audit = audit_archive("huge.jar", &mut archive, &policy);

        assert!(audit.truncated);
        assert_eq!(audit.class_files, 1);
        assert_eq!(audit.inspected_entries, 0);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("exceeds remaining inspection budget")),
            "notes: {:?}",
            audit.notes
        );
    }

    #[test]
    fn entry_count_cap_marks_archive_truncated() {
        let policy = Policy::default();
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for i in 0..MAX_JAR_ENTRIES + 1 {
                writer.start_file(format!("f{i}.txt"), options).unwrap();
            }
            writer.finish().unwrap();
        }
        let bytes = cursor.into_inner();
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let audit = audit_archive("many.jar", &mut archive, &policy);

        assert!(audit.truncated);
        assert_eq!(audit.entries, MAX_JAR_ENTRIES);
        assert!(
            audit.notes.iter().any(|n| n.contains("inspection capped")),
            "notes: {:?}",
            audit.notes
        );
    }

    #[test]
    fn encrypted_class_entry_is_noted_and_not_read() {
        let policy = Policy::default();
        let debug = minimal_class(&["demo/Main", "SourceFile", "LineNumberTable"]);
        let bytes = patch_encrypted_flag(build_zip(&[("demo/Main.class", &debug)]));
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let audit = audit_archive("encrypted.jar", &mut archive, &policy);

        assert!(audit.incomplete);
        assert_eq!(audit.class_files, 1);
        assert_eq!(audit.inspected_entries, 0);
        assert_eq!(audit.debug_classes, 0);
        assert!(audit.findings.is_empty());
        assert!(
            audit.notes.iter().any(|n| n.contains("encrypted")),
            "notes: {:?}",
            audit.notes
        );
    }

    #[test]
    fn unsupported_compression_class_entry_is_noted_and_not_read() {
        let policy = Policy::default();
        let debug = minimal_class(&["demo/Main", "SourceFile"]);
        let bytes = patch_compression_method(build_zip(&[("demo/Main.class", &debug)]), 99);
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let audit = audit_archive("weird.jar", &mut archive, &policy);

        assert!(audit.incomplete);
        assert_eq!(audit.class_files, 1);
        assert_eq!(audit.inspected_entries, 0);
        assert_eq!(audit.debug_classes, 0);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("unsupported compression")),
            "notes: {:?}",
            audit.notes
        );
    }

    #[test]
    fn duplicate_entry_names_are_noted_and_findings_are_deduplicated() {
        let policy = Policy::default();
        let bytes = rename_entry_bytes(
            &build_zip(&[("x.java", b"class X {}\n"), ("y.java", b"class Y {}\n")]),
            b"y.java",
            b"x.java",
        );
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let audit = audit_archive("dup.jar", &mut archive, &policy);

        assert!(audit.incomplete);
        assert_eq!(audit.entries, 1);
        let source_findings: Vec<&Finding> = audit
            .findings
            .iter()
            .filter(|f| f.rule_id == "NREA-JAR-001")
            .collect();
        assert_eq!(source_findings.len(), 1, "findings: {:?}", audit.findings);
        assert_eq!(source_findings[0].path, "dup.jar!x.java");
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("duplicate entry names")),
            "notes: {:?}",
            audit.notes
        );
    }

    #[test]
    fn sanitized_name_collisions_are_noted_and_findings_are_deduplicated() {
        let policy = Policy::default();
        let bytes = build_zip(&[
            ("source\\Evil.java", b"class Evil {}\n"),
            ("source/Evil.java", b"class Evil {}\n"),
        ]);
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let audit = audit_archive("collide.jar", &mut archive, &policy);

        assert!(audit.incomplete);
        assert_eq!(audit.entries, 2);
        let source_findings: Vec<&Finding> = audit
            .findings
            .iter()
            .filter(|f| f.rule_id == "NREA-JAR-001")
            .collect();
        assert_eq!(source_findings.len(), 1, "findings: {:?}", audit.findings);
        assert_eq!(source_findings[0].path, "collide.jar!source/Evil.java");
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("collides") || n.contains("duplicates")),
            "notes: {:?}",
            audit.notes
        );
    }

    #[test]
    fn nested_archive_entries_are_inspected() {
        let policy = Policy::default();
        let debug = minimal_class(&["demo/Main", "SourceFile"]);
        let inner = build_zip(&[
            ("demo/Main.class", &debug),
            ("source/demo/Main.java", b"class Main {}\n"),
        ]);
        let outer = build_zip(&[("BOOT-INF/lib/dependency.jar", &inner)]);
        let mut archive = ZipArchive::new(Cursor::new(outer)).unwrap();
        let audit = audit_archive("fat.jar", &mut archive, &policy);

        assert!(audit.entries >= 2, "entries {}", audit.entries);
        assert_eq!(audit.class_files, 1);
        assert_eq!(audit.debug_classes, 1);
        assert!(
            audit.findings.iter().any(|f| f.rule_id == "NREA-JAR-001"
                && f.path.contains("dependency.jar")
                && f.path.contains("Main.java")),
            "findings: {:?}",
            audit.findings
        );
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
    }

    #[test]
    fn corrupt_nested_archive_marks_incomplete() {
        let policy = Policy::default();
        let outer = build_zip(&[("BOOT-INF/lib/dependency.jar", b"not-a-jar")]);
        let mut archive = ZipArchive::new(Cursor::new(outer)).unwrap();
        let audit = audit_archive("fat.jar", &mut archive, &policy);
        assert!(audit.incomplete, "notes: {:?}", audit.notes);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("nested archive entry") && n.contains("could not be inspected")),
            "notes: {:?}",
            audit.notes
        );
    }

    #[test]
    fn scan_jar_file_rejects_declared_entry_overflow_before_ziparchive() {
        let dir = std::env::temp_dir().join(format!(
            "nrea-jar-preflight-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("many.jar");
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for i in 0..MAX_JAR_ENTRIES + 1 {
                writer.start_file(format!("f{i}.txt"), options).unwrap();
            }
            writer.finish().unwrap();
        }
        std::fs::write(&path, cursor.into_inner()).unwrap();
        let err = scan_jar_file("many.jar", &path, &Policy::default()).unwrap_err();
        assert!(
            err.contains("central-directory entries") || err.contains("limit"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_entry_names_are_sanitized_in_findings() {
        let policy = Policy::default();
        let bytes = build_zip(&[("..\\..\\source\\Evil.java", b"class Evil {}\n")]);
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let audit = audit_archive("evil.jar", &mut archive, &policy);

        assert_eq!(audit.findings.len(), 1, "findings: {:?}", audit.findings);
        let finding = &audit.findings[0];
        assert_eq!(finding.rule_id, "NREA-JAR-001");
        assert_eq!(finding.path, "evil.jar!source/Evil.java");
        assert!(!finding.path.contains(".."));
        assert!(!finding.path.contains('\\'));
        assert!(!finding.path.starts_with('/'));

        assert_eq!(sanitize_entry_name("../../etc/passwd"), "etc/passwd");
        assert_eq!(
            sanitize_entry_name("C:\\Windows\\win.ini"),
            "Windows/win.ini"
        );
        assert_eq!(sanitize_entry_name("a/./b/../c.java"), "a/b/c.java");
        assert_eq!(sanitize_entry_name("a\u{0}b\u{1f}c\u{7f}.txt"), "abc.txt");
        assert_eq!(sanitize_entry_name("x/a:b/c:d.txt"), "x/ab/cd.txt");
        let long = "x".repeat(1000);
        assert_eq!(sanitize_entry_name(&long).chars().count(), 512);
    }

    #[test]
    fn class_debug_attributes_never_panic_on_mutated_inputs() {
        let valid = minimal_class(&[
            "demo/Main",
            "SourceFile",
            "LineNumberTable",
            "LocalVariableTable",
            "Code",
        ]);
        for end in 0..=valid.len() {
            let _ = class_debug_attributes(&valid[..end]);
        }
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for round in 0..300usize {
            let mut next = || {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            };
            let len = (round * 37) % 512;
            let mut data: Vec<u8> = (0..len).map(|_| next()).collect();
            if round % 2 == 0 && data.len() >= 10 {
                data[..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
            }
            if round % 3 == 0 && data.len() >= 10 {
                data[8] = 0xFF;
                data[9] = 0xFF;
            }
            let _ = class_debug_attributes(&data);
        }
    }
}
