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
use std::fs::File;
use std::io::{Read, Seek};
use std::path::Path;
use zip::ZipArchive;

/// Hard cap on central-directory entries inspected per archive.
pub const MAX_JAR_ENTRIES: usize = 10_000;
/// Hard cap on uncompressed bytes read from a single archive entry.
pub const MAX_ENTRY_UNCOMPRESSED_BYTES: u64 = 4 * 1024 * 1024;
/// Hard cap on total uncompressed bytes read while inspecting one archive.
pub const MAX_TOTAL_INSPECTED_BYTES: u64 = 32 * 1024 * 1024;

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
    /// True when entry/byte bounds stopped inspection early.
    pub truncated: bool,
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

fn entry_finding(
    rule_id: &'static str,
    title: &str,
    severity: Severity,
    category: &str,
    path: &str,
    evidence: String,
    remediation: &str,
) -> Finding {
    Finding {
        id: format!("{rule_id}:{path}"),
        rule_id: rule_id.into(),
        title: title.into(),
        severity,
        category: category.into(),
        path: path.to_string(),
        origin: "builtin-scanner".into(),
        evidence,
        remediation: remediation.into(),
    }
}

fn audit_archive<R: Read + Seek>(
    jar_rel: &str,
    archive: &mut ZipArchive<R>,
    policy: &Policy,
) -> JarAudit {
    let mut audit = JarAudit::default();
    let total_entries = archive.len();
    let limit = total_entries.min(MAX_JAR_ENTRIES);
    if total_entries > MAX_JAR_ENTRIES {
        audit.truncated = true;
        audit.notes.push(format!(
            "archive has {total_entries} entries; inspection capped at {MAX_JAR_ENTRIES}"
        ));
    }

    let mut budget: u64 = MAX_TOTAL_INSPECTED_BYTES;
    let mut debug_class_names: Vec<String> = Vec::new();
    let mut debug_with_source_file = 0usize;
    let mut debug_with_line_table = 0usize;
    let mut debug_with_local_vars = 0usize;
    let mut entry_findings: Vec<Finding> = Vec::new();

    for i in 0..limit {
        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(e) => {
                audit.notes.push(format!(
                    "entry #{i} could not be read from central directory: {e}"
                ));
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }
        let raw_name = match entry.name() {
            Ok(n) => n.into_owned(),
            Err(_) => {
                audit.notes.push(format!(
                    "entry #{i} has an undecodable name and was skipped"
                ));
                continue;
            }
        };
        let entry_name = sanitize_entry_name(&raw_name);
        let entry_lower = entry_name.to_ascii_lowercase();
        let declared_size = entry.size();
        audit.entries += 1;

        let is_source = path_has_extension(&entry_lower, &policy.scan.deny_source_extensions)
            || any_glob(&policy.scan.deny_source_globs, &entry_lower)
            || entry_lower.ends_with(".java");
        if is_source {
            let path = format!("{jar_rel}!{entry_name}");
            entry_findings.push(entry_finding(
                "NREA-JAR-001",
                "Java source file shipped inside archive",
                Severity::High,
                "source-exposure",
                &path,
                format!(
                    "Archive entry '{entry_name}' matches shipped-source rules ({declared_size} bytes uncompressed); source inside a release JAR/WAR can be read directly."
                ),
                "Exclude source entries from the archive before release (remove src/** and **/*.java from the JAR/WAR contents). Ship only compiled classes.",
            ));
        } else if any_glob(&policy.scan.dev_config_globs, &entry_lower)
            || is_java_dev_config(&entry_lower)
        {
            let path = format!("{jar_rel}!{entry_name}");
            entry_findings.push(entry_finding(
                "NREA-JAR-003",
                "Development configuration shipped inside Java archive",
                Severity::High,
                "config-exposure",
                &path,
                format!(
                    "Development configuration entry '{entry_name}' is present inside the archive ({declared_size} bytes uncompressed). Dev configs often carry internal endpoints, flags, or placeholder credentials."
                ),
                "Exclude development configuration (application-dev.properties, config/dev.properties, .env*) from packaged archives; package only production configuration without secrets.",
            ));
        } else if any_glob(&policy.scan.internal_doc_globs, &entry_lower) {
            let path = format!("{jar_rel}!{entry_name}");
            entry_findings.push(entry_finding(
                "NREA-JAR-004",
                "Internal documentation shipped inside Java archive",
                Severity::Medium,
                "documentation-exposure",
                &path,
                format!(
                    "Internal document entry '{entry_name}' is present inside the archive ({declared_size} bytes uncompressed); design notes reveal business rules to human and AI analysts."
                ),
                "Exclude internal design and developer notes from packaged archives; keep them in the private repository.",
            ));
        } else if path_has_extension(&entry_lower, &policy.scan.debug_symbol_extensions)
            || any_glob(&policy.scan.debug_symbol_globs, &entry_lower)
            || path_has_extension(&entry_lower, &policy.scan.source_map_extensions)
        {
            let path = format!("{jar_rel}!{entry_name}");
            entry_findings.push(entry_finding(
                "NREA-JAR-005",
                "Debug symbol or source map entry inside Java archive",
                Severity::Medium,
                "debug-symbol-exposure",
                &path,
                format!(
                    "Debug symbol or source map entry '{entry_name}' is present inside the archive ({declared_size} bytes uncompressed); symbols and maps ease function and variable reconstruction."
                ),
                "Exclude .pdb/.map/debug symbol files from release archives and archive them privately outside the public artifact for symbolication.",
            ));
        }

        if entry_lower.ends_with(".class") {
            audit.class_files += 1;
            let cap = budget.min(MAX_ENTRY_UNCOMPRESSED_BYTES);
            if declared_size > cap {
                audit.truncated = true;
                audit.notes.push(format!(
                    "class entry '{entry_name}' skipped: declared size {declared_size} exceeds remaining inspection budget {cap} bytes"
                ));
                continue;
            }
            let mut data: Vec<u8> = Vec::with_capacity(declared_size.min(1024 * 1024) as usize);
            let read_result = entry
                .by_ref()
                .take(cap.saturating_add(1))
                .read_to_end(&mut data);
            match read_result {
                Ok(_) => {}
                Err(e) => {
                    audit
                        .notes
                        .push(format!("class entry '{entry_name}' could not be read: {e}"));
                    continue;
                }
            }
            if data.len() as u64 > cap {
                audit.truncated = true;
                audit.notes.push(format!(
                    "class entry '{entry_name}' exceeds remaining inspection budget {cap} bytes"
                ));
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
    audit.findings.extend(entry_findings);
    audit.findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.id.cmp(&b.id))
    });
    audit
}

/// Audit a `.jar`/`.war` file on disk. Returns an error only when the archive
/// itself cannot be opened as a ZIP archive; entry-level problems are recorded
/// in `JarAudit.notes`.
pub fn scan_jar_file(jar_rel: &str, jar_abs: &Path, policy: &Policy) -> Result<JarAudit, String> {
    let file = File::open(jar_abs).map_err(|e| format!("open archive: {e}"))?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("not a readable zip/jar archive: {e}"))?;
    Ok(audit_archive(jar_rel, &mut archive, policy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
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
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (name, data) in entries {
                writer.start_file(*name, options).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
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
}
