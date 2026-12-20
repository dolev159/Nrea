//! Built-in Godot PCK (`.pck`) archive auditing.
//!
//! NREA parses the bounded PCK directory of standalone Godot pack files
//! (pack format versions 1, 2, and 4) read-only and reports:
//! - shipped source scripts inside the pack (`NREA-PCK-001`),
//! - debug symbols, source maps, and development configuration entries
//!   inside the pack (`NREA-PCK-002`),
//! - internal documentation entries inside the pack (`NREA-PCK-003`),
//! - secret-like values in inspected text entries (`NREA-PCK-004`),
//!   always redacted in evidence.
//!
//! Format reference: Godot engine `core/io/file_access_pack.cpp`,
//! `core/io/file_access_pack.h`, and `core/io/pck_packer.cpp` (Godot 3.5
//! pack format version 1, Godot 4.0-4.4 pack format version 2, Godot 4.7+
//! pack format version 4). PCK files are read only. NREA never decrypts,
//! extracts, or rewrites PCK contents; it reads header/directory metadata and
//! bounded byte ranges for text-entry inspection only.

use crate::scan::{redact, secret_rules};
use nrea_core::glob::{any_glob, path_has_extension};
use nrea_core::json::parse_unique_json;
use nrea_core::model::{Finding, Severity};
use nrea_core::policy::Policy;
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::OnceLock;

fn cached_secret_rules() -> &'static Vec<crate::scan::SecretRule> {
    static RULES: OnceLock<Vec<crate::scan::SecretRule>> = OnceLock::new();
    RULES.get_or_init(secret_rules)
}

/// Hard cap on the PCK file size, checked before parsing the directory.
pub const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
/// Hard cap on PCK directory entries inspected per archive.
pub const MAX_PCK_ENTRIES: usize = 10_000;
/// Hard cap on a single PCK entry path length in bytes.
pub const MAX_PATH_LENGTH: u32 = 4096;
/// Hard cap on content bytes read from a single PCK entry.
pub const MAX_ENTRY_INSPECTED_BYTES: u64 = 4 * 1024 * 1024;
/// Hard cap on total content bytes read while inspecting one PCK archive.
pub const MAX_TOTAL_INSPECTED_BYTES: u64 = 32 * 1024 * 1024;

const PCK_MAGIC: &[u8; 4] = b"GDPC";
const PACK_FORMAT_V1: u32 = 1;
const PACK_FORMAT_V2: u32 = 2;
const PACK_FORMAT_V4: u32 = 4;
const PACK_DIR_ENCRYPTED: u32 = 1 << 0;
const PACK_REL_FILEBASE: u32 = 1 << 1;
const PACK_SPARSE_BUNDLE: u32 = 1 << 2;
const PACK_FLAGS_KNOWN: u32 = PACK_DIR_ENCRYPTED | PACK_REL_FILEBASE;
const PACK_FLAGS_KNOWN_V4: u32 = PACK_DIR_ENCRYPTED | PACK_REL_FILEBASE | PACK_SPARSE_BUNDLE;
const PACK_FILE_ENCRYPTED: u32 = 1 << 0;
const PACK_FILE_REMOVAL: u32 = 1 << 1;
const PACK_FILE_DELTA: u32 = 1 << 2;
const PACK_FILE_FLAGS_KNOWN: u32 = PACK_FILE_ENCRYPTED | PACK_FILE_REMOVAL;
const PACK_FILE_FLAGS_KNOWN_V4: u32 = PACK_FILE_ENCRYPTED | PACK_FILE_REMOVAL | PACK_FILE_DELTA;
/// Format version 4 fixed header: magic (4) + version (4) + engine version
/// (12) + pack flags (4) + file base (8) + directory offset (8) + 16 reserved
/// u32 values (64).
const PACK_V4_HEADER_LEN: u64 = 104;

#[derive(Debug, Default)]
pub struct PckAudit {
    /// Non-removal entries parsed from the PCK directory (up to the cap).
    pub entries: usize,
    /// Entries whose contents were actually read for inspection.
    pub inspected_entries: usize,
    pub findings: Vec<Finding>,
    /// True when entry/byte/path bounds stopped inspection early.
    pub truncated: bool,
    /// True when one or more entries could not be fully inspected (corrupt
    /// ranges, duplicate or unsafe names, encrypted/unsupported flags,
    /// undecodable or empty paths, removal markers).
    pub incomplete: bool,
    pub notes: Vec<String>,
}

/// Returns true for archive extensions NREA audits as Godot PCK files.
pub fn is_godot_pck(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".pck")
}

/// Godot development/editor configuration names that the generic policy
/// globs do not cover (for example `project.godot` or `application-dev.json`).
/// Used both for loose release files and for entries inside PCK archives.
pub fn is_godot_dev_config(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let file = normalized.rsplit('/').next().unwrap_or(&normalized);
    if matches!(file, "project.godot" | "export_presets.cfg") {
        return true;
    }
    if file.starts_with("application-dev.") || file.starts_with("application-development.") {
        return true;
    }
    file == ".env" || file.starts_with(".env.")
}

/// Sanitize a PCK entry path for display and matching: strips the Godot
/// `res://` virtual path prefix, uses forward slashes only, removes leading
/// roots and Windows drive prefixes, drops `.`/`..` segments, removes control
/// characters and colons, and caps the result at 512 characters. Never returns
/// an absolute path.
pub fn sanitize_entry_name(raw: &str) -> String {
    sanitize_entry(raw).0
}

fn sanitize_entry(raw: &str) -> (String, bool) {
    // Godot pads PCK entry path strings to 4-byte alignment with NUL bytes.
    let trimmed = raw.trim_end_matches('\0');
    let mut suspicious = trimmed.is_empty() || trimmed.chars().any(|c| c.is_control());
    let mut path = trimmed;
    if let Some(rest) = path.strip_prefix("res://") {
        path = rest;
    } else if let Some(rest) = path.strip_prefix("user://") {
        suspicious = true;
        path = rest;
    }
    if path.contains('\\') || path.contains(':') || path.starts_with('/') {
        suspicious = true;
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            suspicious = true;
        }
    }
    let replaced = path.replace('\\', "/");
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
        return ("(unnamed)".to_string(), true);
    }
    let joined = parts.join("/");
    let mut out: String = joined.chars().take(512).collect();
    if out.is_empty() {
        out = "(unnamed)".to_string();
        suspicious = true;
    }
    (out, suspicious)
}

struct EntryRule {
    rule_id: &'static str,
    title: &'static str,
    severity: Severity,
    category: &'static str,
    remediation: &'static str,
}

const RULE_SOURCE: EntryRule = EntryRule {
    rule_id: "NREA-PCK-001",
    title: "Godot source script shipped inside PCK archive",
    severity: Severity::High,
    category: "source-exposure",
    remediation: "Exclude plaintext source scripts (.gd, .cs, and other source extensions) from the exported PCK. Review Godot export filters and script export mode; keep source in the private repository and authoritative logic server-side.",
};

const RULE_DEV_CONFIG: EntryRule = EntryRule {
    rule_id: "NREA-PCK-002",
    title: "Development configuration shipped inside Godot PCK",
    severity: Severity::High,
    category: "config-exposure",
    remediation: "Exclude project.godot, export_presets.cfg, application-dev.*, .env*, and other development configuration from the exported PCK. Exported games use project.binary; ship only production configuration without secrets.",
};

const RULE_DEBUG_SYMBOL: EntryRule = EntryRule {
    rule_id: "NREA-PCK-002",
    title: "Debug symbol or source map shipped inside Godot PCK",
    severity: Severity::Medium,
    category: "debug-symbol-exposure",
    remediation: "Exclude .pdb/.debug/.sym/.dbg and JSON source map entries from the exported PCK; keep symbol and mapping files in a private symbol store outside the public artifact.",
};

const RULE_INTERNAL_DOC: EntryRule = EntryRule {
    rule_id: "NREA-PCK-003",
    title: "Internal documentation shipped inside Godot PCK",
    severity: Severity::Medium,
    category: "documentation-exposure",
    remediation: "Exclude internal design and developer notes from the exported PCK; keep them in the private repository and review Godot export filters.",
};

fn entry_finding(rule: &EntryRule, pck_rel: &str, entry_name: &str, evidence: String) -> Finding {
    let path = format!("{pck_rel}!{entry_name}");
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

fn read_exact_bounded(
    reader: &mut File,
    pos: &mut u64,
    len: u64,
    n: usize,
) -> Result<Vec<u8>, String> {
    let n64 = n as u64;
    let next = pos
        .checked_add(n64)
        .ok_or_else(|| "PCK offset overflow".to_string())?;
    if next > len {
        return Err(format!(
            "truncated PCK archive: expected {n} bytes at offset {}, file length {len}",
            *pos
        ));
    }
    let mut buf = vec![0u8; n];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("read PCK archive: {e}"))?;
    *pos = next;
    Ok(buf)
}

fn read_u32_le(reader: &mut File, pos: &mut u64, len: u64) -> Result<u32, String> {
    let b = read_exact_bounded(reader, pos, len, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(reader: &mut File, pos: &mut u64, len: u64) -> Result<u64, String> {
    let b = read_exact_bounded(reader, pos, len, 8)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn skip_bounded(reader: &mut File, pos: &mut u64, len: u64, n: u64) -> Result<(), String> {
    let next = pos
        .checked_add(n)
        .ok_or_else(|| "PCK offset overflow".to_string())?;
    if next > len {
        return Err(format!(
            "truncated PCK archive: expected {n} bytes at offset {}, file length {len}",
            *pos
        ));
    }
    reader
        .seek(SeekFrom::Start(next))
        .map_err(|e| format!("seek PCK archive: {e}"))?;
    *pos = next;
    Ok(())
}

fn is_pck_text_like(entry_lower: &str) -> bool {
    crate::scan::is_text_like(entry_lower)
        || entry_lower.ends_with(".gd")
        || entry_lower.ends_with(".cfg")
        || entry_lower.ends_with(".godot")
        || entry_lower.ends_with(".gdextension")
        || entry_lower.ends_with(".gdshader")
        || entry_lower.ends_with(".tres")
        || entry_lower.ends_with(".tscn")
}

fn looks_like_source_map(text: &str) -> bool {
    let cleaned = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    match parse_unique_json(cleaned) {
        Ok(v) => {
            v.is_object()
                && (v.get("sources").is_some()
                    || v.get("mappings").is_some()
                    || v.get("sections").is_some())
        }
        Err(_) => cleaned.starts_with('{'),
    }
}

fn effective_archive_bytes(policy: &Policy) -> u64 {
    MAX_ARCHIVE_BYTES.min(policy.limits.max_archive_bytes)
}

fn effective_entry_limit(policy: &Policy) -> usize {
    MAX_PCK_ENTRIES.min(policy.limits.max_archive_entries)
}

fn effective_entry_bytes(policy: &Policy) -> u64 {
    MAX_ENTRY_INSPECTED_BYTES.min(policy.limits.max_archive_entry_bytes)
}

fn check_archive_size(len: u64, max_archive_bytes: u64) -> Result<(), String> {
    if len == 0 {
        return Err("archive file is empty (not a readable Godot PCK archive)".into());
    }
    if len > max_archive_bytes {
        return Err(format!(
            "archive file size {len} bytes exceeds limit {max_archive_bytes} bytes"
        ));
    }
    Ok(())
}

fn audit_pck(
    pck_rel: &str,
    dir_file: &mut File,
    data_file: &mut File,
    file_len: u64,
    policy: &Policy,
) -> Result<PckAudit, String> {
    let mut audit = PckAudit::default();
    let mut pos: u64 = 0;

    let magic = read_exact_bounded(dir_file, &mut pos, file_len, 4)?;
    if magic.as_slice() != PCK_MAGIC {
        return Err("not a readable Godot PCK archive: missing GDPC magic".into());
    }
    let format_version = read_u32_le(dir_file, &mut pos, file_len)?;
    let mut v4_dir_offset: Option<u64> = None;
    let (file_base, has_entry_flags) = match format_version {
        PACK_FORMAT_V1 => {
            // Godot 3.x header: magic, version, major, minor, patch,
            // 16 reserved u32 values, file count. Offsets are absolute from
            // the start of the standalone PCK file.
            let _major = read_u32_le(dir_file, &mut pos, file_len)?;
            let _minor = read_u32_le(dir_file, &mut pos, file_len)?;
            let _patch = read_u32_le(dir_file, &mut pos, file_len)?;
            skip_bounded(dir_file, &mut pos, file_len, 16 * 4)?;
            (0u64, false)
        }
        PACK_FORMAT_V2 => {
            // Godot 4.x header: magic, version, major, minor, patch,
            // pack_flags, file_base (u64), 16 reserved u32 values, file count.
            let _major = read_u32_le(dir_file, &mut pos, file_len)?;
            let _minor = read_u32_le(dir_file, &mut pos, file_len)?;
            let _patch = read_u32_le(dir_file, &mut pos, file_len)?;
            let pack_flags = read_u32_le(dir_file, &mut pos, file_len)?;
            if pack_flags & PACK_DIR_ENCRYPTED != 0 {
                return Err(
                    "PCK directory is encrypted; NREA does not decrypt PCK directories".into(),
                );
            }
            if pack_flags & !PACK_FLAGS_KNOWN != 0 {
                return Err(format!("PCK uses unsupported pack flags 0x{pack_flags:x}"));
            }
            // A standalone PCK starts at offset 0, so PACK_REL_FILEBASE
            // yields the same absolute data base as the stored value.
            let file_base = read_u64_le(dir_file, &mut pos, file_len)?;
            if file_base > file_len {
                return Err(format!(
                    "PCK data base {file_base} lies beyond archive length {file_len}"
                ));
            }
            skip_bounded(dir_file, &mut pos, file_len, 16 * 4)?;
            (file_base, true)
        }
        PACK_FORMAT_V4 => {
            // Godot 4.7+ header: magic, version, major, minor, patch,
            // pack_flags, file_base (u64), dir_offset (u64), 16 reserved u32
            // values. The directory starts at dir_offset (relative to PCK
            // start; 0 for standalone files), and entry offsets are relative
            // to file_base. A standalone PCK starts at offset 0.
            let _major = read_u32_le(dir_file, &mut pos, file_len)?;
            let _minor = read_u32_le(dir_file, &mut pos, file_len)?;
            let _patch = read_u32_le(dir_file, &mut pos, file_len)?;
            let pack_flags = read_u32_le(dir_file, &mut pos, file_len)?;
            if pack_flags & PACK_DIR_ENCRYPTED != 0 {
                return Err(
                    "PCK directory is encrypted; NREA does not decrypt PCK directories".into(),
                );
            }
            if pack_flags & PACK_SPARSE_BUNDLE != 0 {
                return Err(
                    "PCK uses unsupported sparse bundle flag (PACK_SPARSE_BUNDLE); NREA does not read external sparse bundle files".into(),
                );
            }
            if pack_flags & !PACK_FLAGS_KNOWN_V4 != 0 {
                return Err(format!("PCK uses unsupported pack flags 0x{pack_flags:x}"));
            }
            let file_base = read_u64_le(dir_file, &mut pos, file_len)?;
            let dir_offset = read_u64_le(dir_file, &mut pos, file_len)?;
            skip_bounded(dir_file, &mut pos, file_len, 16 * 4)?;
            if file_base > file_len {
                return Err(format!(
                    "PCK data base {file_base} lies beyond archive length {file_len}"
                ));
            }
            if file_base < PACK_V4_HEADER_LEN {
                return Err(format!(
                    "PCK data base {file_base} overlaps the format 4 header"
                ));
            }
            if dir_offset < PACK_V4_HEADER_LEN {
                return Err(format!(
                    "PCK directory offset {dir_offset} overlaps the format 4 header"
                ));
            }
            if dir_offset > file_len {
                return Err(format!(
                    "PCK directory offset {dir_offset} lies beyond archive length {file_len}"
                ));
            }
            if dir_offset < pos {
                return Err(format!(
                    "PCK directory offset {dir_offset} overlaps the format 4 header"
                ));
            }
            let gap = dir_offset - pos;
            skip_bounded(dir_file, &mut pos, file_len, gap)?;
            v4_dir_offset = Some(dir_offset);
            (file_base, true)
        }
        other => {
            return Err(format!(
                "unsupported PCK format version {other}; supported versions are 1 (Godot 3.x), 2 (Godot 4.x), and 4 (Godot 4.7+)"
            ));
        }
    };
    let is_v4 = format_version == PACK_FORMAT_V4;
    let known_file_flags = if is_v4 {
        PACK_FILE_FLAGS_KNOWN_V4
    } else {
        PACK_FILE_FLAGS_KNOWN
    };

    let file_count = read_u32_le(dir_file, &mut pos, file_len)?;
    let declared_count = file_count as usize;
    let entry_limit = effective_entry_limit(policy);
    let limit = declared_count.min(entry_limit);
    if declared_count > entry_limit {
        audit.truncated = true;
        audit.incomplete = true;
        audit.notes.push(format!(
            "PCK declares {declared_count} entries; inspection capped at {entry_limit}"
        ));
    }

    let mut budget: u64 = MAX_TOTAL_INSPECTED_BYTES;
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut v4_ranges: Vec<(u64, u64, String)> = Vec::new();
    let mut entry_findings: Vec<Finding> = Vec::new();
    let secrets = if policy.scan.secret_scan {
        cached_secret_rules().as_slice()
    } else {
        &[]
    };

    for i in 0..limit {
        let path_len = read_u32_le(dir_file, &mut pos, file_len)?;
        if path_len > MAX_PATH_LENGTH {
            return Err(format!(
                "PCK entry #{i} path length {path_len} bytes exceeds limit {MAX_PATH_LENGTH} bytes"
            ));
        }
        let path_bytes = read_exact_bounded(dir_file, &mut pos, file_len, path_len as usize)?;
        let ofs = read_u64_le(dir_file, &mut pos, file_len)?;
        let size = read_u64_le(dir_file, &mut pos, file_len)?;
        let _md5 = read_exact_bounded(dir_file, &mut pos, file_len, 16)?;
        let flags = if has_entry_flags {
            read_u32_le(dir_file, &mut pos, file_len)?
        } else {
            0
        };

        audit.entries += 1;
        if flags & PACK_FILE_REMOVAL != 0 {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry #{i} is a file-removal marker and was skipped; patch semantics are not audited"
            ));
            continue;
        }
        let encrypted = flags & PACK_FILE_ENCRYPTED != 0;
        let delta = is_v4 && flags & PACK_FILE_DELTA != 0;
        let unknown_flags = flags & !known_file_flags;

        let raw_path = match String::from_utf8(path_bytes) {
            Ok(s) => s,
            Err(_) => {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "entry #{i} has an undecodable path and was skipped"
                ));
                continue;
            }
        };
        let trimmed = raw_path.trim_end_matches('\0');
        if trimmed.is_empty() {
            audit.incomplete = true;
            audit
                .notes
                .push(format!("entry #{i} has an empty path and was skipped"));
            continue;
        }
        let (entry_name, suspicious_path) = sanitize_entry(&raw_path);
        if suspicious_path {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry #{i} has an unsafe path (traversal, absolute, drive, or control characters); displayed as sanitized name '{entry_name}'"
            ));
        }
        if !seen_names.insert(entry_name.clone()) {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry #{i} duplicates sanitized entry name '{entry_name}'; colliding names are ambiguous"
            ));
        }
        if encrypted {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry '{entry_name}' is encrypted; content inspection skipped"
            ));
        }
        if delta {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry '{entry_name}' is a delta patch (PACK_FILE_DELTA); content inspection skipped"
            ));
        }
        if unknown_flags != 0 {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry '{entry_name}' uses unsupported flags 0x{flags:x}; content inspection skipped"
            ));
        }

        let entry_lower = entry_name.to_ascii_lowercase();
        let data_start = file_base.checked_add(ofs);
        let data_in_bounds = match data_start {
            Some(start) if start <= file_len && size <= file_len - start => true,
            Some(_) => false,
            None => false,
        };
        if !data_in_bounds {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry '{entry_name}' data range (offset {ofs}, size {size}) lies outside the archive; content inspection skipped"
            ));
        }
        let mut overlaps_layout = false;
        if is_v4 && data_in_bounds {
            if let (Some(start), Some(dir_offset)) = (data_start, v4_dir_offset) {
                if size > 0 {
                    if start < PACK_V4_HEADER_LEN {
                        overlaps_layout = true;
                        audit.incomplete = true;
                        audit.notes.push(format!(
                            "entry '{entry_name}' data range overlaps the PCK header; content inspection skipped"
                        ));
                    } else if start.saturating_add(size) > dir_offset {
                        overlaps_layout = true;
                        audit.incomplete = true;
                        audit.notes.push(format!(
                            "entry '{entry_name}' data range overlaps the PCK directory region; content inspection skipped"
                        ));
                    }
                    if start >= PACK_V4_HEADER_LEN && start.saturating_add(size) <= dir_offset {
                        v4_ranges.push((start, start + size, entry_name.clone()));
                    }
                }
            }
        }

        let mut map_known_non_source_map = false;
        let mut inspected_js: Option<String> = None;
        let content_readable =
            !encrypted && !delta && unknown_flags == 0 && data_in_bounds && !overlaps_layout;
        if content_readable && is_pck_text_like(&entry_lower) {
            let entry_bytes_limit = effective_entry_bytes(policy);
            if size > entry_bytes_limit {
                audit.truncated = true;
                audit.notes.push(format!(
                    "entry '{entry_name}' content inspection skipped: declared size {size} exceeds per-entry limit {entry_bytes_limit} bytes"
                ));
            } else if size > budget {
                audit.truncated = true;
                audit.notes.push(format!(
                    "entry '{entry_name}' content inspection skipped: declared size {size} exceeds remaining inspection budget {budget} bytes"
                ));
            } else if let Some(start) = data_start {
                let read_result = (|| -> Result<Vec<u8>, String> {
                    data_file
                        .seek(SeekFrom::Start(start))
                        .map_err(|e| format!("seek PCK entry data: {e}"))?;
                    let mut data = vec![0u8; size as usize];
                    data_file
                        .read_exact(&mut data)
                        .map_err(|e| format!("read PCK entry data: {e}"))?;
                    Ok(data)
                })();
                match read_result {
                    Ok(data) => {
                        budget = budget.saturating_sub(data.len() as u64);
                        audit.inspected_entries += 1;
                        let text = String::from_utf8_lossy(&data);
                        {
                            for rule in secrets {
                                if let Some(m) = rule.regex.find(&text) {
                                    entry_findings.push(Finding {
                                        id: format!(
                                            "NREA-PCK-004:{}!{}#{}",
                                            pck_rel, entry_name, rule.rule_id
                                        ),
                                        rule_id: "NREA-PCK-004".into(),
                                        title: "Possible secret or marker pattern embedded in Godot PCK entry".into(),
                                        severity: rule.severity,
                                        category: "secret-exposure".into(),
                                        path: format!("{pck_rel}!{entry_name}"),
                                        origin: "builtin-scanner".into(),
                                        evidence: format!(
                                            "Secret pattern ({}) matched in PCK entry content: {}",
                                            rule.rule_id,
                                            redact(m.as_str())
                                        ),
                                        remediation: "Do not ship credentials or secret-like values inside PCK contents. Move secrets server-side, load them at runtime from an authenticated service, and rotate any exposed credential. NREA does not rewrite PCK files.".into(),
                                    });
                                }
                            }
                        }
                        if entry_lower.ends_with(".map") {
                            map_known_non_source_map = !looks_like_source_map(&text);
                        }
                        if crate::source::is_javascript_path(&entry_lower) {
                            inspected_js = Some(text.into_owned());
                        }
                    }
                    Err(e) => {
                        audit.incomplete = true;
                        audit.notes.push(format!(
                            "entry '{entry_name}' content could not be read: {e}"
                        ));
                    }
                }
            }
        }

        let is_source = crate::source::matches_shipped_source_content(
            &entry_lower,
            policy,
            inspected_js.as_deref(),
        ) || entry_lower.ends_with(".gd");
        if is_source {
            entry_findings.push(entry_finding(
                &RULE_SOURCE,
                pck_rel,
                &entry_name,
                format!(
                    "PCK entry '{entry_name}' matches shipped-source rules ({size} bytes stored); plaintext script source inside a release PCK can be read directly."
                ),
            ));
        } else if any_glob(&policy.scan.dev_config_globs, &entry_lower)
            || is_godot_dev_config(&entry_lower)
        {
            entry_findings.push(entry_finding(
                &RULE_DEV_CONFIG,
                pck_rel,
                &entry_name,
                format!(
                    "Development configuration entry '{entry_name}' is present inside the PCK ({size} bytes stored). Exported games use project.binary; dev configs often carry internal endpoints, flags, or placeholder credentials."
                ),
            ));
        } else if any_glob(&policy.scan.internal_doc_globs, &entry_lower) {
            entry_findings.push(entry_finding(
                &RULE_INTERNAL_DOC,
                pck_rel,
                &entry_name,
                format!(
                    "Internal document entry '{entry_name}' is present inside the PCK ({size} bytes stored); design notes reveal business rules to human and AI analysts."
                ),
            ));
        } else if path_has_extension(&entry_lower, &policy.scan.debug_symbol_extensions)
            || any_glob(&policy.scan.debug_symbol_globs, &entry_lower)
            || (path_has_extension(&entry_lower, &policy.scan.source_map_extensions)
                && !map_known_non_source_map)
        {
            entry_findings.push(entry_finding(
                &RULE_DEBUG_SYMBOL,
                pck_rel,
                &entry_name,
                format!(
                    "Debug symbol or source map entry '{entry_name}' is present inside the PCK ({size} bytes stored); symbols and maps ease function and variable reconstruction."
                ),
            ));
        }
    }

    if is_v4 {
        v4_ranges.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        let mut max_end = 0u64;
        let mut max_name: Option<&str> = None;
        for (start, end, name) in &v4_ranges {
            if let Some(prev_name) = max_name {
                if *start < max_end {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "PCK entries '{prev_name}' and '{name}' have overlapping data ranges"
                    ));
                }
            }
            if *end > max_end {
                max_end = *end;
                max_name = Some(name.as_str());
            }
        }
    }

    entry_findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.id.cmp(&b.id))
    });
    entry_findings.dedup_by(|a, b| a.id == b.id && a.path == b.path && a.rule_id == b.rule_id);
    audit.findings = entry_findings;
    audit.findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(audit)
}

/// Audit a Godot `.pck` file on disk. Returns an error when the archive is
/// empty, over the archive size limit, has an unsupported format version or
/// flags (including encrypted directories and sparse bundles), has an
/// out-of-bounds format 4 header offset, or is corrupt/truncated at the archive
/// or directory level; entry-level problems (including format 4 overlapping or
/// out-of-bounds entry data ranges) are recorded in `PckAudit.notes`.
pub fn scan_pck_file(pck_rel: &str, pck_abs: &Path, policy: &Policy) -> Result<PckAudit, String> {
    let mut dir_file = File::open(pck_abs).map_err(|e| format!("open archive: {e}"))?;
    let metadata = dir_file
        .metadata()
        .map_err(|e| format!("stat archive: {e}"))?;
    if !metadata.is_file() {
        return Err("archive path is not a regular file".into());
    }
    let file_len = metadata.len();
    check_archive_size(file_len, effective_archive_bytes(policy))?;
    let mut data_file = File::open(pck_abs).map_err(|e| format!("open archive data: {e}"))?;
    audit_pck(pck_rel, &mut dir_file, &mut data_file, file_len, policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nrea-pck-unit-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn md5_placeholder() -> [u8; 16] {
        [0u8; 16]
    }

    #[test]
    fn source_map_detection_fails_closed_for_ambiguous_json() {
        assert!(looks_like_source_map(
            r#"{"version":3,"sources":["a.js"],"mappings":""}"#
        ));
        assert!(looks_like_source_map(
            r#"{"sources":["a.js"],"sources":[],"mappings":""}"#
        ));
        assert!(looks_like_source_map(
            "\u{feff}{\"version\":3,\"sources\":[\"a.js\"]}"
        ));
        assert!(looks_like_source_map("{\"version\":3,"));
        assert!(!looks_like_source_map(
            "<?xml version=\"1.0\"?><settingsMap/>"
        ));
    }

    #[test]
    fn pck_duplicate_malformed_and_bom_maps_are_flagged_but_xml_is_not() {
        let bom_map = b"\xef\xbb\xbf{\"version\":3,\"sources\":[\"a.js\"],\"mappings\":\"\"}";
        let bytes = build_pck(
            2,
            &[
                (
                    "res://valid.map",
                    br#"{"version":3,"sources":["a.js"],"mappings":""}"#,
                ),
                (
                    "res://dup.map",
                    br#"{"version":3,"version":3,"sources":["a.js"],"mappings":""}"#,
                ),
                ("res://bad.map", br#"{"version":3,"sources":["a.js"]"#),
                ("res://bom.map", bom_map),
                (
                    "res://settings.map",
                    br#"<?xml version="1.0"?><settingsMap/>"#,
                ),
            ],
        );
        let audit = audit_bytes("pck-map-failclosed", &bytes).unwrap();
        let map_paths: Vec<String> = audit
            .findings
            .iter()
            .filter(|f| f.rule_id == "NREA-PCK-002" && f.path.ends_with(".map"))
            .map(|f| f.path.clone())
            .collect();
        for expected in [
            "test.pck!valid.map",
            "test.pck!dup.map",
            "test.pck!bad.map",
            "test.pck!bom.map",
        ] {
            let finding = audit
                .findings
                .iter()
                .find(|f| f.rule_id == "NREA-PCK-002" && f.path.ends_with(expected))
                .unwrap_or_else(|| panic!("{expected} missing: {map_paths:?}"));
            assert_eq!(finding.severity, Severity::Medium, "{expected}");
            assert!(finding
                .evidence
                .contains("Debug symbol or source map entry"));
        }
        assert!(
            !map_paths.iter().any(|p| p.ends_with("settings.map")),
            "{map_paths:?}"
        );
    }

    /// Minimal deterministic PCK builder matching the Godot writer layout:
    /// v1 has no per-entry flags, v2 adds pack flags, file base, and entry
    /// flags. Paths are `res://` strings padded to 4 bytes with NULs.
    fn build_pck(version: u32, entries: &[(&str, &[u8])]) -> Vec<u8> {
        build_pck_with(version, 0, entries, &[])
    }

    fn build_pck_with(
        version: u32,
        pack_flags: u32,
        entries: &[(&str, &[u8])],
        extra_flags: &[u32],
    ) -> Vec<u8> {
        let header_len = if version == 2 { 100 } else { 88 };
        let dir_len: usize = entries
            .iter()
            .map(|(path, _)| {
                let path_len = path.len();
                let padded = path_len + (4 - path_len % 4) % 4;
                4 + padded + 8 + 8 + 16 + if version == 2 { 4 } else { 0 }
            })
            .sum();
        let mut data_start = header_len + dir_len;
        while !data_start.is_multiple_of(16) {
            data_start += 1;
        }

        let mut data = Vec::new();
        let mut stored_offsets = Vec::new();
        for (_, content) in entries {
            while data.len() % 4 != 0 {
                data.push(0);
            }
            let rel = data.len() as u64;
            stored_offsets.push(if version == 1 {
                data_start as u64 + rel
            } else {
                rel
            });
            data.extend_from_slice(content);
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }

        let mut header = Vec::new();
        header.extend_from_slice(PCK_MAGIC);
        header.extend_from_slice(&version.to_le_bytes());
        header.extend_from_slice(&3u32.to_le_bytes()); // major
        header.extend_from_slice(&5u32.to_le_bytes()); // minor
        header.extend_from_slice(&0u32.to_le_bytes()); // patch
        if version == 2 {
            header.extend_from_slice(&pack_flags.to_le_bytes());
            header.extend_from_slice(&(data_start as u64).to_le_bytes());
        }
        header.extend_from_slice(&[0u8; 64]);
        header.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        assert_eq!(header.len(), header_len);

        let mut out = header;
        for (idx, (path, content)) in entries.iter().enumerate() {
            let mut path_bytes = path.as_bytes().to_vec();
            while path_bytes.len() % 4 != 0 {
                path_bytes.push(0);
            }
            out.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(&path_bytes);
            out.extend_from_slice(&stored_offsets[idx].to_le_bytes());
            out.extend_from_slice(&(content.len() as u64).to_le_bytes());
            out.extend_from_slice(&md5_placeholder());
            if version == 2 {
                let flags = extra_flags.get(idx).copied().unwrap_or(0);
                out.extend_from_slice(&flags.to_le_bytes());
            }
        }
        assert_eq!(out.len(), header_len + dir_len);
        while out.len() < data_start {
            out.push(0);
        }
        out.extend_from_slice(&data);
        out
    }

    /// Deterministic format 4 builder matching the Godot 4.7 export layout:
    /// 104-byte header (magic, version, engine version, pack flags, file base,
    /// directory offset, 16 reserved u32 values), 16-byte aligned data area,
    /// directory after the data at dir_offset, and v2-style entry records with
    /// per-entry flags. Entry offsets are relative to file_base.
    fn build_pck_v4(entries: &[(&str, &[u8])]) -> Vec<u8> {
        build_pck_v4_with(entries, PACK_REL_FILEBASE, &[])
    }

    fn build_pck_v4_with(
        entries: &[(&str, &[u8])],
        pack_flags: u32,
        extra_flags: &[u32],
    ) -> Vec<u8> {
        const ALIGN: usize = 16;
        let mut header = Vec::new();
        header.extend_from_slice(PCK_MAGIC);
        header.extend_from_slice(&PACK_FORMAT_V4.to_le_bytes());
        header.extend_from_slice(&4u32.to_le_bytes());
        header.extend_from_slice(&7u32.to_le_bytes());
        header.extend_from_slice(&2u32.to_le_bytes());
        header.extend_from_slice(&pack_flags.to_le_bytes());
        header.extend_from_slice(&0u64.to_le_bytes()); // file_base placeholder
        header.extend_from_slice(&0u64.to_le_bytes()); // dir_offset placeholder
        header.extend_from_slice(&[0u8; 64]);
        assert_eq!(header.len() as u64, PACK_V4_HEADER_LEN);
        while header.len() % ALIGN != 0 {
            header.push(0);
        }
        let file_base = header.len() as u64;

        let mut data = Vec::new();
        let mut stored_offsets = Vec::new();
        for (_, content) in entries {
            stored_offsets.push(data.len() as u64);
            data.extend_from_slice(content);
            while (header.len() + data.len()) % ALIGN != 0 {
                data.push(0);
            }
        }
        let dir_offset = (header.len() + data.len()) as u64;
        header[24..32].copy_from_slice(&file_base.to_le_bytes());
        header[32..40].copy_from_slice(&dir_offset.to_le_bytes());

        let mut out = header;
        out.extend_from_slice(&data);
        assert_eq!(out.len() as u64, dir_offset);
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (idx, (path, content)) in entries.iter().enumerate() {
            let mut path_bytes = path.as_bytes().to_vec();
            while path_bytes.len() % 4 != 0 {
                path_bytes.push(0);
            }
            out.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(&path_bytes);
            out.extend_from_slice(&stored_offsets[idx].to_le_bytes());
            out.extend_from_slice(&(content.len() as u64).to_le_bytes());
            out.extend_from_slice(&md5_placeholder());
            let flags = extra_flags.get(idx).copied().unwrap_or(0);
            out.extend_from_slice(&flags.to_le_bytes());
        }
        out
    }

    fn v4_header_fields(bytes: &[u8]) -> (u64, u64) {
        let file_base = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let dir_offset = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
        (file_base, dir_offset)
    }

    /// Returns `(offset_field_pos, size_field_pos)` for each format 4 entry.
    fn v4_entry_field_positions(bytes: &[u8]) -> Vec<(usize, usize)> {
        let (_, dir_offset) = v4_header_fields(bytes);
        let mut p = dir_offset as usize;
        let count = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap()) as usize;
        p += 4;
        let mut out = Vec::new();
        for _ in 0..count {
            let path_len = u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap()) as usize;
            p += 4 + path_len;
            let ofs_pos = p;
            let size_pos = p + 8;
            out.push((ofs_pos, size_pos));
            p += 8 + 8 + 16 + 4;
        }
        out
    }

    fn write_temp_pck(tag: &str, bytes: &[u8]) -> (PathBuf, PathBuf) {
        let dir = temp_dir(tag);
        let path = dir.join("test.pck");
        fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    fn audit_bytes(tag: &str, bytes: &[u8]) -> Result<PckAudit, String> {
        let policy = Policy::default();
        let (dir, path) = write_temp_pck(tag, bytes);
        let result = scan_pck_file("test.pck", &path, &policy);
        let _ = fs::remove_dir_all(&dir);
        result
    }

    #[test]
    fn fixture_pck_parses_with_expected_entries_and_findings() {
        let policy = Policy::default();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("godot-demo")
            .join("release")
            .join("game.pck");
        let audit = scan_pck_file("game.pck", &fixture, &policy).expect("fixture pck parses");
        assert_eq!(audit.entries, 10);
        assert_eq!(audit.inspected_entries, 6);
        assert!(!audit.truncated);
        assert!(!audit.incomplete);

        let mut rules: Vec<(&str, &str)> = audit
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.path.as_str()))
            .collect();
        rules.sort();
        assert_eq!(
            rules,
            vec![
                ("NREA-PCK-001", "game.pck!scripts/PricingEngine.gd"),
                ("NREA-PCK-002", "game.pck!config/application-dev.cfg"),
                ("NREA-PCK-002", "game.pck!debug/game.pdb"),
                ("NREA-PCK-002", "game.pck!debug/source.map"),
                ("NREA-PCK-002", "game.pck!project.godot"),
                ("NREA-PCK-003", "game.pck!docs/design-notes.md"),
                ("NREA-PCK-004", "game.pck!config/application-dev.cfg"),
            ]
        );
        let secret = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-PCK-004")
            .unwrap();
        assert!(secret.evidence.contains("[redacted"), "{}", secret.evidence);
        assert!(!secret.evidence.contains("DEMO_ONLY_NOT_A_REAL_SECRET_0000"));
        // Runtime entries must not be flagged.
        for f in &audit.findings {
            assert!(!f.path.contains("project.binary"));
            assert!(!f.path.contains("data/catalog.json"));
            assert!(!f.path.contains("data/level_01.scn"));
            assert!(!f.path.contains("assets/icon.svg"));
        }
    }

    #[test]
    fn version_1_pck_is_supported() {
        let bytes = build_pck(
            1,
            &[
                ("res://project.binary", b"runtime"),
                ("res://scripts/Main.gd", b"extends Node\n"),
            ],
        );
        let audit = audit_bytes("v1", &bytes).unwrap();
        assert_eq!(audit.entries, 2);
        assert!(!audit.truncated);
        assert!(!audit.incomplete);
        assert!(audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-PCK-001" && f.path == "test.pck!scripts/Main.gd"));
    }

    #[test]
    fn version_4_pck_is_supported_and_reports_exposures() {
        let marker = "DEMO_ONLY_NOT_A_REAL_SECRET_0000";
        let dev_cfg = format!("api_key = \"{marker}\"\n");
        let bytes = build_pck_v4(&[
            ("res://project.binary", b"runtime"),
            ("res://data/catalog.json", br#"{"items":[]}"#),
            ("res://scripts/Main.gd", b"extends Node\n"),
            ("res://project.godot", b"config_version=5\n"),
            (
                "res://debug/source.map",
                br#"{"version":3,"sources":["Main.gd"],"mappings":"AAAA"}"#,
            ),
            ("res://docs/design-notes.md", b"# notes\n"),
            ("res://config/application-dev.cfg", dev_cfg.as_bytes()),
        ]);
        let audit = audit_bytes("v4", &bytes).unwrap();
        assert_eq!(audit.entries, 7);
        assert_eq!(audit.inspected_entries, 6);
        assert!(!audit.truncated);
        assert!(!audit.incomplete);

        let mut rules: Vec<(&str, &str)> = audit
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.path.as_str()))
            .collect();
        rules.sort();
        assert_eq!(
            rules,
            vec![
                ("NREA-PCK-001", "test.pck!scripts/Main.gd"),
                ("NREA-PCK-002", "test.pck!config/application-dev.cfg"),
                ("NREA-PCK-002", "test.pck!debug/source.map"),
                ("NREA-PCK-002", "test.pck!project.godot"),
                ("NREA-PCK-003", "test.pck!docs/design-notes.md"),
                ("NREA-PCK-004", "test.pck!config/application-dev.cfg"),
            ]
        );
        let secret = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-PCK-004")
            .unwrap();
        assert!(secret.evidence.contains("[redacted"), "{}", secret.evidence);
        assert!(!secret.evidence.contains(marker));
        assert!(!format!("{:?}", audit).contains(marker));
    }

    #[test]
    fn format_4_synthetic_fixture_parses_with_expected_entries_and_findings() {
        let policy = Policy::default();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("godot-demo")
            .join("format4")
            .join("game.pck");
        let audit =
            scan_pck_file("game.pck", &fixture, &policy).expect("format 4 fixture pck parses");
        assert_eq!(audit.entries, 10);
        assert_eq!(audit.inspected_entries, 6);
        assert!(!audit.truncated);
        assert!(!audit.incomplete);

        let mut rules: Vec<(&str, &str)> = audit
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.path.as_str()))
            .collect();
        rules.sort();
        assert_eq!(
            rules,
            vec![
                ("NREA-PCK-001", "game.pck!scripts/PricingEngine.gd"),
                ("NREA-PCK-002", "game.pck!config/application-dev.cfg"),
                ("NREA-PCK-002", "game.pck!debug/game.pdb"),
                ("NREA-PCK-002", "game.pck!debug/source.map"),
                ("NREA-PCK-002", "game.pck!project.godot"),
                ("NREA-PCK-003", "game.pck!docs/design-notes.md"),
                ("NREA-PCK-004", "game.pck!config/application-dev.cfg"),
            ]
        );
        let secret = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-PCK-004")
            .unwrap();
        assert!(secret.evidence.contains("[redacted"));
        assert!(!secret.evidence.contains("DEMO_ONLY_NOT_A_REAL_SECRET_0000"));
    }

    #[test]
    fn format_4_malformed_truncated_and_unsupported_headers_fail_closed() {
        let valid = build_pck_v4(&[("res://scripts/Main.gd", b"extends Node\n")]);

        let err = audit_bytes("v4-magic", b"not a godot pck").unwrap_err();
        assert!(err.contains("missing GDPC magic"), "{err}");

        let mut unsupported = valid.clone();
        unsupported[4..8].copy_from_slice(&3u32.to_le_bytes());
        let err = audit_bytes("v4-version3", &unsupported).unwrap_err();
        assert!(err.contains("unsupported PCK format version 3"), "{err}");

        for end in [8usize, 32, 40, 103] {
            let err = audit_bytes(&format!("v4-trunc-h{end}"), &valid[..end]).unwrap_err();
            assert!(err.contains("truncated PCK archive"), "{end}: {err}");
        }

        let mut enc_dir = valid.clone();
        enc_dir[20..24].copy_from_slice(&PACK_DIR_ENCRYPTED.to_le_bytes());
        let err = audit_bytes("v4-enc-dir", &enc_dir).unwrap_err();
        assert!(err.contains("directory is encrypted"), "{err}");

        let mut sparse = valid.clone();
        sparse[20..24].copy_from_slice(&(PACK_REL_FILEBASE | PACK_SPARSE_BUNDLE).to_le_bytes());
        let err = audit_bytes("v4-sparse", &sparse).unwrap_err();
        assert!(err.contains("sparse bundle"), "{err}");

        let mut bad_flags = valid.clone();
        bad_flags[20..24].copy_from_slice(&(1u32 << 5).to_le_bytes());
        let err = audit_bytes("v4-bad-flags", &bad_flags).unwrap_err();
        assert!(err.contains("unsupported pack flags"), "{err}");

        let mut base_beyond = valid.clone();
        base_beyond[24..32].copy_from_slice(&(valid.len() as u64 + 1).to_le_bytes());
        let err = audit_bytes("v4-base-beyond", &base_beyond).unwrap_err();
        assert!(err.contains("lies beyond archive length"), "{err}");

        let mut base_overlap = valid.clone();
        base_overlap[24..32].copy_from_slice(&0u64.to_le_bytes());
        let err = audit_bytes("v4-base-overlap", &base_overlap).unwrap_err();
        assert!(err.contains("overlaps the format 4 header"), "{err}");

        let mut dir_beyond = valid.clone();
        dir_beyond[32..40].copy_from_slice(&(valid.len() as u64 + 1).to_le_bytes());
        let err = audit_bytes("v4-dir-beyond", &dir_beyond).unwrap_err();
        assert!(err.contains("lies beyond archive length"), "{err}");

        let mut dir_overlap = valid.clone();
        dir_overlap[32..40].copy_from_slice(&40u64.to_le_bytes());
        let err = audit_bytes("v4-dir-overlap", &dir_overlap).unwrap_err();
        assert!(err.contains("overlaps the format 4 header"), "{err}");

        let err = audit_bytes("v4-trunc-dir", &valid[..valid.len() - 4]).unwrap_err();
        assert!(err.contains("truncated PCK archive"), "{err}");

        let (_, dir_offset) = v4_header_fields(&valid);
        let mut long_path = valid.clone();
        let p = dir_offset as usize + 4; // skip file count
        long_path[p..p + 4].copy_from_slice(&(MAX_PATH_LENGTH + 1).to_le_bytes());
        let err = audit_bytes("v4-long-path", &long_path).unwrap_err();
        assert!(err.contains("path length"), "{err}");
    }

    #[test]
    fn format_4_entry_flags_encryption_delta_removal_and_unknown_mark_incomplete() {
        let bytes = build_pck_v4_with(
            &[
                ("res://scripts/Encrypted.gd", b"extends Node\n"),
                ("res://scripts/Delta.gd", b"extends Node\n"),
                ("res://scripts/Unknown.gd", b"extends Node\n"),
                ("res://scripts/Removed.gd", b"extends Node\n"),
            ],
            PACK_REL_FILEBASE,
            &[
                PACK_FILE_ENCRYPTED,
                PACK_FILE_DELTA,
                1 << 7,
                PACK_FILE_REMOVAL,
            ],
        );
        let audit = audit_bytes("v4-flags", &bytes).unwrap();
        assert!(audit.incomplete);
        assert_eq!(audit.entries, 4);
        assert_eq!(audit.inspected_entries, 0);
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("is encrypted; content inspection skipped")));
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("is a delta patch (PACK_FILE_DELTA)")));
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("uses unsupported flags")));
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("file-removal marker and was skipped")));
        // Path findings survive for encrypted/delta/unknown entries; removal is skipped.
        assert_eq!(
            audit
                .findings
                .iter()
                .filter(|f| f.rule_id == "NREA-PCK-001")
                .count(),
            3
        );
    }

    #[test]
    fn format_4_overlap_duplicate_unsafe_and_out_of_bounds_entries_mark_incomplete() {
        // Entry-entry overlap.
        let base = build_pck_v4(&[
            ("res://scripts/A.gd", b"extends Node\nAAAA"),
            ("res://scripts/B.gd", b"extends Node\nBBBB"),
        ]);
        let positions = v4_entry_field_positions(&base);
        assert_eq!(positions.len(), 2);
        let first_ofs =
            u64::from_le_bytes(base[positions[0].0..positions[0].0 + 8].try_into().unwrap());
        let mut overlap = base.clone();
        overlap[positions[1].0..positions[1].0 + 8].copy_from_slice(&first_ofs.to_le_bytes());
        let audit = audit_bytes("v4-overlap", &overlap).unwrap();
        assert!(audit.incomplete);
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("overlapping data ranges")));
        assert_eq!(
            audit
                .findings
                .iter()
                .filter(|f| f.rule_id == "NREA-PCK-001")
                .count(),
            2
        );

        // Entry data overlapping the directory region skips content inspection.
        let (file_base, dir_offset) = v4_header_fields(&base);
        let mut dir_overlap = base.clone();
        let into_dir = dir_offset - file_base;
        dir_overlap[positions[0].0..positions[0].0 + 8].copy_from_slice(&into_dir.to_le_bytes());
        let audit = audit_bytes("v4-dir-region", &dir_overlap).unwrap();
        assert!(audit.incomplete);
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("overlaps the PCK directory region")));
        assert_eq!(audit.inspected_entries, 1);
        assert_eq!(
            audit
                .findings
                .iter()
                .filter(|f| f.rule_id == "NREA-PCK-001")
                .count(),
            2
        );

        // Entry range outside the archive.
        let mut outside = base.clone();
        outside[positions[0].0..positions[0].0 + 8]
            .copy_from_slice(&(base.len() as u64).to_le_bytes());
        let audit = audit_bytes("v4-outside", &outside).unwrap();
        assert!(audit.incomplete);
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("lies outside the archive")));

        // Duplicate sanitized names and unsafe paths.
        let bytes = build_pck_v4(&[
            ("res://scripts\\Evil.gd", b"extends Node\n"),
            ("res://scripts/Evil.gd", b"extends Node\n"),
            ("res://../../source/Traversal.gd", b"extends Node\n"),
        ]);
        let audit = audit_bytes("v4-dup", &bytes).unwrap();
        assert!(audit.incomplete);
        assert_eq!(audit.entries, 3);
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("duplicates sanitized entry name")));
        assert!(audit.notes.iter().any(|n| n.contains("unsafe path")));
        assert_eq!(
            audit
                .findings
                .iter()
                .filter(|f| f.rule_id == "NREA-PCK-001")
                .count(),
            2
        );
        for f in &audit.findings {
            assert!(!f.path.contains(".."), "{}", f.path);
            assert!(!f.path.contains('\\'), "{}", f.path);
        }
    }

    #[test]
    fn format_4_bounds_are_enforced() {
        let oversized = vec![0u8; (MAX_ENTRY_INSPECTED_BYTES + 1) as usize];
        let bytes = build_pck_v4(&[("res://scripts/Huge.gd", &oversized)]);
        let audit = audit_bytes("v4-entry-size", &bytes).unwrap();
        assert!(audit.truncated);
        assert_eq!(audit.entries, 1);
        assert_eq!(audit.inspected_entries, 0);
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("exceeds per-entry limit")));
        assert!(audit.findings.iter().any(|f| f.rule_id == "NREA-PCK-001"));

        let entries_owned: Vec<(String, Vec<u8>)> = (0..=MAX_PCK_ENTRIES)
            .map(|i| (format!("res://f{i}.txt"), b"x".to_vec()))
            .collect();
        let entries: Vec<(&str, &[u8])> = entries_owned
            .iter()
            .map(|(p, c)| (p.as_str(), c.as_slice()))
            .collect();
        let bytes = build_pck_v4(&entries);
        let audit = audit_bytes("v4-many", &bytes).unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert_eq!(audit.entries, MAX_PCK_ENTRIES);
        assert!(audit.notes.iter().any(|n| n.contains("inspection capped")));
    }

    #[test]
    fn mutated_format_4_pck_inputs_never_panic() {
        let valid = build_pck_v4(&[
            ("res://scripts/Main.gd", b"extends Node\n"),
            ("res://project.binary", b"runtime"),
        ]);
        for end in (0..=valid.len()).step_by(3) {
            let _ = audit_bytes("mut-v4-trunc", &valid[..end]);
        }
        let mut state: u64 = 0xD1B5_4A47_A9E1_2F3B;
        for round in 0..120usize {
            let mut next = || {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            };
            let len = (round * 37) % 512;
            let mut data: Vec<u8> = (0..len).map(|_| next()).collect();
            if round % 2 == 0 && data.len() >= 8 {
                data[..4].copy_from_slice(PCK_MAGIC);
                data[4..8].copy_from_slice(&PACK_FORMAT_V4.to_le_bytes());
            }
            let _ = audit_bytes("mut-v4-fuzz", &data);
        }
    }

    #[test]
    fn clean_pck_has_no_findings_and_sanitizes_names() {
        let bytes = build_pck(
            2,
            &[
                ("res://project.binary", b"runtime"),
                ("res://data/catalog.json", br#"{"items":[]}"#),
            ],
        );
        let audit = audit_bytes("clean", &bytes).unwrap();
        assert!(audit.findings.is_empty());
        assert!(!audit.incomplete);
        assert!(!audit.truncated);

        assert_eq!(
            sanitize_entry_name("res://scripts/../Main.gd"),
            "scripts/Main.gd"
        );
        assert_eq!(
            sanitize_entry_name("res://scripts\\Main.gd\0\0"),
            "scripts/Main.gd"
        );
        assert_eq!(sanitize_entry_name("/abs/path/Main.gd"), "abs/path/Main.gd");
        assert_eq!(
            sanitize_entry_name("C:\\project\\Main.gd"),
            "project/Main.gd"
        );
        assert_eq!(sanitize_entry_name("res://"), "(unnamed)");
        let long = "x".repeat(1000);
        assert_eq!(sanitize_entry_name(&long).chars().count(), 512);
    }

    #[test]
    fn corrupt_empty_truncated_and_unsupported_pcks_fail_closed() {
        let err = audit_bytes("magic", b"not a godot pck").unwrap_err();
        assert!(err.contains("missing GDPC magic"), "{err}");

        let err = audit_bytes("empty", b"").unwrap_err();
        assert!(err.contains("empty"), "{err}");

        let valid = build_pck(2, &[("res://scripts/Main.gd", b"extends Node\n")]);
        let err = audit_bytes("trunc-header", &valid[..20]).unwrap_err();
        assert!(err.contains("truncated PCK archive"), "{err}");

        let dir_end = 100 + 4 + 20 + 8 + 8 + 16 + 4;
        let err = audit_bytes("trunc-dir", &valid[..dir_end - 8]).unwrap_err();
        assert!(
            err.contains("truncated PCK archive") || err.contains("lies beyond archive length"),
            "{err}"
        );

        let mut unsupported = valid.clone();
        unsupported[4..8].copy_from_slice(&3u32.to_le_bytes());
        let err = audit_bytes("version", &unsupported).unwrap_err();
        assert!(err.contains("unsupported PCK format version 3"), "{err}");

        let mut enc_dir = valid.clone();
        enc_dir[20..24].copy_from_slice(&PACK_DIR_ENCRYPTED.to_le_bytes());
        let err = audit_bytes("enc-dir", &enc_dir).unwrap_err();
        assert!(err.contains("directory is encrypted"), "{err}");

        let mut bad_flags = valid.clone();
        bad_flags[20..24].copy_from_slice(&(1u32 << 5).to_le_bytes());
        let err = audit_bytes("bad-flags", &bad_flags).unwrap_err();
        assert!(err.contains("unsupported pack flags"), "{err}");

        // Declared path length beyond the limit fails closed at archive level.
        let mut long_path = valid.clone();
        long_path[100..104].copy_from_slice(&(MAX_PATH_LENGTH + 1).to_le_bytes());
        let err = audit_bytes("long-path", &long_path).unwrap_err();
        assert!(err.contains("path length"), "{err}");
    }

    #[test]
    fn oversized_archive_and_oversized_entry_are_bounded() {
        let policy = Policy::default();
        let dir = temp_dir("oversized");
        let huge = dir.join("huge.pck");
        let file = File::create(&huge).unwrap();
        file.set_len(MAX_ARCHIVE_BYTES + 1).unwrap();
        drop(file);
        let err = scan_pck_file("huge.pck", &huge, &policy).unwrap_err();
        assert!(err.contains("exceeds limit"), "{err}");
        let _ = fs::remove_dir_all(&dir);

        let oversized = vec![0u8; (MAX_ENTRY_INSPECTED_BYTES + 1) as usize];
        let bytes = build_pck(2, &[("res://scripts/Huge.gd", &oversized)]);
        let audit = audit_bytes("entry-size", &bytes).unwrap();
        assert!(audit.truncated);
        assert_eq!(audit.entries, 1);
        assert_eq!(audit.inspected_entries, 0);
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("exceeds per-entry limit")));
        // Path-level findings still apply even when content is skipped.
        assert!(audit.findings.iter().any(|f| f.rule_id == "NREA-PCK-001"));
    }

    #[test]
    fn truncated_entry_data_marks_audit_incomplete() {
        let bytes = build_pck(2, &[("res://scripts/Main.gd", b"extends Node\n")]);
        let truncated = &bytes[..bytes.len() - 4];
        let audit = audit_bytes("data-trunc", truncated).unwrap();
        assert!(audit.incomplete);
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("lies outside the archive")));
    }

    #[test]
    fn entry_count_cap_marks_archive_truncated() {
        let entries_owned: Vec<(String, Vec<u8>)> = (0..=MAX_PCK_ENTRIES)
            .map(|i| (format!("res://f{i}.txt"), b"x".to_vec()))
            .collect();
        let entries: Vec<(&str, &[u8])> = entries_owned
            .iter()
            .map(|(p, c)| (p.as_str(), c.as_slice()))
            .collect();
        let bytes = build_pck(2, &entries);
        let audit = audit_bytes("many", &bytes).unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert_eq!(audit.entries, MAX_PCK_ENTRIES);
        assert!(audit.notes.iter().any(|n| n.contains("inspection capped")));
    }

    #[test]
    fn unsafe_paths_are_sanitized_and_marked_incomplete() {
        let bytes = build_pck(
            2,
            &[
                ("res://../../source/Evil.gd", b"extends Node\n"),
                ("/abs/Other.gd", b"extends Node\n"),
                ("C:\\Windows\\Drive.gd", b"extends Node\n"),
                ("res://ctrl\u{1}\u{7f}Name.gd", b"extends Node\n"),
            ],
        );
        let audit = audit_bytes("paths", &bytes).unwrap();
        assert!(audit.incomplete);
        assert_eq!(audit.notes.len(), 4, "notes: {:?}", audit.notes);
        for f in &audit.findings {
            assert_eq!(f.rule_id, "NREA-PCK-001");
            assert!(!f.path.contains(".."), "{}", f.path);
            assert!(!f.path.contains('\\'), "{}", f.path);
            assert!(!f.path.starts_with('/'), "{}", f.path);
            assert!(!f.path.contains(':'), "{}", f.path);
            assert!(!f.path.chars().any(|c| c.is_control()), "{}", f.path);
        }
        assert!(audit
            .findings
            .iter()
            .any(|f| f.path == "test.pck!source/Evil.gd"));
        assert!(audit
            .findings
            .iter()
            .any(|f| f.path == "test.pck!abs/Other.gd"));
    }

    #[test]
    fn duplicate_sanitized_names_mark_incomplete_and_dedupe_findings() {
        let bytes = build_pck(
            2,
            &[
                ("res://scripts\\Evil.gd", b"extends Node\n"),
                ("res://scripts/Evil.gd", b"extends Node\n"),
            ],
        );
        let audit = audit_bytes("dup", &bytes).unwrap();
        assert!(audit.incomplete);
        assert_eq!(audit.entries, 2);
        let source_findings: Vec<&Finding> = audit
            .findings
            .iter()
            .filter(|f| f.rule_id == "NREA-PCK-001")
            .collect();
        assert_eq!(source_findings.len(), 1);
        assert_eq!(source_findings[0].path, "test.pck!scripts/Evil.gd");
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("duplicates sanitized entry name")));
    }

    #[test]
    fn encrypted_entries_and_unknown_entry_flags_mark_incomplete() {
        let bytes = build_pck_with(
            2,
            0,
            &[
                ("res://scripts/Encrypted.gd", b"extends Node\n"),
                ("res://scripts/Weird.gd", b"extends Node\n"),
            ],
            &[PACK_FILE_ENCRYPTED, 1 << 7],
        );
        let audit = audit_bytes("flags", &bytes).unwrap();
        assert!(audit.incomplete);
        assert_eq!(audit.inspected_entries, 0);
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("is encrypted; content inspection skipped")));
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("uses unsupported flags")));
        // Path findings still survive for encrypted/unknown-flag entries.
        assert_eq!(
            audit
                .findings
                .iter()
                .filter(|f| f.rule_id == "NREA-PCK-001")
                .count(),
            2
        );
    }

    #[test]
    fn secret_patterns_are_detected_and_redacted() {
        let marker = "DEMO_ONLY_NOT_A_REAL_SECRET_0000";
        let content = format!("api_key = \"{marker}\"\n");
        let bytes = build_pck(
            2,
            &[("res://config/application-dev.cfg", content.as_bytes())],
        );
        let audit = audit_bytes("secret", &bytes).unwrap();
        let secret = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-PCK-004")
            .expect("NREA-PCK-004 finding");
        assert!(secret.evidence.contains("[redacted"));
        assert!(!secret.evidence.contains(marker));
        assert!(!format!("{:?}", audit).contains(marker));
        assert_eq!(secret.path, "test.pck!config/application-dev.cfg");
    }

    #[test]
    fn non_source_map_settings_map_is_not_flagged() {
        let bytes = build_pck(
            2,
            &[
                (
                    "res://settings.map",
                    b"<?xml version=\"1.0\"?><configuration></configuration>",
                ),
                (
                    "res://debug/source.map",
                    br#"{"version":3,"sources":["Main.gd"],"mappings":"AAAA"}"#,
                ),
            ],
        );
        let audit = audit_bytes("map", &bytes).unwrap();
        let maps: Vec<&Finding> = audit
            .findings
            .iter()
            .filter(|f| f.rule_id == "NREA-PCK-002")
            .collect();
        assert_eq!(maps.len(), 1, "findings: {:?}", audit.findings);
        assert_eq!(maps[0].path, "test.pck!debug/source.map");
    }

    #[test]
    fn godot_dev_config_heuristic_matches_common_names() {
        for yes in [
            "project.godot",
            "sub/project.godot",
            "export_presets.cfg",
            "config/application-dev.json",
            "application-development.cfg",
            ".env",
            ".env.local",
        ] {
            assert!(is_godot_dev_config(yes), "expected dev config: {yes}");
        }
        for no in [
            "project.binary",
            "config/prod.json",
            "data/catalog.json",
            "scripts/Main.gd",
            "application-prod.json",
        ] {
            assert!(!is_godot_dev_config(no), "unexpected dev config: {no}");
        }
    }

    #[test]
    fn mutated_pck_inputs_never_panic() {
        let valid = build_pck(
            2,
            &[
                ("res://scripts/Main.gd", b"extends Node\n"),
                ("res://project.binary", b"runtime"),
            ],
        );
        for end in (0..=valid.len()).step_by(3) {
            let _ = audit_bytes("mut", &valid[..end]);
        }
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for round in 0..120usize {
            let mut next = || {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            };
            let len = (round * 41) % 512;
            let mut data: Vec<u8> = (0..len).map(|_| next()).collect();
            if round % 2 == 0 && data.len() >= 4 {
                data[..4].copy_from_slice(PCK_MAGIC);
            }
            let _ = audit_bytes("fuzz", &data);
        }
    }
}
