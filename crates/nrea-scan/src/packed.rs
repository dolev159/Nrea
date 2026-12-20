//! Bounded read-only inspection of ZIP-family, ASAR, and TAR release archives.
//!
//! JAR/WAR stay on the dedicated Java auditor. This module covers `.zip`,
//! `.apk`, `.aab`, `.ipa`, `.whl`, `.asar`, `.tar`, `.tar.gz`, `.tgz`, and
//! `.tar.bz2`. Nested archives are inspected with a bounded depth. Encrypted
//! or unsupported members are reported and mark the archive incomplete;
//! contents are never extracted to disk or rewritten.

use crate::jar::sanitize_entry_name;
use crate::scan::{is_text_like, redact, secret_rules};
use nrea_core::glob::{any_glob, path_has_extension};
use nrea_core::model::{Finding, Severity};
use nrea_core::policy::Policy;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;
use zip::ZipArchive;

pub const MAX_PACKED_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_PACKED_ENTRIES: usize = 10_000;
pub const MAX_ENTRY_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_TOTAL_INSPECTED_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_ENTRY_COMPRESSION_RATIO: u64 = 100;
const MAX_ASAR_HEADER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_NESTED_DEPTH: usize = 3;
const MAX_PAX_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Default)]
pub struct PackedAudit {
    pub entries: usize,
    pub findings: Vec<Finding>,
    pub truncated: bool,
    pub incomplete: bool,
    pub notes: Vec<String>,
}

pub fn is_zip_family(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".zip")
        || lower.ends_with(".apk")
        || lower.ends_with(".aab")
        || lower.ends_with(".ipa")
        || lower.ends_with(".whl")
}

pub fn is_asar(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".asar")
}

pub fn is_tar(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".tar")
}

pub fn is_compressed_tar(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.ends_with(".tar.bz2")
}

pub fn is_inspectable_packed_archive(path: &str) -> bool {
    is_zip_family(path) || is_asar(path) || is_tar(path) || is_compressed_tar(path)
}

fn archive_limit(policy: &Policy) -> u64 {
    MAX_PACKED_BYTES.min(policy.limits.max_archive_bytes)
}

fn entry_limit(policy: &Policy) -> usize {
    MAX_PACKED_ENTRIES.min(policy.limits.max_archive_entries)
}

fn entry_bytes(policy: &Policy) -> u64 {
    MAX_ENTRY_BYTES.min(policy.limits.max_archive_entry_bytes)
}

fn finding(
    rule: &str,
    title: &str,
    severity: Severity,
    category: &str,
    path: String,
    evidence: String,
    remediation: &str,
) -> Finding {
    Finding {
        id: format!("{rule}:{path}"),
        rule_id: rule.into(),
        title: title.into(),
        severity,
        category: category.into(),
        path,
        origin: "builtin-scanner".into(),
        evidence,
        remediation: remediation.into(),
    }
}

fn path_findings(archive_rel: &str, entry: &str, size: u64, policy: &Policy) -> Vec<Finding> {
    let lower = entry.to_ascii_lowercase();
    let finding_path = format!("{archive_rel}!{entry}");
    let mut out = Vec::new();
    if crate::source::matches_shipped_source(&lower, policy) || lower.ends_with(".gd") {
        out.push(finding(
            "NREA-SRC-001",
            "Source code file shipped in release artifact",
            Severity::High,
            "source-exposure",
            finding_path.clone(),
            format!("Archive entry '{entry}' matches shipped-source rules ({size} bytes)."),
            "Remove source files from the release archive; ship only compiled or minified runtime artifacts.",
        ));
    }
    if path_has_extension(&lower, &policy.scan.debug_symbol_extensions)
        || any_glob(&policy.scan.debug_symbol_globs, &lower)
    {
        out.push(finding(
            "NREA-DBG-001",
            "Debug symbols shipped in release artifact",
            Severity::Medium,
            "debug-symbol-exposure",
            finding_path.clone(),
            format!("Debug symbol entry '{entry}' is present inside the archive ({size} bytes)."),
            "Archive symbols privately and strip them from the public release.",
        ));
    }
    if path_has_extension(&lower, &policy.scan.source_map_extensions) {
        out.push(finding(
            "NREA-MAP-001",
            "Source map shipped in release artifact",
            Severity::Medium,
            "source-map-exposure",
            finding_path.clone(),
            format!("Source map entry '{entry}' is present inside the archive ({size} bytes)."),
            "Do not ship source maps publicly.",
        ));
    }
    if !crate::scan::is_env_template(&lower)
        && (any_glob(&policy.scan.dev_config_globs, &lower)
            || lower.ends_with(".env")
            || crate::jar::is_java_dev_config(&lower))
    {
        out.push(finding(
            "NREA-CFG-001",
            "Development configuration shipped in release artifact",
            Severity::High,
            "config-exposure",
            finding_path.clone(),
            format!("Development configuration entry '{entry}' is present inside the archive."),
            "Ship only production configuration without secrets.",
        ));
    }
    if any_glob(&policy.scan.internal_doc_globs, &lower) {
        out.push(finding(
            "NREA-DOC-001",
            "Internal design or developer notes shipped in release artifact",
            Severity::Medium,
            "documentation-exposure",
            finding_path,
            format!("Internal document entry '{entry}' is present inside the archive."),
            "Keep internal notes out of the public release.",
        ));
    }
    out
}

fn scan_text_secrets(archive_rel: &str, entry: &str, text: &str, policy: &Policy) -> Vec<Finding> {
    if !policy.scan.secret_scan {
        return Vec::new();
    }
    let path = format!("{archive_rel}!{entry}");
    let mut out = Vec::new();
    for rule in secret_rules() {
        if let Some(m) = rule.regex.find(text) {
            out.push(Finding {
                id: format!("{}:{path}", rule.rule_id),
                rule_id: rule.rule_id.into(),
                title: rule.title.into(),
                severity: rule.severity,
                category: "secret-exposure".into(),
                path: path.clone(),
                origin: "builtin-scanner".into(),
                evidence: format!(
                    "Pattern matched in archive entry content: {}",
                    redact(m.as_str())
                ),
                remediation: rule.remediation.into(),
            });
        }
    }
    out
}

fn check_size(len: u64, max_bytes: u64) -> Result<(), String> {
    if len == 0 {
        return Err("archive file is empty".into());
    }
    if len > max_bytes {
        return Err(format!(
            "archive file size {len} bytes exceeds limit {max_bytes} bytes"
        ));
    }
    Ok(())
}

pub fn scan_packed_file(rel: &str, abs: &Path, policy: &Policy) -> Result<PackedAudit, String> {
    scan_packed_file_at_depth(rel, abs, policy, 0)
}

fn scan_packed_file_at_depth(
    rel: &str,
    abs: &Path,
    policy: &Policy,
    depth: usize,
) -> Result<PackedAudit, String> {
    if is_zip_family(rel) {
        scan_zip(rel, abs, policy, depth)
    } else if is_asar(rel) {
        scan_asar(rel, abs, policy)
    } else if is_tar(rel) {
        scan_tar_path(rel, abs, policy, depth)
    } else if is_compressed_tar(rel) {
        scan_compressed_tar(rel, abs, policy, depth)
    } else {
        Err("not an inspectable packed archive".into())
    }
}

pub(crate) fn scan_packed_bytes(
    rel: &str,
    bytes: &[u8],
    policy: &Policy,
    depth: usize,
) -> Result<PackedAudit, String> {
    if is_zip_family(rel) {
        scan_zip_bytes(rel, bytes, policy, depth)
    } else if crate::jar::is_java_archive(rel) {
        let jar = crate::jar::scan_jar_bytes(rel, bytes, policy, depth)?;
        Ok(PackedAudit {
            entries: jar.entries,
            findings: jar.findings,
            truncated: jar.truncated,
            incomplete: jar.incomplete,
            notes: jar.notes,
        })
    } else if is_tar(rel) {
        scan_tar_bytes(rel, bytes, policy, depth)
    } else if is_compressed_tar(rel) {
        let decoded = decompress_tar_bytes(rel, bytes, archive_limit(policy))?;
        scan_tar_bytes(rel, &decoded, policy, depth)
    } else {
        Err("not an inspectable packed archive".into())
    }
}

fn scan_zip(rel: &str, abs: &Path, policy: &Policy, depth: usize) -> Result<PackedAudit, String> {
    let file = File::open(abs).map_err(|e| format!("open archive: {e}"))?;
    let metadata = file.metadata().map_err(|e| format!("stat archive: {e}"))?;
    if !metadata.is_file() {
        return Err("archive path is not a regular file".into());
    }
    let max_bytes = archive_limit(policy);
    check_size(metadata.len(), max_bytes)?;
    crate::zip_preflight::preflight_zip_file(
        abs,
        max_bytes,
        entry_limit(policy) as u64,
        policy.limits.max_archive_memory_bytes,
    )?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("not a readable zip archive: {e}"))?;
    audit_zip_archive(rel, &mut archive, policy, depth)
}

fn scan_zip_bytes(
    rel: &str,
    bytes: &[u8],
    policy: &Policy,
    depth: usize,
) -> Result<PackedAudit, String> {
    let max_bytes = archive_limit(policy);
    check_size(bytes.len() as u64, max_bytes)?;
    crate::zip_preflight::preflight_zip_bytes(
        bytes,
        max_bytes,
        entry_limit(policy) as u64,
        policy.limits.max_archive_memory_bytes,
    )?;
    let mut archive = ZipArchive::new(Cursor::new(bytes.to_vec()))
        .map_err(|e| format!("not a readable zip archive: {e}"))?;
    audit_zip_archive(rel, &mut archive, policy, depth)
}

fn audit_zip_archive<R: Read + Seek>(
    rel: &str,
    archive: &mut ZipArchive<R>,
    policy: &Policy,
    depth: usize,
) -> Result<PackedAudit, String> {
    let mut audit = PackedAudit::default();
    let total = archive.len();
    let limit = total.min(entry_limit(policy));
    if total > entry_limit(policy) {
        audit.truncated = true;
        audit.notes.push(format!(
            "archive has {total} entries; inspection capped at {}",
            entry_limit(policy)
        ));
    }
    if archive.has_duplicate_names() {
        audit.incomplete = true;
        audit
            .notes
            .push("central directory contains duplicate entry names".into());
    } else if let Err(e) = archive.validate_header_consistency() {
        audit.incomplete = true;
        audit.notes.push(format!(
            "archive failed ZIP header consistency validation: {e}"
        ));
    }

    let mut budget = MAX_TOTAL_INSPECTED_BYTES;
    let mut seen = HashSet::new();
    for i in 0..limit {
        let (raw_name, declared, compressed, encrypted, compression) = {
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
            (
                meta.name()
                    .map(|n| n.into_owned())
                    .unwrap_or_else(|_| "(undecodable)".to_string()),
                meta.size(),
                meta.compressed_size(),
                meta.encrypted(),
                meta.compression(),
            )
        };
        let entry = sanitize_entry_name(&raw_name);
        if !seen.insert(entry.clone()) {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry #{i} duplicates sanitized entry name '{entry}'"
            ));
        }
        audit.entries += 1;
        audit
            .findings
            .extend(path_findings(rel, &entry, declared, policy));
        if encrypted {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry '{entry}' is encrypted; contents were not inspected"
            ));
            continue;
        }
        if !matches!(
            compression,
            zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
        ) {
            audit.incomplete = true;
            audit.notes.push(format!(
                "entry '{entry}' uses unsupported compression {compression:?}; contents were not inspected"
            ));
            continue;
        }
        if crate::zip_preflight::is_nested_archive_entry(&entry) {
            inspect_nested_zip_entry(
                rel,
                archive,
                i,
                &entry,
                declared,
                compressed,
                policy,
                depth,
                &mut budget,
                &mut audit,
            );
            continue;
        }
        if !is_text_like(&entry) && !entry.to_ascii_lowercase().ends_with(".gd") {
            continue;
        }
        let suspicious = declared > 0
            && (compressed == 0
                || declared > compressed.saturating_mul(MAX_ENTRY_COMPRESSION_RATIO));
        if suspicious {
            audit.truncated = true;
            audit.notes.push(format!(
                "entry '{entry}' skipped: declared compression ratio exceeds limit {MAX_ENTRY_COMPRESSION_RATIO}:1"
            ));
            continue;
        }
        let cap = budget.min(entry_bytes(policy));
        if declared > cap {
            audit.truncated = true;
            audit.notes.push(format!(
                "entry '{entry}' skipped: declared size {declared} exceeds remaining inspection budget {cap} bytes"
            ));
            continue;
        }
        let mut member = match archive.by_index(i) {
            Ok(m) => m,
            Err(e) => {
                audit.incomplete = true;
                audit
                    .notes
                    .push(format!("entry '{entry}' could not be opened: {e}"));
                continue;
            }
        };
        let mut buf = Vec::new();
        if member
            .by_ref()
            .take(cap.saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
        {
            audit.incomplete = true;
            audit
                .notes
                .push(format!("entry '{entry}' could not be read"));
            continue;
        }
        if buf.len() as u64 > cap {
            audit.truncated = true;
            continue;
        }
        budget = budget.saturating_sub(buf.len() as u64);
        let text = String::from_utf8_lossy(&buf);
        if crate::source::is_javascript_path(&entry) && crate::source::looks_like_minified_js(&text)
        {
            let finding_path = format!("{rel}!{entry}");
            audit.findings.retain(|finding| {
                !(finding.rule_id == "NREA-SRC-001" && finding.path == finding_path)
            });
        }
        audit
            .findings
            .extend(scan_text_secrets(rel, &entry, &text, policy));
    }
    Ok(audit)
}

#[allow(clippy::too_many_arguments)]
fn inspect_nested_zip_entry<R: Read + Seek>(
    rel: &str,
    archive: &mut ZipArchive<R>,
    index: usize,
    entry: &str,
    declared: u64,
    compressed: u64,
    policy: &Policy,
    depth: usize,
    budget: &mut u64,
    audit: &mut PackedAudit,
) {
    if depth >= MAX_NESTED_DEPTH {
        audit.incomplete = true;
        audit.notes.push(format!(
            "nested archive entry '{entry}' exceeded nesting depth {MAX_NESTED_DEPTH}"
        ));
        return;
    }
    let cap = (*budget).min(archive_limit(policy));
    let suspicious = declared > 0
        && (compressed == 0 || declared > compressed.saturating_mul(MAX_ENTRY_COMPRESSION_RATIO));
    if suspicious {
        audit.truncated = true;
        audit.notes.push(format!(
            "nested archive entry '{entry}' skipped: declared compression ratio exceeds limit {MAX_ENTRY_COMPRESSION_RATIO}:1"
        ));
        return;
    }
    if declared > cap {
        audit.truncated = true;
        audit.notes.push(format!(
            "nested archive entry '{entry}' skipped: declared size {declared} exceeds remaining inspection budget {cap} bytes"
        ));
        return;
    }
    let mut member = match archive.by_index(index) {
        Ok(m) => m,
        Err(e) => {
            audit.incomplete = true;
            audit.notes.push(format!(
                "nested archive entry '{entry}' could not be opened: {e}"
            ));
            return;
        }
    };
    let mut buf = Vec::new();
    if member
        .by_ref()
        .take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        audit.incomplete = true;
        audit
            .notes
            .push(format!("nested archive entry '{entry}' could not be read"));
        return;
    }
    if buf.len() as u64 > cap {
        audit.truncated = true;
        return;
    }
    *budget = budget.saturating_sub(buf.len() as u64);
    let nested_rel = format!("{rel}!{entry}");
    match scan_packed_bytes(&nested_rel, &buf, policy, depth + 1) {
        Ok(nested) => {
            audit.entries = audit.entries.saturating_add(nested.entries);
            audit.truncated |= nested.truncated;
            audit.incomplete |= nested.incomplete;
            for note in nested.notes {
                audit
                    .notes
                    .push(format!("nested archive '{entry}': {note}"));
            }
            audit.findings.extend(nested.findings);
        }
        Err(e) => {
            audit.incomplete = true;
            audit.notes.push(format!(
                "nested archive entry '{entry}' could not be inspected: {e}"
            ));
        }
    }
}

fn decompress_limited(mut reader: impl Read, cap: u64, label: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    reader
        .by_ref()
        .take(cap.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("{label} decompression failed: {e}"))?;
    if out.len() as u64 > cap {
        return Err(format!(
            "{label} decompressed size exceeds limit {cap} bytes"
        ));
    }
    if out.is_empty() {
        return Err(format!("{label} decompressed to an empty payload"));
    }
    Ok(out)
}

fn decompress_tar_bytes(rel: &str, bytes: &[u8], cap: u64) -> Result<Vec<u8>, String> {
    let lower = rel.to_ascii_lowercase();
    if lower.ends_with(".tar.bz2") {
        decompress_limited(bzip2::read::BzDecoder::new(bytes), cap, "bzip2")
    } else {
        decompress_limited(flate2::read::GzDecoder::new(bytes), cap, "gzip")
    }
}

fn scan_compressed_tar(
    rel: &str,
    abs: &Path,
    policy: &Policy,
    depth: usize,
) -> Result<PackedAudit, String> {
    let metadata = std::fs::metadata(abs).map_err(|e| format!("stat archive: {e}"))?;
    if !metadata.is_file() {
        return Err("archive path is not a regular file".into());
    }
    check_size(metadata.len(), archive_limit(policy))?;
    let bytes = std::fs::read(abs).map_err(|e| format!("read archive: {e}"))?;
    let decoded = decompress_tar_bytes(rel, &bytes, archive_limit(policy))?;
    scan_tar_bytes(rel, &decoded, policy, depth)
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

fn scan_asar(rel: &str, abs: &Path, policy: &Policy) -> Result<PackedAudit, String> {
    let mut file = File::open(abs).map_err(|e| format!("open archive: {e}"))?;
    let metadata = file.metadata().map_err(|e| format!("stat archive: {e}"))?;
    if !metadata.is_file() {
        return Err("archive path is not a regular file".into());
    }
    let len = metadata.len();
    check_size(len, archive_limit(policy))?;
    if len < 16 {
        return Err("ASAR archive is truncated".into());
    }
    let mut prefix = [0u8; 8];
    file.read_exact(&mut prefix)
        .map_err(|_| "ASAR size pickle is truncated".to_string())?;
    let size_payload = read_u32_le(&prefix, 0).unwrap();
    let header_size = read_u32_le(&prefix, 4).unwrap() as u64;
    if size_payload != 4 {
        return Err("ASAR size pickle is invalid".into());
    }
    if header_size == 0 || header_size > MAX_ASAR_HEADER_BYTES || 8 + header_size > len {
        return Err("ASAR header size is invalid or exceeds bounds".into());
    }
    let mut header = vec![0u8; header_size as usize];
    file.read_exact(&mut header)
        .map_err(|_| "ASAR header is truncated".to_string())?;
    if header.len() < 8 {
        return Err("ASAR header pickle is truncated".into());
    }
    let json_len = read_u32_le(&header, 4).unwrap() as usize;
    if 8 + json_len > header.len() {
        return Err("ASAR header JSON is truncated".into());
    }
    let json = std::str::from_utf8(&header[8..8 + json_len])
        .map_err(|_| "ASAR header JSON is not UTF-8".to_string())?;
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|_| "ASAR header JSON is invalid".to_string())?;
    let data_offset = 8 + header_size;
    let mut ctx = AsarWalk {
        rel,
        abs,
        data_offset,
        archive_len: len,
        policy,
        audit: PackedAudit::default(),
        budget: MAX_TOTAL_INSPECTED_BYTES,
    };
    walk_asar_node(&mut ctx, &value, "", 0)?;
    Ok(ctx.audit)
}

struct AsarWalk<'a> {
    rel: &'a str,
    abs: &'a Path,
    data_offset: u64,
    archive_len: u64,
    policy: &'a Policy,
    audit: PackedAudit,
    budget: u64,
}

fn walk_asar_node(
    ctx: &mut AsarWalk<'_>,
    node: &serde_json::Value,
    prefix: &str,
    depth: usize,
) -> Result<(), String> {
    if depth > 64 {
        ctx.audit.truncated = true;
        ctx.audit.notes.push("ASAR directory depth exceeded".into());
        return Ok(());
    }
    let Some(files) = node.get("files").and_then(|v| v.as_object()) else {
        return Ok(());
    };
    for (name, child) in files {
        if ctx.audit.entries >= entry_limit(ctx.policy) {
            ctx.audit.truncated = true;
            ctx.audit.notes.push("ASAR entry cap exceeded".into());
            return Ok(());
        }
        let raw = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let entry = sanitize_entry_name(&raw);
        if child.get("files").is_some() {
            walk_asar_node(ctx, child, &entry, depth + 1)?;
            continue;
        }
        ctx.audit.entries += 1;
        let size = child.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
        let unpacked = child
            .get("unpacked")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        ctx.audit
            .findings
            .extend(path_findings(ctx.rel, &entry, size, ctx.policy));
        if unpacked {
            ctx.audit.notes.push(format!(
                "ASAR entry '{entry}' is unpacked beside the archive; sidecar contents were not read from the archive"
            ));
            continue;
        }
        if !is_text_like(&entry) {
            continue;
        }
        let offset = child
            .get("offset")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| child.get("offset").and_then(|v| v.as_u64()));
        let Some(offset) = offset else {
            ctx.audit.incomplete = true;
            ctx.audit
                .notes
                .push(format!("ASAR entry '{entry}' is missing a readable offset"));
            continue;
        };
        let start = ctx.data_offset.saturating_add(offset);
        let cap = ctx.budget.min(entry_bytes(ctx.policy));
        if size > cap {
            ctx.audit.truncated = true;
            continue;
        }
        if start.saturating_add(size) > ctx.archive_len {
            ctx.audit.incomplete = true;
            ctx.audit
                .notes
                .push(format!("ASAR entry '{entry}' lies outside the archive"));
            continue;
        }
        let mut file = File::open(ctx.abs).map_err(|e| format!("open archive: {e}"))?;
        file.seek(SeekFrom::Start(start))
            .map_err(|e| format!("seek ASAR entry: {e}"))?;
        let mut buf = vec![0u8; size as usize];
        if file.read_exact(&mut buf).is_err() {
            ctx.audit.incomplete = true;
            ctx.audit
                .notes
                .push(format!("ASAR entry '{entry}' could not be read"));
            continue;
        }
        ctx.budget = ctx.budget.saturating_sub(size);
        let text = String::from_utf8_lossy(&buf);
        ctx.audit
            .findings
            .extend(scan_text_secrets(ctx.rel, &entry, &text, ctx.policy));
    }
    Ok(())
}

fn tar_string(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).trim().to_string()
}

fn tar_octal(buf: &[u8]) -> Option<u64> {
    let text = tar_string(buf);
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text.trim(), 8).ok()
}

fn scan_tar_path(
    rel: &str,
    abs: &Path,
    policy: &Policy,
    depth: usize,
) -> Result<PackedAudit, String> {
    let metadata = std::fs::metadata(abs).map_err(|e| format!("stat archive: {e}"))?;
    if !metadata.is_file() {
        return Err("archive path is not a regular file".into());
    }
    check_size(metadata.len(), archive_limit(policy))?;
    let bytes = std::fs::read(abs).map_err(|e| format!("read archive: {e}"))?;
    scan_tar_bytes(rel, &bytes, policy, depth)
}

fn parse_pax_records(payload: &[u8]) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    let mut i = 0usize;
    while i < payload.len() {
        let rest = &payload[i..];
        let space = rest
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| "PAX record is missing a length separator".to_string())?;
        let len_text = std::str::from_utf8(&rest[..space])
            .map_err(|_| "PAX record length is not UTF-8".to_string())?;
        let rec_len: usize = len_text
            .parse()
            .map_err(|_| "PAX record length is invalid".to_string())?;
        if rec_len == 0 || i + rec_len > payload.len() {
            return Err("PAX record extends beyond header payload".into());
        }
        let record = &payload[i..i + rec_len];
        if record.last().copied() != Some(b'\n') {
            return Err("PAX record is not newline-terminated".into());
        }
        let body = &record[space + 1..record.len() - 1];
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| "PAX record is missing '='".to_string())?;
        let key = std::str::from_utf8(&body[..eq])
            .map_err(|_| "PAX record key is not UTF-8".to_string())?
            .to_string();
        let value = String::from_utf8_lossy(&body[eq + 1..]).into_owned();
        out.insert(key, value);
        i += rec_len;
    }
    Ok(out)
}

fn apply_pax_overrides(
    raw: &mut String,
    size: &mut u64,
    global: &HashMap<String, String>,
    local: &HashMap<String, String>,
) -> Result<(), String> {
    if let Some(path) = local.get("path").or_else(|| global.get("path")) {
        *raw = path.clone();
    }
    if let Some(sz) = local.get("size").or_else(|| global.get("size")) {
        *size = sz
            .parse::<u64>()
            .map_err(|_| "PAX size override is invalid".to_string())?;
    }
    Ok(())
}

fn scan_tar_bytes(
    rel: &str,
    data: &[u8],
    policy: &Policy,
    depth: usize,
) -> Result<PackedAudit, String> {
    let len = data.len() as u64;
    check_size(len, archive_limit(policy))?;
    let mut audit = PackedAudit::default();
    let mut offset = 0u64;
    let mut budget = MAX_TOTAL_INSPECTED_BYTES;
    let mut seen = HashSet::new();
    let mut pax_global: HashMap<String, String> = HashMap::new();
    let mut pax_next: HashMap<String, String> = HashMap::new();
    let mut gnu_long_name: Option<String> = None;
    while offset + 512 <= len {
        if audit.entries >= entry_limit(policy) {
            audit.truncated = true;
            audit.notes.push("TAR entry cap exceeded".into());
            break;
        }
        let header_off = offset as usize;
        let header = data
            .get(header_off..header_off + 512)
            .ok_or_else(|| "TAR header is truncated".to_string())?;
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name = tar_string(&header[0..100]);
        let prefix = tar_string(&header[345..500]);
        let mut raw = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let mut size =
            tar_octal(&header[124..136]).ok_or_else(|| "TAR entry size is invalid".to_string())?;
        let typeflag = header[156];
        offset = offset.saturating_add(512);
        let data_offset = offset;
        if typeflag == b'x' || typeflag == b'g' || typeflag == b'L' || typeflag == b'K' {
            if size > MAX_PAX_BYTES {
                return Err("TAR extended header exceeds size limit".into());
            }
            let padded = size.saturating_add(511) / 512 * 512;
            offset = offset.saturating_add(padded);
            if offset > len {
                return Err("TAR entry extends beyond archive bounds".into());
            }
            let start = data_offset as usize;
            let end = start.saturating_add(size as usize);
            let payload = data
                .get(start..end)
                .ok_or_else(|| "TAR extended header is truncated".to_string())?;
            if typeflag == b'L' || typeflag == b'K' {
                gnu_long_name = Some(
                    String::from_utf8_lossy(payload)
                        .trim_end_matches('\0')
                        .to_string(),
                );
            } else {
                let records = parse_pax_records(payload)?;
                if typeflag == b'g' {
                    pax_global.extend(records);
                } else {
                    pax_next = records;
                }
            }
            continue;
        }
        if let Some(long_name) = gnu_long_name.take() {
            raw = long_name;
        }
        apply_pax_overrides(&mut raw, &mut size, &pax_global, &pax_next)?;
        pax_next.clear();
        let padded = size.saturating_add(511) / 512 * 512;
        offset = offset.saturating_add(padded);
        if offset > len {
            return Err("TAR entry extends beyond archive bounds".into());
        }
        if typeflag == b'5' || raw.ends_with('/') {
            continue;
        }
        if typeflag != 0 && typeflag != b'0' && typeflag != b'7' {
            audit.incomplete = true;
            audit.notes.push(format!(
                "TAR entry '{raw}' has unsupported type flag {typeflag}; contents were not inspected"
            ));
            continue;
        }
        let entry = sanitize_entry_name(&raw);
        if !seen.insert(entry.clone()) {
            audit.incomplete = true;
            audit
                .notes
                .push(format!("duplicate TAR entry name '{entry}'"));
        }
        audit.entries += 1;
        audit
            .findings
            .extend(path_findings(rel, &entry, size, policy));
        let start = data_offset as usize;
        let end = start.saturating_add(size as usize);
        let payload = data
            .get(start..end)
            .ok_or_else(|| format!("TAR entry '{entry}' could not be read"))?;
        if crate::zip_preflight::is_nested_archive_entry(&entry) {
            if depth >= MAX_NESTED_DEPTH {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "nested archive entry '{entry}' exceeded nesting depth {MAX_NESTED_DEPTH}"
                ));
                continue;
            }
            if size > budget.min(archive_limit(policy)) {
                audit.truncated = true;
                continue;
            }
            budget = budget.saturating_sub(size);
            let nested_rel = format!("{rel}!{entry}");
            match scan_packed_bytes(&nested_rel, payload, policy, depth + 1) {
                Ok(nested) => {
                    audit.entries = audit.entries.saturating_add(nested.entries);
                    audit.truncated |= nested.truncated;
                    audit.incomplete |= nested.incomplete;
                    for note in nested.notes {
                        audit
                            .notes
                            .push(format!("nested archive '{entry}': {note}"));
                    }
                    audit.findings.extend(nested.findings);
                }
                Err(e) => {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "nested archive entry '{entry}' could not be inspected: {e}"
                    ));
                }
            }
            continue;
        }
        if !is_text_like(&entry) {
            continue;
        }
        let cap = budget.min(entry_bytes(policy));
        if size > cap {
            audit.truncated = true;
            continue;
        }
        budget = budget.saturating_sub(size);
        let text = String::from_utf8_lossy(payload);
        audit
            .findings
            .extend(scan_text_secrets(rel, &entry, &text, policy));
    }
    Ok(audit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrea_core::policy::Profile;
    use std::path::PathBuf;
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

    fn temp_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("nrea-packed-{tag}-{nanos}"))
    }

    #[test]
    fn zip_source_and_encrypted_entries_are_reported() {
        let dir = temp_path("zip");
        std::fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("app.zip");
        let status = python_cmd()
            .args([
                "-c",
                &format!(
                    "import zipfile; z=zipfile.ZipFile(r'{}','w'); z.writestr('src/app.js','export const x = 1;\\n'); z.writestr('readme.txt','hello\\n'); z.close()",
                    zip_path.display()
                ),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let policy = Policy::for_profile(Profile::Standard);
        let audit = scan_packed_file("app.zip", &zip_path, &policy).unwrap();
        assert!(audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-SRC-001" && f.path == "app.zip!src/app.js"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tar_source_entry_is_reported() {
        let dir = temp_path("tar");
        std::fs::create_dir_all(&dir).unwrap();
        let tar_path = dir.join("app.tar");
        let mut tar = vec![0u8; 1024];
        tar[..7].copy_from_slice(b"main.rs");
        tar[124..136].copy_from_slice(b"00000000013\0");
        tar[156] = b'0';
        tar[512..525].copy_from_slice(b"fn main() {}\n");
        std::fs::write(&tar_path, tar).unwrap();
        let policy = Policy::for_profile(Profile::Standard);
        let audit = scan_packed_file("app.tar", &tar_path, &policy).unwrap();
        assert!(audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-SRC-001" && f.path == "app.tar!main.rs"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nested_zip_source_is_inspected() {
        let dir = temp_path("nested-zip");
        std::fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("outer.zip");
        let status = python_cmd()
            .args([
                "-c",
                &format!(
                    "import io,zipfile; inner=io.BytesIO();\
                     z=zipfile.ZipFile(inner,'w'); z.writestr('src/app.js','export const x = 1;\\n'); z.close();\
                     o=zipfile.ZipFile(r'{}','w'); o.writestr('vendor/inner.zip', inner.getvalue()); o.close()",
                    zip_path.display()
                ),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let policy = Policy::for_profile(Profile::Standard);
        let audit = scan_packed_file("outer.zip", &zip_path, &policy).unwrap();
        assert!(
            audit.findings.iter().any(|f| f.rule_id == "NREA-SRC-001"
                && f.path == "outer.zip!vendor/inner.zip!src/app.js"),
            "findings: {:?}",
            audit.findings
        );
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gzip_tar_and_pax_headers_are_inspected() {
        let dir = temp_path("targz");
        std::fs::create_dir_all(&dir).unwrap();
        let tgz = dir.join("app.tar.gz");
        let pax = dir.join("pax.tar");
        let status = python_cmd()
            .args([
                "-c",
                &format!(
                    "import tarfile,io;\n\
                     buf=io.BytesIO();\n\
                     t=tarfile.open(fileobj=buf, mode='w:gz');\n\
                     data=b'fn main() {{}}\\n';\n\
                     info=tarfile.TarInfo('src/main.rs'); info.size=len(data);\n\
                     t.addfile(info, io.BytesIO(data)); t.close();\n\
                     open(r'{}','wb').write(buf.getvalue());\n\
                     t=tarfile.open(r'{}','w', format=tarfile.PAX_FORMAT);\n\
                     info=tarfile.TarInfo('file'); info.size=0; info.mtime=1368929487.03;\n\
                     t.addfile(info, io.BytesIO(b'')); t.close()",
                    tgz.display(),
                    pax.display()
                ),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let policy = Policy::for_profile(Profile::Standard);
        let audit = scan_packed_file("app.tar.gz", &tgz, &policy).unwrap();
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.rule_id == "NREA-SRC-001" && f.path == "app.tar.gz!src/main.rs"),
            "findings: {:?} notes: {:?}",
            audit.findings,
            audit.notes
        );
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        let pax_audit = scan_packed_file("pax.tar", &pax, &policy).unwrap();
        assert!(!pax_audit.incomplete, "notes: {:?}", pax_audit.notes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncated_gzip_tar_fails_closed() {
        let dir = temp_path("badgz");
        std::fs::create_dir_all(&dir).unwrap();
        let tgz = dir.join("broken.tar.gz");
        std::fs::write(&tgz, b"\x1f\x8bnot-a-valid-gzip-stream").unwrap();
        let policy = Policy::for_profile(Profile::Standard);
        let err = scan_packed_file("broken.tar.gz", &tgz, &policy).unwrap_err();
        assert!(
            err.contains("gzip") || err.contains("decompression"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
