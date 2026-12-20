//! Bounded Unreal Engine IoStore (`.utoc`) container metadata auditing.
//!
//! This module ports the metadata subset of `integrations/unreal/scan-iostore.mjs`.
//! It reads only the 144-byte `.utoc` TOC header and the bounded compression
//! method-name table. It never reads, extracts, decompresses, or decrypts chunk
//! data from the paired `.ucas` file, and it never parses the chunk directory
//! index or chunk payloads. Findings are advisory and fail-closed:
//! - an unencrypted container is reported as `NREA-IOSTORE-001` (`medium`),
//! - an encrypted or indeterminate container is reported as `NREA-IOSTORE-002`
//!   (`info`),
//! - a corrupt, truncated, oversized, or unsupported container fails closed
//!   with `NREA-IOSTORE-003` (`high`).
//!
//! Supported header versions are 1 through 11 (little-endian, 144-byte TOC
//! header). Version 12 (`EncryptedTocSections`) and AES-CTR encryption layouts
//! are not parsed and fail closed. Format details were derived from public
//! Unreal IoStore format descriptions; no third-party code is vendored.

use nrea_core::model::{Finding, Severity};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub const IOSTORE_MAGIC: &[u8; 16] = b"-==--==--==--==-";
pub const IOSTORE_HEADER_SIZE: u32 = 144;
pub const IOSTORE_MIN_VERSION: u8 = 1;
pub const IOSTORE_MAX_VERSION: u8 = 11;
pub const IOSTORE_ORIGIN: &str = "builtin-scanner";

/// Returns true only when the file starts with the IoStore TOC magic.
/// Generic `.utoc` files from other formats stay opaque binaries.
pub fn has_iostore_magic(abs: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(abs) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    let Ok(mut file) = File::open(abs) else {
        return false;
    };
    let mut magic = [0u8; 16];
    file.read_exact(&mut magic).is_ok() && &magic == IOSTORE_MAGIC
}

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Fixed format limits that are not configurable by callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IostoreFixedLimits {
    pub max_compression_methods: u32,
    pub max_compression_method_name_length: u32,
    pub max_partitions: u32,
    pub max_compression_block_size: u32,
    pub max_hash_table_entries: u32,
}

pub const IOSTORE_FIXED_LIMITS: IostoreFixedLimits = IostoreFixedLimits {
    max_compression_methods: 64,
    max_compression_method_name_length: 128,
    max_partitions: 64,
    max_compression_block_size: 64 * 1024 * 1024,
    max_hash_table_entries: 4 * 200_000,
};

/// Caller-configurable bounds for `.utoc` auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IostoreLimits {
    pub max_containers: usize,
    pub max_iostore_bytes: u64,
    pub max_iostore_read_bytes: u64,
    pub max_chunks: u64,
    pub max_compression_blocks: u64,
}

impl Default for IostoreLimits {
    fn default() -> Self {
        IostoreLimits {
            max_containers: 16,
            max_iostore_bytes: 512 * 1024 * 1024,
            max_iostore_read_bytes: 16 * 1024 * 1024,
            max_chunks: 200_000,
            max_compression_blocks: 2_000_000,
        }
    }
}

impl IostoreLimits {
    /// Validate that every limit is positive.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_containers == 0 {
            return Err("limit max_containers must be a positive integer".to_string());
        }
        if self.max_iostore_bytes == 0 {
            return Err("limit max_iostore_bytes must be a positive integer".to_string());
        }
        if self.max_iostore_read_bytes == 0 {
            return Err("limit max_iostore_read_bytes must be a positive integer".to_string());
        }
        if self.max_chunks == 0 {
            return Err("limit max_chunks must be a positive integer".to_string());
        }
        if self.max_compression_blocks == 0 {
            return Err("limit max_compression_blocks must be a positive integer".to_string());
        }
        Ok(())
    }
}

/// Parser error. `Format` carries a safe, path-free reason string; `Io` is
/// mapped to a generic safe reason so local paths are never echoed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IostoreError {
    Format(String),
    Io,
}

impl IostoreError {
    pub fn message(&self) -> &str {
        match self {
            IostoreError::Format(message) => message,
            IostoreError::Io => "container could not be read or parsed",
        }
    }
}

impl std::fmt::Display for IostoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for IostoreError {}

fn format_error(message: impl Into<String>) -> IostoreError {
    IostoreError::Format(message.into())
}

/// Parsed `.utoc` header metadata and sanitized compression method names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IostoreHeader {
    pub version: u8,
    pub header_size: u32,
    pub container_id: String,
    pub encryption_key_guid: String,
    pub container_flags_raw: u8,
    pub compressed: bool,
    pub encrypted: bool,
    pub signed: bool,
    pub indexed: bool,
    pub on_demand: bool,
    pub patch: bool,
    pub encryption_method: String,
    pub encryption_status: String,
    pub chunk_count: u32,
    pub compression_block_count: u32,
    pub compression_block_size: u32,
    pub compression_methods: Vec<String>,
    pub directory_index_bytes: u32,
    pub partition_count: u32,
    pub partition_size: Option<u64>,
}

/// Per-container metadata record, mirroring the Node adapter record shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IostoreContainerRecord {
    pub path: String,
    pub bytes: u64,
    pub sha256: Option<String>,
    pub utoc_version: Option<u8>,
    pub header_size: Option<u32>,
    pub container_id: Option<String>,
    pub encryption_key_guid: Option<String>,
    pub container_flags_raw: Option<u8>,
    pub compressed: bool,
    pub encrypted: bool,
    pub signed: bool,
    pub indexed: bool,
    pub on_demand: bool,
    pub patch: bool,
    pub encryption_method: Option<String>,
    pub encryption_status: Option<String>,
    pub chunk_count: u32,
    pub compression_block_count: u32,
    pub compression_block_size: u32,
    pub compression_methods: Vec<String>,
    pub directory_index_bytes: u32,
    pub partition_count: Option<u32>,
    pub partition_size: Option<u64>,
    pub ucas_path: Option<String>,
    pub ucas_present: bool,
    pub ucas_bytes: Option<u64>,
    pub error: Option<String>,
}

impl IostoreContainerRecord {
    fn new(path: &str) -> Self {
        IostoreContainerRecord {
            path: path.to_string(),
            bytes: 0,
            sha256: None,
            utoc_version: None,
            header_size: None,
            container_id: None,
            encryption_key_guid: None,
            container_flags_raw: None,
            compressed: false,
            encrypted: false,
            signed: false,
            indexed: false,
            on_demand: false,
            patch: false,
            encryption_method: None,
            encryption_status: None,
            chunk_count: 0,
            compression_block_count: 0,
            compression_block_size: 0,
            compression_methods: Vec::new(),
            directory_index_bytes: 0,
            partition_count: None,
            partition_size: None,
            ucas_path: None,
            ucas_present: false,
            ucas_bytes: None,
            error: None,
        }
    }
}

/// Audit result for one `.utoc` container.
#[derive(Debug, Clone)]
pub struct IostoreAudit {
    pub container: IostoreContainerRecord,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

struct ParsedHeader {
    version: u8,
    header_size: u32,
    chunk_count: u32,
    block_count: u32,
    method_name_count: u32,
    method_name_length: u32,
    compression_block_size: u32,
    directory_index_size: u32,
    partition_count: u32,
    partition_size: Option<u64>,
    container_id: String,
    encryption_key_guid: String,
    flags_raw: u8,
    compressed: bool,
    encrypted: bool,
    signed: bool,
    indexed: bool,
    on_demand: bool,
    patch: bool,
    encryption_method: String,
    encryption_status: String,
    names_offset: u64,
    names_size: u64,
}

fn u32_at(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn u64_at(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn sanitize_method_name(raw: &[u8]) -> String {
    let mut text = String::new();
    for &byte in raw {
        if byte == 0 {
            break;
        }
        let ch = match byte {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b' ' | b'_' | b'+' | b'-' => byte as char,
            _ => '_',
        };
        text.push(ch);
    }
    let trimmed = text.trim();
    trimmed
        .chars()
        .take(IOSTORE_FIXED_LIMITS.max_compression_method_name_length as usize)
        .collect()
}

fn parse_method_names(buffer: &[u8], count: u32, length: u32) -> Vec<String> {
    let mut names = Vec::new();
    let length = length as usize;
    if length == 0 {
        return names;
    }
    for index in 0..count as usize {
        let start = index * length;
        let end = start + length;
        if end > buffer.len() {
            break;
        }
        let name = sanitize_method_name(&buffer[start..end]);
        if !name.is_empty() {
            names.push(name);
        }
    }
    names
}

fn section_bytes(count: u32, size: u64, label: &str) -> Result<u64, IostoreError> {
    let bytes = u64::from(count)
        .checked_mul(size)
        .ok_or_else(|| format_error(format!("{label}: invalid section size")))?;
    if bytes > MAX_SAFE_INTEGER {
        return Err(format_error(format!("{label}: invalid section size")));
    }
    Ok(bytes)
}

fn advance_cursor(
    cursor: &mut u64,
    bytes: u64,
    file_size: u64,
    label: &str,
) -> Result<u64, IostoreError> {
    if bytes > MAX_SAFE_INTEGER {
        return Err(format_error(format!("{label}: invalid section size")));
    }
    let end = cursor
        .checked_add(bytes)
        .ok_or_else(|| format_error(format!("{label}: invalid section size")))?;
    if end > MAX_SAFE_INTEGER || end > file_size {
        return Err(format_error(format!(
            "{label} extends beyond container file bounds (truncated)"
        )));
    }
    let start = *cursor;
    *cursor = end;
    Ok(start)
}

fn parse_header_fields(
    header: &[u8],
    file_size: u64,
    limits: &IostoreLimits,
) -> Result<ParsedHeader, IostoreError> {
    if header.len() < IOSTORE_HEADER_SIZE as usize {
        return Err(format_error(
            "file is too small to be an Unreal IoStore .utoc header",
        ));
    }
    if &header[0..16] != IOSTORE_MAGIC.as_slice() {
        return Err(format_error("Unreal IoStore .utoc magic not found"));
    }
    let version = header[16];
    if !(IOSTORE_MIN_VERSION..=IOSTORE_MAX_VERSION).contains(&version) {
        return Err(format_error(format!(
            "unsupported Unreal IoStore .utoc version {version}"
        )));
    }
    let header_size = u32_at(header, 20);
    if header_size != IOSTORE_HEADER_SIZE {
        return Err(format_error(format!(
            "unsupported IoStore TOC header size {header_size} (expected {IOSTORE_HEADER_SIZE})"
        )));
    }
    if u64::from(header_size) > limits.max_iostore_read_bytes {
        return Err(format_error(format!(
            "IoStore header size {header_size} exceeds maxIostoreReadBytes {}",
            limits.max_iostore_read_bytes
        )));
    }

    let chunk_count = u32_at(header, 24);
    let block_count = u32_at(header, 28);
    let block_entry_size = u32_at(header, 32);
    let method_name_count = u32_at(header, 36);
    let method_name_length = u32_at(header, 40);
    let compression_block_size = u32_at(header, 44);
    let directory_index_size = u32_at(header, 48);
    let partition_count_raw = u32_at(header, 52);
    let container_id = format!("{:016x}", u64_at(header, 56));
    let encryption_key_guid = hex_lower(&header[64..80]);
    let flags_raw = header[80];
    let encryption_method_raw = header[81];
    let perfect_hash_seeds_count = u32_at(header, 84);
    let partition_size_big = u64_at(header, 88);
    if partition_size_big > MAX_SAFE_INTEGER {
        return Err(format_error(
            "header: partition size exceeds safe integer range",
        ));
    }
    let partition_size = partition_size_big;
    let chunks_without_perfect_hash_count = u32_at(header, 96);

    if u64::from(chunk_count) > limits.max_chunks {
        return Err(format_error(format!(
            "chunk count {chunk_count} exceeds maxChunks {}",
            limits.max_chunks
        )));
    }
    if u64::from(block_count) > limits.max_compression_blocks {
        return Err(format_error(format!(
            "compression block count {block_count} exceeds maxCompressionBlocks {}",
            limits.max_compression_blocks
        )));
    }
    if block_entry_size != 12 {
        return Err(format_error(format!(
            "unsupported IoStore compression block entry size {block_entry_size} (expected 12)"
        )));
    }
    if method_name_count > IOSTORE_FIXED_LIMITS.max_compression_methods {
        return Err(format_error(format!(
            "compression method count {method_name_count} exceeds supported maximum {}",
            IOSTORE_FIXED_LIMITS.max_compression_methods
        )));
    }
    if method_name_length > IOSTORE_FIXED_LIMITS.max_compression_method_name_length {
        return Err(format_error(format!(
            "compression method name length {method_name_length} exceeds supported maximum {}",
            IOSTORE_FIXED_LIMITS.max_compression_method_name_length
        )));
    }
    if method_name_count > 0 && method_name_length == 0 {
        return Err(format_error("compression method name length is zero"));
    }
    if block_count > 0
        && (compression_block_size == 0
            || compression_block_size > IOSTORE_FIXED_LIMITS.max_compression_block_size)
    {
        return Err(format_error(format!(
            "invalid IoStore compression block size {compression_block_size}"
        )));
    }
    if u64::from(directory_index_size) > file_size {
        return Err(format_error(format!(
            "directory index size {directory_index_size} exceeds container file size {file_size}"
        )));
    }
    if perfect_hash_seeds_count > IOSTORE_FIXED_LIMITS.max_hash_table_entries {
        return Err(format_error(
            "perfect hash seed count exceeds supported maximum",
        ));
    }
    if chunks_without_perfect_hash_count > IOSTORE_FIXED_LIMITS.max_hash_table_entries {
        return Err(format_error(
            "perfect hash overflow count exceeds supported maximum",
        ));
    }

    let compressed = (flags_raw & 1) != 0;
    let encrypted = (flags_raw & 2) != 0;
    let signed = (flags_raw & 4) != 0;
    let indexed = (flags_raw & 8) != 0;
    let on_demand = (flags_raw & 16) != 0;
    let patch = (flags_raw & 32) != 0;

    let (partition_count, effective_partition_size) = if version < 3 {
        (1, None)
    } else {
        if partition_count_raw == 0 {
            return Err(format_error("header: partition count is zero"));
        }
        if partition_count_raw > IOSTORE_FIXED_LIMITS.max_partitions {
            return Err(format_error(format!(
                "partition count {partition_count_raw} exceeds supported maximum {}",
                IOSTORE_FIXED_LIMITS.max_partitions
            )));
        }
        (partition_count_raw, Some(partition_size))
    };

    let (encryption_method, encryption_status);
    if version < 10 {
        encryption_method = if encrypted { "aes" } else { "none" };
        encryption_status = if encrypted {
            "encrypted"
        } else {
            "unencrypted"
        };
    } else {
        if !matches!(encryption_method_raw, 0..=2) {
            return Err(format_error(format!(
                "unsupported IoStore encryption method value {encryption_method_raw}"
            )));
        }
        if encryption_method_raw == 2 {
            return Err(format_error(
                "IoStore AES-CTR encryption layout is not supported",
            ));
        }
        encryption_method = if encryption_method_raw == 1 {
            "aes"
        } else {
            "none"
        };
        if encrypted && encryption_method_raw == 1 {
            encryption_status = "encrypted";
        } else if !encrypted && encryption_method_raw == 0 {
            encryption_status = "unencrypted";
        } else {
            encryption_status = "unknown";
        }
    }

    // Bounded section arithmetic up to the compression method name table.
    let mut cursor = u64::from(IOSTORE_HEADER_SIZE);
    let bytes = section_bytes(chunk_count, 12, "chunk ID table")?;
    advance_cursor(&mut cursor, bytes, file_size, "chunk ID table")?;
    let bytes = section_bytes(chunk_count, 10, "chunk offset/length table")?;
    advance_cursor(&mut cursor, bytes, file_size, "chunk offset/length table")?;
    if version >= 4 {
        let bytes = section_bytes(perfect_hash_seeds_count, 4, "perfect hash seed table")?;
        advance_cursor(&mut cursor, bytes, file_size, "perfect hash seed table")?;
    }
    if version >= 5 {
        let bytes = section_bytes(
            chunks_without_perfect_hash_count,
            4,
            "perfect hash overflow table",
        )?;
        advance_cursor(&mut cursor, bytes, file_size, "perfect hash overflow table")?;
    }
    let bytes = section_bytes(block_count, 12, "compression block table")?;
    advance_cursor(&mut cursor, bytes, file_size, "compression block table")?;

    let names_offset = cursor;
    let names_size = u64::from(method_name_count)
        .checked_mul(u64::from(method_name_length))
        .ok_or_else(|| format_error("compression method name table size: invalid section size"))?;
    if names_size > limits.max_iostore_read_bytes {
        return Err(format_error(format!(
            "compression method name table size {names_size} exceeds maxIostoreReadBytes {}",
            limits.max_iostore_read_bytes
        )));
    }
    let names_end = names_offset.checked_add(names_size).ok_or_else(|| {
        format_error(
            "compression method name table extends beyond container file bounds (truncated)",
        )
    })?;
    if names_end > file_size {
        return Err(format_error(
            "compression method name table extends beyond container file bounds (truncated)",
        ));
    }

    Ok(ParsedHeader {
        version,
        header_size,
        chunk_count,
        block_count,
        method_name_count,
        method_name_length,
        compression_block_size,
        directory_index_size,
        partition_count,
        partition_size: effective_partition_size,
        container_id,
        encryption_key_guid,
        flags_raw,
        compressed,
        encrypted,
        signed,
        indexed,
        on_demand,
        patch,
        encryption_method: encryption_method.to_string(),
        encryption_status: encryption_status.to_string(),
        names_offset,
        names_size,
    })
}

fn read_exact_at(file: &mut File, offset: u64, length: u64) -> Result<Vec<u8>, IostoreError> {
    if length == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; length as usize];
    file.seek(SeekFrom::Start(offset))
        .map_err(|_| IostoreError::Io)?;
    let mut read = 0usize;
    while read < buf.len() {
        match file.read(&mut buf[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(_) => return Err(IostoreError::Io),
        }
    }
    if read != buf.len() {
        return Err(format_error("unexpected end of container"));
    }
    Ok(buf)
}

/// Parse a `.utoc` header and its bounded compression method-name table without
/// reading, extracting, or decrypting any chunk data.
pub fn read_iostore_header(
    file_path: &Path,
    limits: &IostoreLimits,
) -> Result<IostoreHeader, IostoreError> {
    limits.validate().map_err(IostoreError::Format)?;
    let metadata = std::fs::metadata(file_path).map_err(|_| IostoreError::Io)?;
    let file_size = metadata.len();
    if file_size > limits.max_iostore_bytes {
        return Err(format_error(format!(
            "container size {file_size} exceeds maxIostoreBytes {}",
            limits.max_iostore_bytes
        )));
    }
    if file_size < u64::from(IOSTORE_HEADER_SIZE) {
        return Err(format_error(
            "file is too small to be an Unreal IoStore .utoc header",
        ));
    }
    let mut file = File::open(file_path).map_err(|_| IostoreError::Io)?;
    let header_buf = read_exact_at(&mut file, 0, u64::from(IOSTORE_HEADER_SIZE))?;
    let parsed = parse_header_fields(&header_buf, file_size, limits)?;
    let mut compression_methods = Vec::new();
    if parsed.names_size > 0 {
        let names_buf = read_exact_at(&mut file, parsed.names_offset, parsed.names_size)?;
        compression_methods = parse_method_names(
            &names_buf,
            parsed.method_name_count,
            parsed.method_name_length,
        );
    }
    Ok(IostoreHeader {
        version: parsed.version,
        header_size: parsed.header_size,
        container_id: parsed.container_id,
        encryption_key_guid: parsed.encryption_key_guid,
        container_flags_raw: parsed.flags_raw,
        compressed: parsed.compressed,
        encrypted: parsed.encrypted,
        signed: parsed.signed,
        indexed: parsed.indexed,
        on_demand: parsed.on_demand,
        patch: parsed.patch,
        encryption_method: parsed.encryption_method,
        encryption_status: parsed.encryption_status,
        chunk_count: parsed.chunk_count,
        compression_block_count: parsed.block_count,
        compression_block_size: parsed.compression_block_size,
        compression_methods,
        directory_index_bytes: parsed.directory_index_size,
        partition_count: parsed.partition_count,
        partition_size: parsed.partition_size,
    })
}

fn make_finding(
    rule_id: &str,
    severity: Severity,
    title: &str,
    category: &str,
    path: &str,
    evidence: String,
    remediation: &str,
) -> Finding {
    Finding {
        id: format!("{rule_id}:{path}"),
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        severity,
        category: category.to_string(),
        path: path.to_string(),
        origin: IOSTORE_ORIGIN.to_string(),
        evidence,
        remediation: remediation.to_string(),
    }
}

fn methods_label(methods: &[String]) -> String {
    if methods.is_empty() {
        "none".to_string()
    } else {
        methods.join(", ")
    }
}

fn replace_utoc_extension(value: &str) -> String {
    if value.len() >= 5 && value.as_bytes()[value.len() - 5..].eq_ignore_ascii_case(b".utoc") {
        format!("{}.ucas", &value[..value.len() - 5])
    } else {
        value.to_string()
    }
}

fn paired_ucas_path(abs: &Path) -> PathBuf {
    let text = abs.to_string_lossy();
    PathBuf::from(replace_utoc_extension(&text))
}

fn fail_with(mut record: IostoreContainerRecord, label: &str, message: String) -> IostoreAudit {
    record.error = Some(message.clone());
    let notes = vec![format!(
        "container could not be audited: {label} ({message})"
    )];
    let findings = vec![make_finding(
        "NREA-IOSTORE-003",
        Severity::High,
        "Unreal IoStore container could not be audited",
        "audit-coverage",
        label,
        format!("Container metadata was not audited: {message}."),
        "Re-run the audit on an intact .utoc built for a supported IoStore version, or inspect the release build pipeline that produced this container.",
    )];
    IostoreAudit {
        container: record,
        findings,
        notes,
    }
}

/// Audit one `.utoc` container read-only, mirroring the Node adapter's
/// `scanIostoreContainer` behavior (bounded metadata, optional paired `.ucas`
/// presence check, and `NREA-IOSTORE-001..003` findings).
pub fn scan_iostore_container(label: &str, abs: &Path, limits: &IostoreLimits) -> IostoreAudit {
    let record = IostoreContainerRecord::new(label);
    if let Err(message) = limits.validate() {
        return fail_with(record, label, message);
    }

    let mut record = record;
    let metadata = match std::fs::metadata(abs) {
        Ok(metadata) => metadata,
        Err(_) => {
            return fail_with(record, label, "container could not be stat'ed".to_string());
        }
    };
    let file_size = metadata.len();
    record.bytes = file_size;

    if file_size > limits.max_iostore_bytes {
        record.error = Some("container exceeds maxIostoreBytes limit".to_string());
        let notes = vec![format!(
            "container skipped ({file_size} bytes exceeds maxIostoreBytes {}): {label}",
            limits.max_iostore_bytes
        )];
        let findings = vec![make_finding(
            "NREA-IOSTORE-003",
            Severity::High,
            "Unreal IoStore container could not be audited",
            "audit-coverage",
            label,
            format!(
                "Container size {file_size} bytes exceeds maxIostoreBytes {}; it was not hashed or inspected.",
                limits.max_iostore_bytes
            ),
            "Audit a smaller/repacked container or raise --max-iostore-bytes deliberately; the container was not inspected.",
        )];
        return IostoreAudit {
            container: record,
            findings,
            notes,
        };
    }

    match nrea_core::fsutil::sha256_file(abs) {
        Ok((hash, _)) => record.sha256 = Some(hash),
        Err(_) => {
            return fail_with(record, label, "container could not be hashed".to_string());
        }
    }

    let parsed = match read_iostore_header(abs, limits) {
        Ok(parsed) => parsed,
        Err(IostoreError::Format(message)) => return fail_with(record, label, message),
        Err(IostoreError::Io) => {
            return fail_with(
                record,
                label,
                "container could not be read or parsed".to_string(),
            );
        }
    };

    record.utoc_version = Some(parsed.version);
    record.header_size = Some(parsed.header_size);
    record.container_id = Some(parsed.container_id);
    record.encryption_key_guid = Some(parsed.encryption_key_guid);
    record.container_flags_raw = Some(parsed.container_flags_raw);
    record.compressed = parsed.compressed;
    record.encrypted = parsed.encrypted;
    record.signed = parsed.signed;
    record.indexed = parsed.indexed;
    record.on_demand = parsed.on_demand;
    record.patch = parsed.patch;
    record.encryption_method = Some(parsed.encryption_method);
    record.encryption_status = Some(parsed.encryption_status);
    record.chunk_count = parsed.chunk_count;
    record.compression_block_count = parsed.compression_block_count;
    record.compression_block_size = parsed.compression_block_size;
    record.compression_methods = parsed.compression_methods;
    record.directory_index_bytes = parsed.directory_index_bytes;
    record.partition_count = Some(parsed.partition_count);
    record.partition_size = parsed.partition_size;

    let ucas_abs = paired_ucas_path(abs);
    let ucas_label = replace_utoc_extension(label);
    record.ucas_path = Some(ucas_label.clone());
    if let Ok(ucas_metadata) = std::fs::metadata(&ucas_abs) {
        if ucas_metadata.is_file() {
            record.ucas_present = true;
            record.ucas_bytes = Some(ucas_metadata.len());
        }
    }

    let mut findings = Vec::new();
    let mut notes = Vec::new();
    if !record.ucas_present {
        notes.push(format!(
            "container {label}: paired .ucas not found ({ucas_label})"
        ));
    }
    if record.partition_count.unwrap_or(0) > 1 {
        notes.push(format!(
            "container {label}: declares {} partitions; only the primary .ucas presence was checked",
            record.partition_count.unwrap_or(0)
        ));
    }

    if record.directory_index_bytes > 0 {
        notes.push(format!(
            "container {label}: directory index is {} byte(s); chunk paths and .ucas payloads were not extracted",
            record.directory_index_bytes
        ));
    } else if record.chunk_count > 0 {
        notes.push(format!(
            "container {label}: {} chunk(s) declared; .ucas payloads were not read",
            record.chunk_count
        ));
    }

    let methods = methods_label(&record.compression_methods);
    let status = record.encryption_status.as_deref().unwrap_or("unknown");
    if status == "unencrypted" {
        findings.push(make_finding(
            "NREA-IOSTORE-001",
            Severity::Medium,
            "Unencrypted Unreal IoStore container",
            "container-exposure",
            label,
            format!(
                "IoStore .utoc version {} declares {} chunk(s), {} compression block(s), compression method(s): {methods}; the ContainerFlags Encrypted bit is not set, so paired .ucas chunk data can be read without a decryption key. Chunk contents were not extracted or inspected.",
                record.utoc_version.unwrap_or(0),
                record.chunk_count,
                record.compression_block_count
            ),
            "Enable IoStore container encryption/signing where appropriate, ship only client-safe content, and keep authoritative logic and secrets on a server you control; a key shipped to clients is not secrecy.",
        ));
    } else if status == "encrypted" {
        findings.push(make_finding(
            "NREA-IOSTORE-002",
            Severity::Info,
            "Encrypted Unreal IoStore container",
            "container-encryption",
            label,
            format!(
                "IoStore .utoc version {} declares {} chunk(s), {} compression block(s), compression method(s): {methods}; ContainerFlags Encrypted is set (encryption method: {}). Chunk contents were not decrypted or inspected.",
                record.utoc_version.unwrap_or(0),
                record.chunk_count,
                record.compression_block_count,
                record.encryption_method.as_deref().unwrap_or("none")
            ),
            "Informational: verify the key is not embedded in client binaries or configuration and keep authoritative logic and secrets on a server you control.",
        ));
        notes.push(format!(
            "container {label}: contents were not decrypted or inspected"
        ));
    } else {
        findings.push(make_finding(
            "NREA-IOSTORE-002",
            Severity::Info,
            "Unreal IoStore container encryption status unknown",
            "container-encryption",
            label,
            format!(
                "IoStore .utoc version {} declares {} chunk(s), {} compression block(s), compression method(s): {methods}; the header reports Encrypted={} with encryption method {}, which is inconsistent, so encryption status could not be determined. Chunk contents were not inspected.",
                record.utoc_version.unwrap_or(0),
                record.chunk_count,
                record.compression_block_count,
                record.encrypted,
                record.encryption_method.as_deref().unwrap_or("none")
            ),
            "Inspect the release build pipeline that produced this container and re-export it with consistent IoStore encryption settings; the container contents were not inspected.",
        ));
        notes.push(format!(
            "container {label}: encryption status could not be determined; contents were not inspected"
        ));
    }

    IostoreAudit {
        container: record,
        findings,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "nrea-iostore-test-{}-{}-{}",
                std::process::id(),
                name,
                n
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn write(&self, name: &str, data: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, data).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct TestIostoreOptions {
        version: u8,
        chunk_count: u32,
        compression_methods: Vec<String>,
        method_name_length: u32,
        block_entry_size: u32,
        encrypted: bool,
        compression_method: u8,
        compression_block_size: u32,
        directory_index_size: u32,
        partition_count: u32,
        partition_size: u64,
        compressed: bool,
        indexed: bool,
        extra_flags: u8,
    }

    impl Default for TestIostoreOptions {
        fn default() -> Self {
            TestIostoreOptions {
                version: 8,
                chunk_count: 4,
                compression_methods: vec!["Oodle".to_string()],
                method_name_length: 32,
                block_entry_size: 12,
                encrypted: false,
                compression_method: 0,
                compression_block_size: 65_536,
                directory_index_size: 64,
                partition_count: 1,
                partition_size: 116,
                compressed: true,
                indexed: true,
                extra_flags: 0,
            }
        }
    }

    fn set_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn set_u64(buf: &mut [u8], offset: usize, value: u64) {
        buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn build_iostore(opts: &TestIostoreOptions) -> Vec<u8> {
        let mut header = vec![0u8; IOSTORE_HEADER_SIZE as usize];
        header[0..16].copy_from_slice(IOSTORE_MAGIC);
        header[16] = opts.version;
        set_u32(&mut header, 20, IOSTORE_HEADER_SIZE);
        set_u32(&mut header, 24, opts.chunk_count);
        set_u32(&mut header, 28, opts.chunk_count);
        set_u32(&mut header, 32, opts.block_entry_size);
        set_u32(&mut header, 36, opts.compression_methods.len() as u32);
        set_u32(&mut header, 40, opts.method_name_length);
        set_u32(&mut header, 44, opts.compression_block_size);
        set_u32(&mut header, 48, opts.directory_index_size);
        set_u32(&mut header, 52, opts.partition_count);
        set_u64(&mut header, 56, 0x1122_3344_5566_7788);
        header[64..80].copy_from_slice(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        let mut flags = opts.extra_flags;
        if opts.compressed {
            flags |= 1;
        }
        if opts.encrypted {
            flags |= 2;
        }
        if opts.indexed {
            flags |= 8;
        }
        header[80] = flags;
        header[81] = if opts.version >= 10 {
            opts.compression_method
        } else {
            0
        };
        set_u32(&mut header, 84, 0);
        set_u64(&mut header, 88, opts.partition_size);
        set_u32(&mut header, 96, 0);

        let mut out = header;
        out.extend(vec![0u8; opts.chunk_count as usize * 12]);
        out.extend(vec![0u8; opts.chunk_count as usize * 10]);
        out.extend(vec![0u8; opts.chunk_count as usize * 12]);
        for name in &opts.compression_methods {
            let mut slot = vec![0u8; opts.method_name_length as usize];
            let bytes = name.as_bytes();
            let take = bytes.len().min(slot.len());
            slot[..take].copy_from_slice(&bytes[..take]);
            out.extend(slot);
        }
        out.extend(vec![0u8; opts.directory_index_size as usize]);
        out
    }

    fn fixture_utoc() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.utoc")
    }

    #[test]
    fn fixture_utoc_parses_and_reports_unencrypted_advisory() {
        let path = fixture_utoc();
        let limits = IostoreLimits::default();
        let header = read_iostore_header(&path, &limits).unwrap();
        assert_eq!(header.version, 8);
        assert_eq!(header.header_size, 144);
        assert_eq!(header.container_id, "1122334455667788");
        assert_eq!(
            header.encryption_key_guid,
            "00112233445566778899aabbccddeeff"
        );
        assert_eq!(header.container_flags_raw, 9);
        assert!(header.compressed);
        assert!(!header.encrypted);
        assert!(!header.signed);
        assert!(header.indexed);
        assert!(!header.on_demand);
        assert!(!header.patch);
        assert_eq!(header.encryption_method, "none");
        assert_eq!(header.encryption_status, "unencrypted");
        assert_eq!(header.chunk_count, 4);
        assert_eq!(header.compression_block_count, 4);
        assert_eq!(header.compression_block_size, 65_536);
        assert_eq!(header.compression_methods, vec!["Oodle".to_string()]);
        assert_eq!(header.directory_index_bytes, 64);
        assert_eq!(header.partition_count, 1);
        assert_eq!(header.partition_size, Some(116));

        let audit = scan_iostore_container("Game-Windows.utoc", &path, &limits);
        assert_eq!(audit.container.path, "Game-Windows.utoc");
        assert_eq!(audit.container.bytes, 520);
        assert_eq!(
            audit.container.sha256.as_deref(),
            Some("d61bef2d262a99f04429b71f4c4a555a795f81d65be4f90344be98af15785eff")
        );
        assert_eq!(audit.container.utoc_version, Some(8));
        assert_eq!(audit.container.header_size, Some(144));
        assert_eq!(
            audit.container.container_id.as_deref(),
            Some("1122334455667788")
        );
        assert_eq!(
            audit.container.encryption_key_guid.as_deref(),
            Some("00112233445566778899aabbccddeeff")
        );
        assert_eq!(audit.container.container_flags_raw, Some(9));
        assert!(audit.container.compressed);
        assert!(!audit.container.encrypted);
        assert!(!audit.container.signed);
        assert!(audit.container.indexed);
        assert!(!audit.container.on_demand);
        assert!(!audit.container.patch);
        assert_eq!(audit.container.encryption_method.as_deref(), Some("none"));
        assert_eq!(
            audit.container.encryption_status.as_deref(),
            Some("unencrypted")
        );
        assert_eq!(audit.container.chunk_count, 4);
        assert_eq!(audit.container.compression_block_count, 4);
        assert_eq!(audit.container.compression_block_size, 65_536);
        assert_eq!(
            audit.container.compression_methods,
            vec!["Oodle".to_string()]
        );
        assert_eq!(audit.container.directory_index_bytes, 64);
        assert_eq!(audit.container.partition_count, Some(1));
        assert_eq!(audit.container.partition_size, Some(116));
        assert_eq!(
            audit.container.ucas_path.as_deref(),
            Some("Game-Windows.ucas")
        );
        assert!(audit.container.ucas_present);
        assert_eq!(audit.container.ucas_bytes, Some(116));
        assert_eq!(audit.container.error, None);
        assert!(
            audit.notes.iter().any(|n| n.contains("directory index")
                && n.contains(".ucas payloads were not extracted")),
            "{:?}",
            audit.notes
        );

        assert_eq!(audit.findings.len(), 1);
        let finding = &audit.findings[0];
        assert_eq!(finding.id, "NREA-IOSTORE-001:Game-Windows.utoc");
        assert_eq!(finding.rule_id, "NREA-IOSTORE-001");
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(finding.title, "Unencrypted Unreal IoStore container");
        assert_eq!(finding.category, "container-exposure");
        assert_eq!(finding.path, "Game-Windows.utoc");
        assert_eq!(finding.origin, IOSTORE_ORIGIN);
        assert!(finding.evidence.contains("not set"));
        assert!(finding
            .evidence
            .contains("Chunk contents were not extracted or inspected."));
        assert_eq!(
            finding.remediation,
            "Enable IoStore container encryption/signing where appropriate, ship only client-safe content, and keep authoritative logic and secrets on a server you control; a key shipped to clients is not secrecy."
        );
    }

    #[test]
    fn supports_container_versions_1_through_11() {
        let dir = TempDir::new("versions");
        let limits = IostoreLimits::default();
        for version in 1..=11u8 {
            let opts = TestIostoreOptions {
                version,
                partition_count: if version < 3 { 0 } else { 1 },
                ..Default::default()
            };
            let bytes = build_iostore(&opts);
            let path = dir.write(&format!("v{version}.utoc"), &bytes);
            let header = read_iostore_header(&path, &limits).unwrap();
            assert_eq!(header.version, version);
            assert_eq!(header.chunk_count, 4);
            assert_eq!(header.compression_methods, vec!["Oodle".to_string()]);
            assert_eq!(header.encryption_method, "none");
            assert_eq!(header.encryption_status, "unencrypted");
            assert_eq!(header.partition_count, 1);
            if version < 3 {
                assert_eq!(header.partition_size, None);
            } else {
                assert_eq!(header.partition_size, Some(116));
            }
        }
    }

    #[test]
    fn encrypted_and_unknown_status_are_informational() {
        let dir = TempDir::new("encrypted");
        let limits = IostoreLimits::default();

        let opts = TestIostoreOptions {
            version: 8,
            encrypted: true,
            ..Default::default()
        };
        let path = dir.write("v8-encrypted.utoc", &build_iostore(&opts));
        let header = read_iostore_header(&path, &limits).unwrap();
        assert_eq!(header.encryption_method, "aes");
        assert_eq!(header.encryption_status, "encrypted");
        let audit = scan_iostore_container("v8-encrypted.utoc", &path, &limits);
        assert_eq!(audit.findings.len(), 1);
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-002");
        assert_eq!(audit.findings[0].severity, Severity::Info);
        assert_eq!(
            audit.findings[0].title,
            "Encrypted Unreal IoStore container"
        );
        assert_eq!(audit.findings[0].category, "container-encryption");
        assert!(audit
            .findings
            .iter()
            .all(|f| f.rule_id != "NREA-IOSTORE-001" && f.rule_id != "NREA-IOSTORE-003"));
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("contents were not decrypted or inspected")));

        let opts = TestIostoreOptions {
            version: 10,
            encrypted: true,
            compression_method: 1,
            ..Default::default()
        };
        let path = dir.write("v10-encrypted.utoc", &build_iostore(&opts));
        let header = read_iostore_header(&path, &limits).unwrap();
        assert_eq!(header.encryption_method, "aes");
        assert_eq!(header.encryption_status, "encrypted");
        let audit = scan_iostore_container("v10-encrypted.utoc", &path, &limits);
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-002");
        assert_eq!(audit.findings[0].severity, Severity::Info);
        assert_eq!(
            audit.findings[0].title,
            "Encrypted Unreal IoStore container"
        );

        let opts = TestIostoreOptions {
            version: 10,
            encrypted: true,
            compression_method: 0,
            ..Default::default()
        };
        let path = dir.write("v10-flag-mismatch.utoc", &build_iostore(&opts));
        let header = read_iostore_header(&path, &limits).unwrap();
        assert_eq!(header.encryption_method, "none");
        assert_eq!(header.encryption_status, "unknown");
        let audit = scan_iostore_container("v10-flag-mismatch.utoc", &path, &limits);
        assert_eq!(audit.findings.len(), 1);
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-002");
        assert_eq!(audit.findings[0].severity, Severity::Info);
        assert_eq!(
            audit.findings[0].title,
            "Unreal IoStore container encryption status unknown"
        );
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("encryption status could not be determined")));

        let opts = TestIostoreOptions {
            version: 10,
            encrypted: false,
            compression_method: 1,
            ..Default::default()
        };
        let path = dir.write("v10-method-mismatch.utoc", &build_iostore(&opts));
        let header = read_iostore_header(&path, &limits).unwrap();
        assert_eq!(header.encryption_method, "aes");
        assert_eq!(header.encryption_status, "unknown");
        let audit = scan_iostore_container("v10-method-mismatch.utoc", &path, &limits);
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-002");
        assert_eq!(
            audit.findings[0].title,
            "Unreal IoStore container encryption status unknown"
        );
    }

    #[test]
    fn malformed_and_unsupported_containers_fail_closed() {
        let dir = TempDir::new("malformed");
        let limits = IostoreLimits::default();
        let valid = build_iostore(&TestIostoreOptions::default());

        let mut cases: Vec<(String, Vec<u8>, String)> = Vec::new();
        cases.push((
            "short-header".to_string(),
            valid[..100].to_vec(),
            "file is too small to be an Unreal IoStore .utoc header".to_string(),
        ));
        cases.push((
            "garbage".to_string(),
            vec![0x41; 200],
            "Unreal IoStore .utoc magic not found".to_string(),
        ));
        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 0xff;
        cases.push((
            "bad-magic".to_string(),
            bad_magic,
            "Unreal IoStore .utoc magic not found".to_string(),
        ));
        let mut version0 = valid.clone();
        version0[16] = 0;
        cases.push((
            "version-0".to_string(),
            version0,
            "unsupported Unreal IoStore .utoc version 0".to_string(),
        ));
        let mut version12 = valid.clone();
        version12[16] = 12;
        cases.push((
            "version-12".to_string(),
            version12,
            "unsupported Unreal IoStore .utoc version 12".to_string(),
        ));
        let mut header_size = valid.clone();
        set_u32(&mut header_size, 20, 143);
        cases.push((
            "header-size".to_string(),
            header_size,
            "unsupported IoStore TOC header size 143 (expected 144)".to_string(),
        ));
        let mut block_entry = valid.clone();
        set_u32(&mut block_entry, 32, 16);
        cases.push((
            "block-entry-size".to_string(),
            block_entry,
            "unsupported IoStore compression block entry size 16 (expected 12)".to_string(),
        ));
        let names_end = 144 + 4 * 12 + 4 * 10 + 4 * 12 + 32;
        cases.push((
            "truncated-names".to_string(),
            valid[..names_end - 1].to_vec(),
            "compression method name table extends beyond container file bounds (truncated)"
                .to_string(),
        ));
        let mut huge_dir = valid.clone();
        set_u32(&mut huge_dir, 48, 999_999);
        cases.push((
            "huge-directory-index".to_string(),
            huge_dir,
            format!(
                "directory index size 999999 exceeds container file size {}",
                valid.len()
            ),
        ));
        let mut truncated_chunks = valid.clone();
        truncated_chunks.truncate(144);
        cases.push((
            "truncated-chunks".to_string(),
            truncated_chunks,
            "chunk ID table extends beyond container file bounds (truncated)".to_string(),
        ));

        let aes_ctr = TestIostoreOptions {
            version: 10,
            encrypted: true,
            compression_method: 2,
            ..Default::default()
        };
        cases.push((
            "aes-ctr".to_string(),
            build_iostore(&aes_ctr),
            "IoStore AES-CTR encryption layout is not supported".to_string(),
        ));
        let unknown_method = TestIostoreOptions {
            version: 10,
            encrypted: true,
            compression_method: 99,
            ..Default::default()
        };
        cases.push((
            "unknown-encryption-method".to_string(),
            build_iostore(&unknown_method),
            "unsupported IoStore encryption method value 99".to_string(),
        ));

        let mut partition_zero = valid.clone();
        partition_zero[16] = 10;
        set_u32(&mut partition_zero, 52, 0);
        cases.push((
            "partition-zero".to_string(),
            partition_zero,
            "header: partition count is zero".to_string(),
        ));
        let mut partition_many = valid.clone();
        partition_many[16] = 10;
        set_u32(&mut partition_many, 52, 100);
        cases.push((
            "partition-too-many".to_string(),
            partition_many,
            "partition count 100 exceeds supported maximum 64".to_string(),
        ));
        let mut partition_size_big = valid.clone();
        set_u64(&mut partition_size_big, 88, MAX_SAFE_INTEGER + 1);
        cases.push((
            "partition-size-unsafe".to_string(),
            partition_size_big,
            "header: partition size exceeds safe integer range".to_string(),
        ));
        let mut method_count = valid.clone();
        set_u32(&mut method_count, 36, 65);
        cases.push((
            "method-count".to_string(),
            method_count,
            "compression method count 65 exceeds supported maximum 64".to_string(),
        ));
        let mut method_length = valid.clone();
        set_u32(&mut method_length, 40, 129);
        cases.push((
            "method-length".to_string(),
            method_length,
            "compression method name length 129 exceeds supported maximum 128".to_string(),
        ));
        let mut method_length_zero = valid.clone();
        set_u32(&mut method_length_zero, 40, 0);
        cases.push((
            "method-length-zero".to_string(),
            method_length_zero,
            "compression method name length is zero".to_string(),
        ));
        let mut block_size_zero = valid.clone();
        set_u32(&mut block_size_zero, 44, 0);
        cases.push((
            "block-size-zero".to_string(),
            block_size_zero,
            "invalid IoStore compression block size 0".to_string(),
        ));
        let mut block_size_big = valid.clone();
        set_u32(&mut block_size_big, 44, 64 * 1024 * 1024 + 1);
        cases.push((
            "block-size-big".to_string(),
            block_size_big,
            format!(
                "invalid IoStore compression block size {}",
                64 * 1024 * 1024 + 1
            ),
        ));
        let mut seeds = valid.clone();
        set_u32(&mut seeds, 84, 800_001);
        cases.push((
            "perfect-hash-seeds".to_string(),
            seeds,
            "perfect hash seed count exceeds supported maximum".to_string(),
        ));
        let mut overflow = valid.clone();
        set_u32(&mut overflow, 96, 800_001);
        cases.push((
            "perfect-hash-overflow".to_string(),
            overflow,
            "perfect hash overflow count exceeds supported maximum".to_string(),
        ));

        for (name, bytes, expected) in cases {
            let file_name = format!("{name}.utoc");
            let label = format!("Content/Paks/{file_name}");
            let path = dir.write(&file_name, &bytes);
            let audit = scan_iostore_container(&label, &path, &limits);
            let error = audit
                .container
                .error
                .as_deref()
                .unwrap_or_else(|| panic!("{name}: expected container.error"));
            assert_eq!(error, expected, "{name}");
            assert_eq!(audit.container.encryption_status, None, "{name}");
            assert_eq!(audit.container.chunk_count, 0, "{name}");
            assert_eq!(audit.findings.len(), 1, "{name}");
            let finding = &audit.findings[0];
            assert_eq!(finding.rule_id, "NREA-IOSTORE-003", "{name}");
            assert_eq!(finding.severity, Severity::High, "{name}");
            assert_eq!(
                finding.title, "Unreal IoStore container could not be audited",
                "{name}"
            );
            assert_eq!(finding.category, "audit-coverage", "{name}");
            assert_eq!(finding.path, label, "{name}");
            assert_eq!(
                finding.evidence,
                format!("Container metadata was not audited: {expected}."),
                "{name}"
            );
            assert_eq!(
                finding.remediation,
                "Re-run the audit on an intact .utoc built for a supported IoStore version, or inspect the release build pipeline that produced this container.",
                "{name}"
            );
            assert!(
                audit
                    .notes
                    .iter()
                    .any(|n| n.contains("container could not be audited")),
                "{name}"
            );
            assert!(audit
                .findings
                .iter()
                .all(|f| f.rule_id != "NREA-IOSTORE-001" && f.rule_id != "NREA-IOSTORE-002"));
        }
    }

    #[test]
    fn limits_and_bounds_fail_closed() {
        let dir = TempDir::new("limits");
        let bytes = build_iostore(&TestIostoreOptions::default());
        let path = dir.write("Game.utoc", &bytes);
        let label = "Content/Paks/Game.utoc";

        let limits = IostoreLimits {
            max_iostore_bytes: 100,
            ..IostoreLimits::default()
        };
        let audit = scan_iostore_container(label, &path, &limits);
        assert_eq!(
            audit.container.error.as_deref(),
            Some("container exceeds maxIostoreBytes limit")
        );
        assert_eq!(audit.container.sha256, None);
        assert_eq!(audit.container.utoc_version, None);
        assert_eq!(audit.findings.len(), 1);
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-003");
        assert_eq!(audit.findings[0].severity, Severity::High);
        assert!(audit.findings[0]
            .evidence
            .contains("exceeds maxIostoreBytes 100; it was not hashed or inspected."));
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("container skipped") && n.contains("maxIostoreBytes 100")));

        let limits = IostoreLimits {
            max_iostore_read_bytes: 100,
            ..IostoreLimits::default()
        };
        let audit = scan_iostore_container(label, &path, &limits);
        assert_eq!(
            audit.container.error.as_deref(),
            Some("IoStore header size 144 exceeds maxIostoreReadBytes 100")
        );
        assert!(audit.container.sha256.is_some());
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-003");

        let limits = IostoreLimits {
            max_chunks: 2,
            ..IostoreLimits::default()
        };
        let audit = scan_iostore_container(label, &path, &limits);
        assert_eq!(
            audit.container.error.as_deref(),
            Some("chunk count 4 exceeds maxChunks 2")
        );
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-003");

        let limits = IostoreLimits {
            max_compression_blocks: 2,
            ..IostoreLimits::default()
        };
        let audit = scan_iostore_container(label, &path, &limits);
        assert_eq!(
            audit.container.error.as_deref(),
            Some("compression block count 4 exceeds maxCompressionBlocks 2")
        );
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-003");

        let wide = TestIostoreOptions {
            compression_methods: vec![
                "Oodle".to_string(),
                "Zlib".to_string(),
                "LZ4".to_string(),
                "Zstd".to_string(),
            ],
            method_name_length: 128,
            ..Default::default()
        };
        let wide_path = dir.write("wide.utoc", &build_iostore(&wide));
        let limits = IostoreLimits {
            max_iostore_read_bytes: 256,
            ..IostoreLimits::default()
        };
        let audit = scan_iostore_container("wide.utoc", &wide_path, &limits);
        assert_eq!(
            audit.container.error.as_deref(),
            Some("compression method name table size 512 exceeds maxIostoreReadBytes 256")
        );
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-003");

        let invalid = IostoreLimits {
            max_chunks: 0,
            ..IostoreLimits::default()
        };
        assert_eq!(
            invalid.validate().unwrap_err(),
            "limit max_chunks must be a positive integer"
        );
        let audit = scan_iostore_container(label, &path, &invalid);
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-003");
        assert_eq!(
            audit.container.error.as_deref(),
            Some("limit max_chunks must be a positive integer")
        );
    }

    #[test]
    fn hostile_method_names_missing_ucas_and_partitions_are_handled() {
        let dir = TempDir::new("hostile");
        let limits = IostoreLimits::default();

        let opts = TestIostoreOptions {
            compression_methods: vec![
                "..\\C:\\evil\u{01}\u{7f}".to_string(),
                " Oodle ".to_string(),
                "Zstd\0trailing".to_string(),
            ],
            ..Default::default()
        };
        let path = dir.write("hostile.utoc", &build_iostore(&opts));
        let header = read_iostore_header(&path, &limits).unwrap();
        assert_eq!(header.compression_methods.len(), 3);
        assert_eq!(header.compression_methods[0], "___C__evil__");
        assert_eq!(header.compression_methods[1], "Oodle");
        assert_eq!(header.compression_methods[2], "Zstd");
        for method in &header.compression_methods {
            assert!(method
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '+' | '-')));
            assert!(!method.contains(".."));
            assert!(!method.contains('\\'));
            assert!(!method.contains(':'));
        }

        let audit = scan_iostore_container("Content/Paks/hostile.utoc", &path, &limits);
        assert!(!audit.container.ucas_present);
        assert_eq!(
            audit.container.ucas_path.as_deref(),
            Some("Content/Paks/hostile.ucas")
        );
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("paired .ucas not found")));
        assert_eq!(audit.findings.len(), 1);
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-001");
        let evidence = &audit.findings[0].evidence;
        assert!(!evidence.chars().any(|c| c.is_control()));
        assert!(evidence.contains("___C__evil__"));
        assert!(!evidence.contains('\\'));

        let opts = TestIostoreOptions {
            version: 10,
            partition_count: 2,
            ..Default::default()
        };
        let path = dir.write("part.utoc", &build_iostore(&opts));
        let header = read_iostore_header(&path, &limits).unwrap();
        assert_eq!(header.partition_count, 2);
        let audit = scan_iostore_container("Content/Paks/part.utoc", &path, &limits);
        assert_eq!(audit.container.partition_count, Some(2));
        assert!(audit
            .notes
            .iter()
            .any(|n| n.contains("declares 2 partitions")
                && n.contains("only the primary .ucas presence was checked")));
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-001");

        let missing = dir.0.join("does-not-exist.utoc");
        let audit = scan_iostore_container("missing.utoc", &missing, &limits);
        assert_eq!(
            audit.container.error.as_deref(),
            Some("container could not be stat'ed")
        );
        assert_eq!(audit.findings[0].rule_id, "NREA-IOSTORE-003");
        assert_eq!(audit.findings[0].severity, Severity::High);
    }

    #[test]
    fn core_scan_reports_iostore_finding_and_capability() {
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/unreal-demo/release/Game");
        let report =
            crate::scan::scan_directory(&root, &nrea_core::policy::Policy::default()).unwrap();
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "NREA-IOSTORE-001"
                    && f.path == "Content/Paks/Game-Windows.utoc")
        );
        assert!(report.capabilities.iter().any(|c| {
            c.id == "unreal-iostore-auditing"
                && c.status == "experimental"
                && c.detail.contains("Audited 1 Unreal IoStore container(s)")
        }));
        assert!(report
            .limitations
            .iter()
            .any(|l| l.contains("never reads, extracts or decrypts .ucas")));
    }

    #[test]
    fn non_iostore_utoc_is_not_audited_by_core_scan() {
        let dir = TempDir::new("generic-utoc");
        dir.write("resources.utoc", b"generic container without iostore magic");
        assert!(!has_iostore_magic(&dir.0.join("resources.utoc")));
        let report =
            crate::scan::scan_directory(&dir.0, &nrea_core::policy::Policy::default()).unwrap();
        assert!(!report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("NREA-IOSTORE-")));
        assert!(!report.completeness.complete);
        assert!(report
            .completeness
            .skipped
            .iter()
            .any(|s| s.path == "resources.utoc"));
    }

    #[test]
    fn core_scan_enforces_iostore_container_limit() {
        let dir = TempDir::new("iostore-limit");
        let data = std::fs::read(fixture_utoc()).unwrap();
        for index in 0..17 {
            dir.write(&format!("container-{index:02}.utoc"), &data);
        }
        let report =
            crate::scan::scan_directory(&dir.0, &nrea_core::policy::Policy::default()).unwrap();
        assert!(!report.completeness.complete);
        assert!(report
            .limitations
            .iter()
            .any(|l| l.contains("More than 16 Unreal IoStore")));
        assert!(report.capabilities.iter().any(|c| {
            c.id == "unreal-iostore-auditing"
                && c.detail.contains("Audited 16 Unreal IoStore container(s)")
        }));
    }
}
