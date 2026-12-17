//! Built-in Unreal Engine `.pak` index auditing (path/metadata subset).
//!
//! This module parses bounded Unreal pak footers and directory indexes
//! (pak versions 8/9/10/11) read-only and emits the path-based `NREA-PAK-*`
//! findings used by the standalone Node adapter. It never extracts, decrypts,
//! executes or rewrites archive contents; content-extraction findings
//! (`NREA-PAK-008`/`NREA-PAK-010`) remain in the Node adapter for now.

use nrea_core::model::{Finding, Severity};
use sha1::{Digest, Sha1};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub const PAK_MAGIC: u32 = 0x5a6f12e1;
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_INDEX_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 50_000;
pub const MAX_PATH_LENGTH: usize = 512;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Debug, Default)]
pub struct PakAudit {
    pub entries: usize,
    pub findings: Vec<Finding>,
    pub truncated: bool,
    pub incomplete: bool,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FooterLayout {
    V8A,
    V8B,
    V9,
}

#[derive(Debug)]
struct Footer {
    layout: FooterLayout,
    footer_start: u64,
    encrypted: bool,
    version: u32,
    index_offset: u64,
    index_size: u64,
    hash: [u8; 20],
    frozen: bool,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    uncompressed: u64,
    deleted: bool,
}

#[derive(Debug)]
struct RawEntry {
    raw_name: String,
    entry: Entry,
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
    label: &'static str,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8], label: &'static str) -> Self {
        Cursor { buf, pos: 0, label }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn ensure(&self, n: usize) -> Result<(), String> {
        if self
            .pos
            .checked_add(n)
            .is_none_or(|end| end > self.buf.len())
        {
            return Err(format!("{}: unexpected end of data", self.label));
        }
        Ok(())
    }

    fn u8(&mut self) -> Result<u8, String> {
        self.ensure(1)?;
        let value = self.buf[self.pos];
        self.pos += 1;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, String> {
        self.ensure(4)?;
        let value = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(value)
    }

    fn i32(&mut self) -> Result<i32, String> {
        self.ensure(4)?;
        let value = i32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(value)
    }

    fn u64(&mut self) -> Result<u64, String> {
        self.ensure(8)?;
        let value = u64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        if value > MAX_SAFE_INTEGER {
            return Err(format!(
                "{}: 64-bit value exceeds safe integer range",
                self.label
            ));
        }
        Ok(value)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        self.ensure(n)?;
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn skip(&mut self, n: usize) -> Result<(), String> {
        self.bytes(n).map(|_| ())
    }

    fn fstring(&mut self, max_length: usize) -> Result<String, String> {
        let len = self.i32()?;
        if len == 0 {
            return Ok(String::new());
        }
        if len > 0 {
            let len = len as usize;
            if len > max_length + 1 {
                return Err(format!(
                    "index string length {len} exceeds maxPathLength {max_length}"
                ));
            }
            let raw = self.bytes(len)?;
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            return Ok(String::from_utf8_lossy(&raw[..end]).into_owned());
        }
        let units =
            len.checked_neg()
                .ok_or_else(|| "index string length overflow".to_string())? as usize;
        if units > max_length + 1 {
            return Err(format!(
                "index string length {units} exceeds maxPathLength {max_length}"
            ));
        }
        let raw = self.bytes(
            units
                .checked_mul(2)
                .ok_or_else(|| "string length overflow".to_string())?,
        )?;
        let mut chars = Vec::with_capacity(units);
        for pair in raw.as_chunks::<2>().0 {
            chars.push(u16::from_le_bytes(*pair));
        }
        let text = String::from_utf16_lossy(&chars);
        Ok(text.split('\0').next().unwrap_or("").to_string())
    }
}

pub fn is_unreal_pak(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".pak")
}

/// Returns true only when the file has a recognized Unreal pak footer magic.
/// Generic `.pak` files from other engines/formats are treated as opaque binaries.
pub fn has_unreal_pak_magic(abs: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(abs) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    let Ok(mut file) = File::open(abs) else {
        return false;
    };
    let file_size = metadata.len();
    for size in [221u64, 222, 189] {
        if let Some(buf) = read_tail(&mut file, file_size, size) {
            if buf.len() >= 21 && u32::from_le_bytes(buf[17..21].try_into().unwrap()) == PAK_MAGIC {
                return true;
            }
        }
    }
    if let Some(buf) = read_tail(&mut file, file_size, 44) {
        if buf.len() >= 4 && u32::from_le_bytes(buf[0..4].try_into().unwrap()) == PAK_MAGIC {
            return true;
        }
    }
    false
}

pub fn normalize_entry(raw: &str) -> String {
    let value = raw.replace('\\', "/");
    let value = if value.len() >= 2
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value.as_bytes()[1] == b':'
    {
        &value[2..]
    } else {
        value.as_str()
    };
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    let segments: Vec<String> = cleaned
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .map(|seg| seg.replace(':', "_"))
        .collect();
    if segments.is_empty() {
        "unknown".to_string()
    } else {
        segments.join("/")
    }
}

fn basename_of(entry: &str) -> String {
    entry
        .rsplit('/')
        .next()
        .unwrap_or(entry)
        .to_ascii_lowercase()
}

fn debug_symbol_severity(entry: &str) -> Option<Severity> {
    let lower = entry.to_ascii_lowercase();
    if lower.ends_with(".pdb") {
        Some(Severity::High)
    } else if lower.ends_with(".debug") || lower.ends_with(".dbg") || lower.ends_with(".sym") {
        Some(Severity::Medium)
    } else {
        None
    }
}

fn is_map_file(entry: &str) -> bool {
    entry.to_ascii_lowercase().ends_with(".map")
}

fn is_shipped_source(entry: &str) -> bool {
    let lower = entry.to_ascii_lowercase();
    [
        ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hh", ".hxx", ".inl", ".ipp",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn is_build_artifact(entry: &str) -> bool {
    let lower = entry.to_ascii_lowercase();
    [".lib", ".exp", ".obj", ".ilk", ".iobj", ".ipdb", ".pch"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn staging_dir_severity(entry: &str) -> Option<Severity> {
    let segments: Vec<String> = entry
        .to_ascii_lowercase()
        .split('/')
        .map(str::to_string)
        .collect();
    if segments
        .iter()
        .any(|seg| matches!(seg.as_str(), "intermediate" | "saved" | "deriveddatacache"))
    {
        return Some(Severity::High);
    }
    if segments.iter().any(|seg| seg == "build") {
        return Some(Severity::Medium);
    }
    None
}

#[derive(Clone, Copy)]
enum DevConfigKind {
    Env,
    EditorConfig,
    DevConfig,
    ProjectDescriptor,
}

fn dev_config_info(entry: &str) -> Option<(Severity, DevConfigKind)> {
    let lower = entry.to_ascii_lowercase();
    let base = basename_of(&lower);
    if base == ".env" || base.ends_with(".env") || base.starts_with(".env.") {
        return Some((Severity::High, DevConfigKind::Env));
    }
    let in_config_dir = lower.starts_with("config/") || lower.contains("/config/");
    if in_config_dir && base.ends_with(".ini") {
        if base.starts_with("defaulteditor") && base.ends_with(".ini") {
            return Some((Severity::Medium, DevConfigKind::EditorConfig));
        }
        if base.contains("dev") && !base.contains("device") {
            return Some((Severity::Medium, DevConfigKind::DevConfig));
        }
    }
    if base.ends_with(".uproject") {
        return Some((Severity::Medium, DevConfigKind::ProjectDescriptor));
    }
    None
}

fn is_internal_doc(entry: &str) -> bool {
    let lower = entry.to_ascii_lowercase();
    let base = basename_of(&lower);
    if base == "dev-notes.md"
        || base == "design-notes.md"
        || base.ends_with("-internal.md")
        || base.ends_with(".internal.md")
    {
        return true;
    }
    lower.starts_with("internal/") || lower.contains("/internal/")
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
        origin: "builtin-scanner".to_string(),
        evidence,
        remediation: remediation.to_string(),
    }
}

fn add_path_findings(finding_path: &str, entry: &str, size: u64, findings: &mut Vec<Finding>) {
    if let Some(severity) = debug_symbol_severity(entry) {
        findings.push(make_finding(
            "NREA-PAK-001",
            severity,
            "Debug symbol file shipped",
            "debug-symbol-exposure",
            finding_path,
            format!("Entry matches debug-symbol policy ({size}-byte file). Debug symbols make reverse engineering and crash analysis easier."),
            "Do not ship .pdb/.debug/.sym symbol files in the release tree or inside .pak archives. Archive symbols privately for crash symbolication.",
        ));
    }
    if is_map_file(entry) {
        findings.push(make_finding(
            "NREA-PAK-002",
            Severity::Medium,
            "Linker or source map file shipped",
            "debug-symbol-exposure",
            finding_path,
            format!("Entry matches .map policy ({size}-byte file); linker/source maps can expose internal symbol and source structure."),
            "Do not ship .map files in the release tree or inside .pak archives; keep them private for debugging.",
        ));
    }
    if is_shipped_source(entry) {
        findings.push(make_finding(
            "NREA-PAK-003",
            Severity::High,
            "C/C++ source or header file shipped",
            "source-exposure",
            finding_path,
            format!("Entry matches shipped C/C++ source policy ({size}-byte file)."),
            "Remove C/C++ sources and headers before packaging or packing into .pak; ship compiled binaries only.",
        ));
    }
    if is_build_artifact(entry) {
        findings.push(make_finding(
            "NREA-PAK-004",
            Severity::High,
            "Build or import/export library artifact shipped",
            "build-artifact-exposure",
            finding_path,
            format!("Entry matches build-artifact policy ({size}-byte file). Import libraries, object files and PCH data reveal build layout and symbols."),
            "Remove .lib/.exp/.obj/.pch and other build artifacts from the release tree and from .pak archives.",
        ));
    }
    if let Some(severity) = staging_dir_severity(entry) {
        let evidence = if severity == Severity::High {
            format!("Path includes an Unreal staging/development directory (Intermediate, Saved, or DerivedDataCache) ({size}-byte file).")
        } else {
            format!("Path includes a Build/ staging directory ({size}-byte file).")
        };
        findings.push(make_finding(
            "NREA-PAK-005",
            severity,
            "Unreal staging or build directory shipped",
            "staging-exposure",
            finding_path,
            evidence,
            "Package with UnrealPak/Project Launcher from a clean staging directory; exclude Intermediate, Saved, DerivedDataCache and Build artifacts from the release.",
        ));
    }
    if let Some((severity, kind)) = dev_config_info(entry) {
        let (title, kind_label) = match kind {
            DevConfigKind::Env => (
                "Environment/configuration file (.env) shipped",
                ".env policy",
            ),
            DevConfigKind::EditorConfig => (
                "Unreal editor configuration (DefaultEditor*.ini) shipped",
                "Config/DefaultEditor*.ini policy",
            ),
            DevConfigKind::DevConfig => (
                "Unreal development configuration (*Dev*.ini) shipped",
                "Config/*Dev*.ini policy",
            ),
            DevConfigKind::ProjectDescriptor => (
                "Unreal project descriptor (.uproject) shipped",
                ".uproject policy",
            ),
        };
        findings.push(make_finding(
            "NREA-PAK-006",
            severity,
            title,
            "config-exposure",
            finding_path,
            format!("Entry matches {kind_label} ({size}-byte file). Development configuration and project descriptors can leak internal endpoints, flags, or structure."),
            "Remove .env, editor/dev configs and .uproject files from the shipped release and .pak; ship only production runtime configuration with no secrets.",
        ));
    }
    if is_internal_doc(entry) {
        findings.push(make_finding(
            "NREA-PAK-007",
            Severity::Medium,
            "Internal developer notes shipped",
            "documentation-exposure",
            finding_path,
            format!("Internal developer notes present ({size}-byte file); design notes reveal business rules to human and AI analysts."),
            "Keep internal notes in the private repository and exclude them from the release and .pak archives.",
        ));
    }
}

fn parse_footer(buf: &[u8], footer_start: u64, layout: FooterLayout) -> Option<Footer> {
    let mut c = Cursor::new(buf, "footer");
    c.skip(16).ok()?;
    let encrypted_raw = c.u8().ok()?;
    if encrypted_raw > 1 {
        return None;
    }
    let magic = c.u32().ok()?;
    if magic != PAK_MAGIC {
        return None;
    }
    let version = c.u32().ok()?;
    let index_offset = c.u64().ok()?;
    let index_size = c.u64().ok()?;
    let hash: [u8; 20] = c.bytes(20).ok()?.try_into().ok()?;
    let frozen = if layout == FooterLayout::V9 {
        c.u8().ok()? != 0
    } else {
        false
    };
    let names_count = if layout == FooterLayout::V8A { 4 } else { 5 };
    for _ in 0..names_count {
        c.skip(32).ok()?;
    }
    Some(Footer {
        layout,
        footer_start,
        encrypted: encrypted_raw == 1,
        version,
        index_offset,
        index_size,
        hash,
        frozen,
    })
}

fn read_tail(file: &mut File, file_size: u64, size: u64) -> Option<Vec<u8>> {
    if file_size < size {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    file.seek(SeekFrom::Start(file_size - size)).ok()?;
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn read_footer(file: &mut File, file_size: u64) -> Result<Footer, String> {
    if let Some(buf) = read_tail(file, file_size, 221) {
        if let Some(footer) = parse_footer(&buf, file_size - 221, FooterLayout::V8B) {
            if matches!(footer.version, 8 | 10 | 11) {
                return Ok(footer);
            }
        }
    }
    if let Some(buf) = read_tail(file, file_size, 222) {
        if let Some(footer) = parse_footer(&buf, file_size - 222, FooterLayout::V9) {
            if footer.version == 9 {
                return Ok(footer);
            }
        }
    }
    if let Some(buf) = read_tail(file, file_size, 189) {
        if let Some(footer) = parse_footer(&buf, file_size - 189, FooterLayout::V8A) {
            if footer.version == 8 {
                return Ok(footer);
            }
        }
    }
    for (size, layout) in [
        (221, FooterLayout::V8B),
        (222, FooterLayout::V9),
        (189, FooterLayout::V8A),
    ] {
        if let Some(buf) = read_tail(file, file_size, size) {
            if let Some(candidate) = parse_footer(&buf, file_size - size, layout) {
                return Err(format!(
                    "unsupported Unreal pak version {}",
                    candidate.version
                ));
            }
        }
    }
    if file_size >= 44 {
        if let Some(buf) = read_tail(file, file_size, 44) {
            if u32::from_le_bytes(buf[0..4].try_into().unwrap()) == PAK_MAGIC {
                let version = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                return Err(format!(
                    "unsupported Unreal pak version {version} (legacy footer)"
                ));
            }
        }
    }
    if file_size < 44 {
        return Err("file is too small to be an Unreal pak archive".to_string());
    }
    Err("Unreal pak magic not found in supported footer layouts".to_string())
}

fn read_entry(c: &mut Cursor<'_>, layout: FooterLayout) -> Result<Entry, String> {
    let _offset = c.u64()?;
    let _compressed = c.u64()?;
    let uncompressed = c.u64()?;
    let compression_index = if layout == FooterLayout::V8A {
        u32::from(c.u8()?)
    } else {
        c.u32()?
    };
    c.skip(20)?;
    if compression_index != 0 {
        let blocks_count = c.u32()? as usize;
        if blocks_count > c.remaining() / 16 {
            return Err("index: compression block count exceeds remaining index data".to_string());
        }
        c.skip(blocks_count * 16)?;
    }
    let flags = c.u8()?;
    let _compression_block_size = c.u32()?;
    Ok(Entry {
        uncompressed,
        deleted: ((flags >> 1) & 1) != 0,
    })
}

fn read_encoded_entry(c: &mut Cursor<'_>) -> Result<Entry, String> {
    let bits = c.u32()?;
    let compression = (bits >> 23) & 0x3f;
    let encrypted = (bits & (1 << 22)) != 0;
    let block_count = (bits >> 6) & 0xffff;
    let block_size = bits & 0x3f;
    if block_size == 0x3f {
        let _ = c.u32()?;
    }
    let var_int = |c: &mut Cursor<'_>, bit: u32| -> Result<u64, String> {
        if (bits & (1 << bit)) != 0 {
            Ok(u64::from(c.u32()?))
        } else {
            c.u64()
        }
    };
    let _offset = var_int(c, 31)?;
    let uncompressed = var_int(c, 30)?;
    if compression != 0 {
        let _compressed = var_int(c, 29)?;
    }
    if compression != 0 && block_count > 0 && !(block_count == 1 && !encrypted) {
        if block_count as usize > c.remaining() / 4 {
            return Err(
                "encoded index: compression block count exceeds remaining data".to_string(),
            );
        }
        c.skip(block_count as usize * 4)?;
    }
    Ok(Entry {
        uncompressed,
        deleted: false,
    })
}

fn sha1_matches(data: &[u8], expected: &[u8; 20]) -> bool {
    let mut hasher = Sha1::new();
    hasher.update(data);
    let actual: [u8; 20] = hasher.finalize().into();
    actual == *expected
}

fn read_exact_at(file: &mut File, offset: u64, length: u64) -> Result<Vec<u8>, String> {
    if length > MAX_INDEX_BYTES {
        return Err(format!(
            "index size {length} exceeds maxIndexBytes {MAX_INDEX_BYTES}"
        ));
    }
    let mut buf = vec![0u8; length as usize];
    file.seek(SeekFrom::Start(offset))
        .map_err(|_| "cannot seek archive".to_string())?;
    file.read_exact(&mut buf)
        .map_err(|_| "unexpected end of archive".to_string())?;
    Ok(buf)
}

fn parse_pak_index(file: &mut File, footer: &Footer) -> Result<(Vec<RawEntry>, bool), String> {
    if footer.index_size == 0 {
        return Err("index size is zero".to_string());
    }
    if footer.index_size > MAX_INDEX_BYTES {
        return Err(format!(
            "index size {} exceeds maxIndexBytes {MAX_INDEX_BYTES}",
            footer.index_size
        ));
    }
    if footer.index_offset > footer.footer_start
        || footer.index_size > footer.footer_start
        || footer.index_offset > footer.footer_start - footer.index_size
    {
        return Err("index range is outside archive bounds".to_string());
    }
    let index_buf = read_exact_at(file, footer.index_offset, footer.index_size)?;
    if !sha1_matches(&index_buf, &footer.hash) {
        return Err("index SHA-1 hash mismatch".to_string());
    }
    let mut c = Cursor::new(&index_buf, "index");
    let _mount_point = c.fstring(MAX_PATH_LENGTH)?;
    if footer.version >= 10 {
        let declared_count = c.u32()? as usize;
        c.skip(8)?;
        let has_phi = c.u32()?;
        if has_phi != 0 {
            let phi_offset = c.u64()?;
            let phi_size = c.u64()?;
            let phi_hash: [u8; 20] = c.bytes(20)?.try_into().unwrap();
            if phi_size == 0 || phi_size > MAX_INDEX_BYTES {
                return Err(format!(
                    "path hash index size exceeds maxIndexBytes {MAX_INDEX_BYTES}"
                ));
            }
            if phi_offset > footer.footer_start
                || phi_size > footer.footer_start
                || phi_offset > footer.footer_start - phi_size
            {
                return Err("path hash index range is outside archive bounds".to_string());
            }
            let phi_buf = read_exact_at(file, phi_offset, phi_size)?;
            if !sha1_matches(&phi_buf, &phi_hash) {
                return Err("path hash index SHA-1 hash mismatch".to_string());
            }
        }
        let has_fdi = c.u32()?;
        let fdi = if has_fdi != 0 {
            let offset = c.u64()?;
            let size = c.u64()?;
            let hash: [u8; 20] = c.bytes(20)?.try_into().unwrap();
            Some((offset, size, hash))
        } else {
            None
        };
        let encoded_size = c.u32()? as usize;
        if encoded_size as u64 > MAX_INDEX_BYTES {
            return Err(format!(
                "encoded entry index size {encoded_size} exceeds maxIndexBytes {MAX_INDEX_BYTES}"
            ));
        }
        let encoded_buf = c.bytes(encoded_size)?.to_vec();
        let non_encoded_count = c.u32()? as usize;
        if non_encoded_count > c.remaining() / 49 {
            return Err("index: non-encoded entry count exceeds remaining index data".to_string());
        }
        let mut non_encoded = Vec::with_capacity(non_encoded_count);
        for _ in 0..non_encoded_count {
            non_encoded.push(read_entry(&mut c, footer.layout)?);
        }
        let Some((fdi_offset, fdi_size, fdi_hash)) = fdi else {
            return Err("pak has no full directory index; entries cannot be listed".to_string());
        };
        if fdi_size == 0 || fdi_size > MAX_INDEX_BYTES {
            return Err(format!(
                "full directory index size exceeds maxIndexBytes {MAX_INDEX_BYTES}"
            ));
        }
        if fdi_offset > footer.footer_start
            || fdi_size > footer.footer_start
            || fdi_offset > footer.footer_start - fdi_size
        {
            return Err("full directory index range is outside archive bounds".to_string());
        }
        let fdi_buf = read_exact_at(file, fdi_offset, fdi_size)?;
        if !sha1_matches(&fdi_buf, &fdi_hash) {
            return Err("full directory index SHA-1 hash mismatch".to_string());
        }
        let mut fc = Cursor::new(&fdi_buf, "directory index");
        let dir_count = fc.u32()? as usize;
        if dir_count > fdi_buf.len() / 8 {
            return Err("directory index: directory count exceeds index data".to_string());
        }
        let mut entries: Vec<RawEntry> = Vec::new();
        let mut total_files: usize = 0;
        let mut deleted_sentinels: usize = 0;
        for _ in 0..dir_count {
            let dir_name = fc.fstring(MAX_PATH_LENGTH)?;
            let file_count = fc.u32()? as usize;
            if file_count > fdi_buf.len() / 8 {
                return Err("directory index: file count exceeds index data".to_string());
            }
            for _ in 0..file_count {
                let file_name = fc.fstring(MAX_PATH_LENGTH)?;
                let encoded_offset = fc.i32()?;
                if encoded_offset == i32::MIN {
                    deleted_sentinels += 1;
                    continue;
                }
                total_files += 1;
                if entries.len() >= MAX_ENTRIES {
                    continue;
                }
                let entry = if encoded_offset >= 0 {
                    let offset = encoded_offset as usize;
                    if offset >= encoded_buf.len() {
                        return Err("encoded entry offset is outside encoded index".to_string());
                    }
                    let mut ec = Cursor::new(&encoded_buf, "encoded index");
                    ec.pos = offset;
                    read_encoded_entry(&mut ec)?
                } else {
                    let idx = (-i64::from(encoded_offset) - 1) as usize;
                    if idx >= non_encoded.len() {
                        return Err("non-encoded entry reference is out of range".to_string());
                    }
                    non_encoded[idx]
                };
                let name = format!("{}{}", dir_name.trim_start_matches('/'), file_name);
                entries.push(RawEntry {
                    raw_name: name,
                    entry,
                });
            }
        }
        let parsed_total = total_files + deleted_sentinels;
        if declared_count != parsed_total {
            return Err("directory index entry count mismatch".to_string());
        }
        let truncated = total_files > entries.len();
        return Ok((entries, truncated));
    }
    let declared_count = c.u32()? as usize;
    let to_read = declared_count.min(MAX_ENTRIES);
    let mut entries = Vec::with_capacity(to_read);
    for _ in 0..to_read {
        let raw_name = c.fstring(MAX_PATH_LENGTH)?;
        let entry = read_entry(&mut c, footer.layout)?;
        entries.push(RawEntry { raw_name, entry });
    }
    Ok((entries, declared_count > to_read))
}

pub fn scan_pak_file(rel: &str, abs: &Path) -> PakAudit {
    let mut audit = PakAudit::default();
    let fail = |audit: &mut PakAudit, message: String| {
        audit.incomplete = true;
        audit
            .notes
            .push(format!("archive could not be audited: {rel} ({message})"));
        audit.findings.push(make_finding(
            "NREA-PAK-009",
            Severity::High,
            "Unreal pak archive could not be audited",
            "audit-coverage",
            rel,
            format!("Archive was not audited: {message}."),
            "Re-run the audit on an intact, unencrypted .pak built for a supported pak version, or inspect the release build pipeline that produced this archive.",
        ));
    };
    let metadata = match std::fs::metadata(abs) {
        Ok(metadata) => metadata,
        Err(_) => {
            fail(&mut audit, "archive could not be stat'ed".to_string());
            return audit;
        }
    };
    if !metadata.is_file() {
        fail(&mut audit, "archive is not a regular file".to_string());
        return audit;
    }
    let file_size = metadata.len();
    if file_size > MAX_ARCHIVE_BYTES {
        fail(
            &mut audit,
            format!("archive exceeds maxArchiveBytes limit ({MAX_ARCHIVE_BYTES})"),
        );
        return audit;
    }
    let mut file = match File::open(abs) {
        Ok(file) => file,
        Err(_) => {
            fail(&mut audit, "archive could not be opened".to_string());
            return audit;
        }
    };
    let footer = match read_footer(&mut file, file_size) {
        Ok(footer) => footer,
        Err(message) => {
            fail(&mut audit, message);
            return audit;
        }
    };
    if footer.version == 9 && footer.frozen {
        fail(
            &mut audit,
            "frozen index (pak version 9) is not supported".to_string(),
        );
        return audit;
    }
    if footer.encrypted {
        fail(
            &mut audit,
            "index is encrypted; entries were not inspected".to_string(),
        );
        return audit;
    }
    let (entries, truncated) = match parse_pak_index(&mut file, &footer) {
        Ok(result) => result,
        Err(message) => {
            fail(&mut audit, message);
            return audit;
        }
    };
    audit.entries = entries.len();
    audit.truncated = truncated;
    for item in entries {
        if item.entry.deleted {
            continue;
        }
        let entry = normalize_entry(&item.raw_name);
        let finding_path = format!("{rel}!{entry}");
        add_path_findings(
            &finding_path,
            &entry,
            item.entry.uncompressed,
            &mut audit.findings,
        );
    }
    audit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_pak() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.pak")
    }

    fn push_fstring(out: &mut Vec<u8>, text: &str) {
        out.extend_from_slice(&(text.len() as i32).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
    }

    fn build_v10_pak(version: u32) -> Vec<u8> {
        let mut fdi = Vec::new();
        fdi.extend_from_slice(&1u32.to_le_bytes());
        push_fstring(&mut fdi, "/Game/");
        fdi.extend_from_slice(&1u32.to_le_bytes());
        push_fstring(&mut fdi, "Content/secret.cpp");
        fdi.extend_from_slice(&0i32.to_le_bytes());
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&0xC000_0000u32.to_le_bytes());
        encoded.extend_from_slice(&0u32.to_le_bytes());
        encoded.extend_from_slice(&123u32.to_le_bytes());
        let fdi_hash: [u8; 20] = Sha1::digest(&fdi).into();
        let mut index = Vec::new();
        push_fstring(&mut index, "/Game/");
        index.extend_from_slice(&1u32.to_le_bytes());
        index.extend_from_slice(&0u64.to_le_bytes());
        index.extend_from_slice(&0u32.to_le_bytes());
        index.extend_from_slice(&1u32.to_le_bytes());
        let fdi_offset = (index.len() + 8 + 8 + 20 + 4 + encoded.len() + 4) as u64;
        index.extend_from_slice(&fdi_offset.to_le_bytes());
        index.extend_from_slice(&(fdi.len() as u64).to_le_bytes());
        index.extend_from_slice(&fdi_hash);
        index.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        index.extend_from_slice(&encoded);
        index.extend_from_slice(&0u32.to_le_bytes());
        let mut footer = vec![0u8; 221];
        footer[16] = 0;
        footer[17..21].copy_from_slice(&PAK_MAGIC.to_le_bytes());
        footer[21..25].copy_from_slice(&version.to_le_bytes());
        footer[25..33].copy_from_slice(&0u64.to_le_bytes());
        footer[33..41].copy_from_slice(&(index.len() as u64).to_le_bytes());
        let index_hash: [u8; 20] = Sha1::digest(&index).into();
        footer[41..61].copy_from_slice(&index_hash);
        let mut file = Vec::new();
        file.extend_from_slice(&index);
        file.extend_from_slice(&fdi);
        file.extend_from_slice(&footer);
        file
    }

    #[test]
    fn fixture_pak_index_emits_path_findings() {
        let audit = scan_pak_file("Game/Content/Paks/Game-Windows.pak", &fixture_pak());
        assert!(!audit.incomplete);
        assert!(!audit.truncated);
        assert_eq!(audit.entries, 8);
        let rules: Vec<&str> = audit.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains(&"NREA-PAK-001"));
        assert!(rules.contains(&"NREA-PAK-003"));
        assert!(rules.contains(&"NREA-PAK-006"));
        assert!(rules.contains(&"NREA-PAK-007"));
        assert_eq!(audit.findings.len(), 5);
        assert!(audit
            .findings
            .iter()
            .all(|f| f.path.starts_with("Game/Content/Paks/Game-Windows.pak!")));
    }

    #[test]
    fn core_scan_reports_pak_findings_and_capability() {
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/unreal-demo/release/Game");
        let report =
            crate::scan::scan_directory(&root, &nrea_core::policy::Policy::default()).unwrap();
        assert!(report.findings.iter().any(|f| f.rule_id == "NREA-PAK-003"
            && f.path.contains("Game-Windows.pak!Source/Game/Pricing.cpp")));
        assert!(report.capabilities.iter().any(|c| {
            c.id == "unreal-pak-auditing"
                && c.status == "experimental"
                && c.detail
                    .contains("Audited 1 Unreal pak archive(s) (8 entries")
        }));
        assert!(report
            .limitations
            .iter()
            .any(|l| l.contains("NREA-PAK-008/010")));
    }

    #[test]
    fn encoded_v10_v11_index_is_parsed() {
        for version in [10u32, 11] {
            let dir = std::env::temp_dir().join(format!(
                "nrea-unreal-v{version}-test-{}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("v10.pak");
            std::fs::write(&path, build_v10_pak(version)).unwrap();
            let audit = scan_pak_file("v10.pak", &path);
            assert!(!audit.incomplete, "version {version}: {:?}", audit.notes);
            assert_eq!(audit.entries, 1);
            assert_eq!(
                audit.findings.len(),
                1,
                "version {version}: {:?}",
                audit.findings
            );
            assert_eq!(audit.findings[0].rule_id, "NREA-PAK-003");
            assert_eq!(audit.findings[0].path, "v10.pak!Game/Content/secret.cpp");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn non_unreal_pak_is_not_audited_by_core_scan() {
        let dir =
            std::env::temp_dir().join(format!("nrea-unreal-generic-pak-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resources.pak");
        std::fs::write(&path, b"generic engine archive without unreal magic").unwrap();
        assert!(!has_unreal_pak_magic(&path));
        let report =
            crate::scan::scan_directory(&dir, &nrea_core::policy::Policy::default()).unwrap();
        assert!(!report
            .findings
            .iter()
            .any(|f| f.rule_id.starts_with("NREA-PAK-")));
        assert!(report.completeness.complete);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v10_declared_count_mismatch_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("nrea-unreal-count-mismatch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad-count.pak");
        let mut data = build_v10_pak(10);
        // Index begins with fstring("/Game/") = 4-byte length + 6 bytes; then declared_count.
        data[10..14].copy_from_slice(&2u32.to_le_bytes());
        let footer_start = data.len() - 221;
        let hash: [u8; 20] = Sha1::digest(&data[..86]).into();
        data[footer_start + 41..footer_start + 61].copy_from_slice(&hash);
        std::fs::write(&path, data).unwrap();
        let audit = scan_pak_file("bad-count.pak", &path);
        assert!(audit.incomplete);
        assert_eq!(audit.findings.len(), 1);
        assert_eq!(audit.findings[0].rule_id, "NREA-PAK-009");
        assert!(audit.findings[0]
            .evidence
            .contains("directory index entry count mismatch"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha1_mismatch_encrypted_and_frozen_fail_closed() {
        let dir =
            std::env::temp_dir().join(format!("nrea-unreal-fail-closed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut data = std::fs::read(fixture_pak()).unwrap();
        let footer_start = data.len() - 221;
        data[footer_start + 41] ^= 0xff;
        let bad_hash = dir.join("bad-hash.pak");
        std::fs::write(&bad_hash, data).unwrap();
        let audit = scan_pak_file("bad-hash.pak", &bad_hash);
        assert!(audit.incomplete);
        assert!(audit.findings[0].evidence.contains("SHA-1 hash mismatch"));

        let make_footer = |version: u32, encrypted: u8, frozen: bool| {
            let size = if version == 9 { 222 } else { 221 };
            let mut footer = vec![0u8; size];
            footer[16] = encrypted;
            footer[17..21].copy_from_slice(&PAK_MAGIC.to_le_bytes());
            footer[21..25].copy_from_slice(&version.to_le_bytes());
            if version == 9 && frozen {
                footer[61] = 1;
            }
            footer
        };
        let encrypted = dir.join("encrypted.pak");
        std::fs::write(&encrypted, make_footer(8, 1, false)).unwrap();
        let audit = scan_pak_file("encrypted.pak", &encrypted);
        assert!(audit.incomplete);
        assert!(audit.findings[0].evidence.contains("index is encrypted"));

        let frozen = dir.join("frozen.pak");
        std::fs::write(&frozen, make_footer(9, 0, true)).unwrap();
        let audit = scan_pak_file("frozen.pak", &frozen);
        assert!(audit.incomplete);
        assert!(audit.findings[0].evidence.contains("frozen index"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_pak_fails_closed() {
        let dir = std::env::temp_dir().join(format!("nrea-unreal-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.pak");
        std::fs::write(&path, b"not a pak").unwrap();
        let audit = scan_pak_file("bad.pak", &path);
        assert!(audit.incomplete);
        assert_eq!(audit.findings.len(), 1);
        assert_eq!(audit.findings[0].rule_id, "NREA-PAK-009");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
