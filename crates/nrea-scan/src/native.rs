//! Built-in native binary (PE/ELF) metadata auditing.
//!
//! NREA inspects native executables and libraries read-only with strict
//! bounds and reports metadata-level debug exposure:
//! - debug sections in PE/ELF images (`NREA-NATIVE-001`),
//! - embedded debug file references: PE CodeView PDB paths and ELF
//!   `.gnu_debuglink` names (`NREA-NATIVE-002`; directory components are
//!   never echoed in evidence),
//! - PE COFF symbol tables (`NREA-NATIVE-003`),
//! - ELF `.symtab` symbol tables (`NREA-NATIVE-004`).
//!
//! Binaries are never executed, disassembled, decompiled, unpacked, or
//! rewritten. Only headers, section tables, PE debug-directory CodeView
//! records, and the ELF section-name table (plus `.gnu_debuglink` content)
//! are read, each through bounded reads. Corrupt, truncated, oversized,
//! unsupported (Mach-O), or internally inconsistent native candidates fail
//! closed and mark the scan incomplete.

use nrea_core::model::{Finding, Severity};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Hard cap on a native binary file size before parsing.
pub const MAX_NATIVE_BYTES: u64 = 256 * 1024 * 1024;
/// Hard cap on PE section headers inspected per image.
pub const MAX_PE_SECTIONS: usize = 96;
/// Hard cap on ELF section headers inspected per image.
pub const MAX_ELF_SECTIONS: usize = 4096;
/// Hard cap on ELF section-name string table bytes read.
pub const MAX_SHSTRTAB_BYTES: u64 = 4 * 1024 * 1024;
/// Hard cap on PE debug directory entries inspected per image.
pub const MAX_PE_DEBUG_ENTRIES: usize = 64;
/// Hard cap on bytes read for one PE CodeView record.
pub const MAX_DEBUG_DATA_READ_BYTES: u64 = 4096;
/// Hard cap on bytes read from an ELF `.gnu_debuglink` section.
pub const MAX_DEBUGLINK_SECTION_BYTES: u64 = 4096;
/// Hard cap on ELF section header entry size (real entries are 40 or 64).
pub const MAX_ELF_SHENTSIZE: u16 = 256;
/// Hard cap on PE optional header bytes read.
pub const MAX_PE_OPTIONAL_HEADER_READ: usize = 4096;
/// Cap on displayed section-name characters in evidence.
pub const MAX_SECTION_NAME_CHARS: usize = 64;
/// Cap on displayed debug file-name characters in evidence.
pub const MAX_DEBUG_NAME_CHARS: usize = 128;
/// Cap on section names listed in one finding's evidence.
pub const MAX_EVIDENCE_SECTION_NAMES: usize = 8;

const MAX_SINGLE_READ_BYTES: usize = 8 * 1024 * 1024;
const MAX_COFF_NAME_READ_BYTES: u64 = 256;
const SHT_STRTAB: u32 = 3;
const SHT_NOBITS: u32 = 8;
const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;

const REMEDIATION_DEBUG_SECTIONS: &str = "Rebuild release binaries without debug information (for example `gcc -O2 -s` or `strip --strip-debug`) and archive symbols privately in a symbol store. See docs/native-hardening.md. NREA reports exposure only and does not rewrite binaries.";
const REMEDIATION_DEBUG_PATH: &str = "Remove embedded PDB/debug file references from release binaries (omit MSVC `/DEBUG`/`/Zi` in release links, strip debug sections, or use `/PDBALTPATH` only when the reference is intentional). Keep symbol files in a private symbol store outside the public artifact.";
const REMEDIATION_SYMBOLS: &str = "Strip the symbol table from release binaries (omit MSVC `/DEBUG` or link with `-s`/`strip`) and archive symbols privately. Symbols raise reverse-engineering effort when removed but do not make native code unreadable.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeKind {
    Pe,
    Elf,
}

impl NativeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NativeKind::Pe => "PE",
            NativeKind::Elf => "ELF",
        }
    }
}

#[derive(Debug)]
pub struct NativeAudit {
    pub kind: NativeKind,
    pub findings: Vec<Finding>,
    /// True when a parser bound stopped inspection early.
    pub truncated: bool,
    /// True when metadata could not be fully inspected or was inconsistent.
    pub incomplete: bool,
    pub notes: Vec<String>,
    pub sections: usize,
    pub debug_sections: usize,
    pub debug_refs: usize,
    pub has_symbol_table: bool,
    pub build_id: bool,
}

impl NativeAudit {
    fn new(kind: NativeKind) -> Self {
        NativeAudit {
            kind,
            findings: Vec::new(),
            truncated: false,
            incomplete: false,
            notes: Vec::new(),
            sections: 0,
            debug_sections: 0,
            debug_refs: 0,
            has_symbol_table: false,
            build_id: false,
        }
    }
}

/// Returns true for file extensions NREA audits as native binaries.
///
/// Classification is extension-based and the magic bytes are still validated
/// by the parser, so arbitrary files that happen to start with `MZ` or ELF
/// magic are not parsed unless they use a recognized native extension.
pub fn is_native_candidate(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let file = normalized.rsplit('/').next().unwrap_or(&normalized);
    if file.ends_with(".exe")
        || file.ends_with(".dll")
        || file.ends_with(".sys")
        || file.ends_with(".elf")
        || file.ends_with(".out")
        || file.ends_with(".so")
        || file.ends_with(".dylib")
        || file.ends_with(".macho")
    {
        return true;
    }
    // Versioned shared libraries such as `libdemo.so.1` or `libdemo.so.1.2`.
    if let Some(idx) = file.find(".so.") {
        let rest = &file[idx + 4..];
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return true;
        }
    }
    false
}

fn read_at(file: &mut File, offset: u64, len: usize, file_len: u64) -> Result<Vec<u8>, String> {
    if len > MAX_SINGLE_READ_BYTES {
        return Err(format!("internal read bound exceeded ({len} bytes)"));
    }
    let len64 = len as u64;
    let end = offset
        .checked_add(len64)
        .ok_or_else(|| "native binary offset overflow".to_string())?;
    if end > file_len {
        return Err(format!(
            "truncated native binary: expected {len} bytes at offset {offset}, file length {file_len}"
        ));
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek native binary: {e}"))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)
        .map_err(|e| format!("read native binary: {e}"))?;
    Ok(buf)
}

fn le_u16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn le_u32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u16(data: &[u8], off: usize, be: bool) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(if be {
        u16::from_be_bytes([b[0], b[1]])
    } else {
        u16::from_le_bytes([b[0], b[1]])
    })
}

fn read_u32(data: &[u8], off: usize, be: bool) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(if be {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    })
}

fn read_u64(data: &[u8], off: usize, be: bool) -> Option<u64> {
    let b = data.get(off..off.checked_add(8)?)?;
    Some(if be {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

fn trim_nul(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == 0) {
        Some(i) => &bytes[..i],
        None => bytes,
    }
}

fn sanitize_section_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\' && *c != ':')
        .take(MAX_SECTION_NAME_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "(unnamed)".to_string()
    } else {
        cleaned.to_string()
    }
}

/// Reduce an embedded debug file reference to a safe basename for evidence.
/// Returns `(basename, had_directory_components)`. The full raw path is never
/// returned, logged, or stored in findings.
pub fn sanitize_debug_path(raw: &str) -> (String, bool) {
    let trimmed = raw.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if trimmed.is_empty() {
        return ("(empty)".to_string(), false);
    }
    let had_dirs = trimmed.contains('\\') || trimmed.contains('/');
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let base = if base.len() >= 2
        && base.as_bytes()[0].is_ascii_alphabetic()
        && base.as_bytes()[1] == b':'
    {
        &base[2..]
    } else {
        base
    };
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != ':')
        .take(MAX_DEBUG_NAME_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        ("(unnamed)".to_string(), had_dirs)
    } else {
        (cleaned.to_string(), had_dirs)
    }
}

fn is_debug_section_name(lower: &str) -> bool {
    lower.starts_with(".debug")
        || lower.starts_with(".zdebug")
        || lower == ".stab"
        || lower == ".stabstr"
        || lower == ".pdb"
}

fn section_list(names: &[String]) -> String {
    let shown = names
        .iter()
        .take(MAX_EVIDENCE_SECTION_NAMES)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let extra = names.len().saturating_sub(MAX_EVIDENCE_SECTION_NAMES);
    if extra > 0 {
        format!("{shown}, ... (+{extra} more)")
    } else {
        shown
    }
}

fn native_finding(
    rule_id: &str,
    title: &str,
    severity: Severity,
    rel: &str,
    evidence: String,
    remediation: &str,
) -> Finding {
    Finding {
        id: format!("{rule_id}:{rel}"),
        rule_id: rule_id.into(),
        title: title.into(),
        severity,
        category: "debug-symbol-exposure".into(),
        path: rel.to_string(),
        origin: "builtin-scanner".into(),
        evidence,
        remediation: remediation.into(),
    }
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.id.cmp(&b.id))
    });
}

#[derive(Debug, Clone)]
struct PeSection {
    name: String,
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
}

impl PeSection {
    fn contains_rva(&self, rva: u32) -> bool {
        let span = self.virtual_size.max(self.raw_size);
        rva >= self.virtual_address && (rva - self.virtual_address) < span
    }

    fn rva_to_offset(&self, rva: u32) -> Option<u64> {
        let delta = rva.checked_sub(self.virtual_address)?;
        if delta >= self.raw_size {
            return None;
        }
        Some(self.raw_ptr as u64 + delta as u64)
    }
}

#[derive(Debug)]
struct DebugRef {
    basename: String,
    had_dirs: bool,
}

fn resolve_coff_section_name(
    file: &mut File,
    file_len: u64,
    sym_ptr: u32,
    num_syms: u32,
    raw_name: &[u8],
) -> Option<String> {
    if sym_ptr == 0 || num_syms == 0 || raw_name.len() < 2 || raw_name[0] != b'/' {
        return None;
    }
    let digits = std::str::from_utf8(&raw_name[1..]).ok()?;
    let target = digits.trim().parse::<u64>().ok()?;
    if target < 4 {
        return None;
    }
    let table_off = (sym_ptr as u64).checked_add((num_syms as u64).checked_mul(18)?)?;
    let len_bytes = read_at(file, table_off, 4, file_len).ok()?;
    let table_len = le_u32(&len_bytes, 0)? as u64;
    if target >= table_len {
        return None;
    }
    let name_off = table_off.checked_add(target)?;
    let remaining = file_len.checked_sub(name_off)?;
    let read_len = remaining.min(MAX_COFF_NAME_READ_BYTES) as usize;
    if read_len == 0 {
        return None;
    }
    let data = read_at(file, name_off, read_len, file_len).ok()?;
    let end = data.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&data[..end]).into_owned())
}

fn parse_pe_debug_directory(
    file: &mut File,
    file_len: u64,
    sections: &[PeSection],
    dir_rva: u32,
    dir_size: u32,
    audit: &mut NativeAudit,
) -> Result<Vec<DebugRef>, String> {
    let section = sections
        .iter()
        .find(|s| s.contains_rva(dir_rva))
        .ok_or_else(|| {
            format!("PE debug directory RVA 0x{dir_rva:x} is not mapped by any inspected section")
        })?;
    let dir_off = section
        .rva_to_offset(dir_rva)
        .ok_or_else(|| format!("PE debug directory RVA 0x{dir_rva:x} has no file-backed data"))?;
    let declared_entries = (dir_size / 28) as usize;
    if !dir_size.is_multiple_of(28) {
        audit.incomplete = true;
        audit
            .notes
            .push("PE debug directory size is not a multiple of 28 bytes".into());
    }
    if declared_entries == 0 {
        audit.incomplete = true;
        audit
            .notes
            .push("PE debug directory declares zero complete entries".into());
        return Ok(Vec::new());
    }
    let limit = declared_entries.min(MAX_PE_DEBUG_ENTRIES);
    if declared_entries > MAX_PE_DEBUG_ENTRIES {
        audit.truncated = true;
        audit.incomplete = true;
        audit.notes.push(format!(
            "PE debug directory declares {declared_entries} entries; inspection capped at {MAX_PE_DEBUG_ENTRIES}"
        ));
    }
    let dir_bytes_len = limit
        .checked_mul(28)
        .ok_or_else(|| "PE debug directory entry count overflow".to_string())?;
    let dir_end = dir_off
        .checked_add(dir_bytes_len as u64)
        .ok_or_else(|| "PE debug directory offset overflow".to_string())?;
    if dir_end > file_len {
        return Err(format!(
            "PE debug directory range (offset {dir_off}, {dir_bytes_len} bytes) lies outside file length {file_len}"
        ));
    }
    let dir = read_at(file, dir_off, dir_bytes_len, file_len)?;
    let mut refs: Vec<DebugRef> = Vec::new();
    for i in 0..limit {
        let entry = &dir[i * 28..(i + 1) * 28];
        let typ = le_u32(entry, 12).ok_or_else(|| "truncated PE debug entry".to_string())?;
        let size_of_data =
            le_u32(entry, 16).ok_or_else(|| "truncated PE debug entry".to_string())?;
        let address_of_raw =
            le_u32(entry, 20).ok_or_else(|| "truncated PE debug entry".to_string())?;
        let pointer_to_raw =
            le_u32(entry, 24).ok_or_else(|| "truncated PE debug entry".to_string())?;
        if typ != IMAGE_DEBUG_TYPE_CODEVIEW {
            continue;
        }
        if size_of_data == 0 {
            audit.incomplete = true;
            audit
                .notes
                .push(format!("PE debug entry #{i} (CodeView) has zero data size"));
            continue;
        }
        let data_off = if pointer_to_raw != 0 {
            pointer_to_raw as u64
        } else if address_of_raw != 0 {
            match sections
                .iter()
                .find(|s| s.contains_rva(address_of_raw))
                .and_then(|s| s.rva_to_offset(address_of_raw))
            {
                Some(off) => off,
                None => {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "PE debug entry #{i} (CodeView) RVA 0x{address_of_raw:x} has no file-backed data"
                    ));
                    continue;
                }
            }
        } else {
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE debug entry #{i} (CodeView) has no data location"
            ));
            continue;
        };
        let declared_end = data_off.checked_add(size_of_data as u64);
        if declared_end.map(|end| end > file_len).unwrap_or(true) {
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE debug entry #{i} (CodeView) declared data range (offset {data_off}, size {size_of_data}) lies outside file length {file_len}"
            ));
        }
        let read_len = (size_of_data as u64).min(MAX_DEBUG_DATA_READ_BYTES) as usize;
        if read_len < 4 {
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE debug entry #{i} (CodeView) data size {size_of_data} is smaller than a signature"
            ));
            continue;
        }
        let data = match read_at(file, data_off, read_len, file_len) {
            Ok(d) => d,
            Err(e) => {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "PE debug entry #{i} (CodeView) data could not be read: {e}"
                ));
                continue;
            }
        };
        let path_start = if data.starts_with(b"RSDS") {
            if read_len < 24 {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "PE debug entry #{i} has a truncated CodeView RSDS record"
                ));
                continue;
            }
            24usize
        } else if data.starts_with(b"NB10") {
            if read_len < 16 {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "PE debug entry #{i} has a truncated CodeView NB10 record"
                ));
                continue;
            }
            16usize
        } else {
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE debug entry #{i} has an unrecognized CodeView record signature"
            ));
            continue;
        };
        let path_bytes = &data[path_start..];
        let (raw_path_bytes, terminated) = match path_bytes.iter().position(|&b| b == 0) {
            Some(nul) => (&path_bytes[..nul], true),
            None => (path_bytes, false),
        };
        if !terminated && (size_of_data as u64) > (read_len as u64) {
            audit.truncated = true;
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE debug entry #{i} CodeView PDB path exceeds the {MAX_DEBUG_DATA_READ_BYTES}-byte read bound"
            ));
        } else if !terminated {
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE debug entry #{i} CodeView PDB path is not NUL-terminated"
            ));
        }
        let raw_path = String::from_utf8_lossy(raw_path_bytes);
        let trimmed = raw_path.trim_matches(|c: char| c == '\0' || c.is_whitespace());
        if trimmed.is_empty() {
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE debug entry #{i} has an empty CodeView PDB path"
            ));
            continue;
        }
        let (basename, had_dirs) = sanitize_debug_path(trimmed);
        refs.push(DebugRef { basename, had_dirs });
    }
    Ok(refs)
}

fn parse_pe(rel: &str, file: &mut File, file_len: u64) -> Result<NativeAudit, String> {
    if file_len < 64 {
        return Err("truncated PE image: DOS header is shorter than 64 bytes".into());
    }
    let dos = read_at(file, 0, 64, file_len)?;
    if &dos[0..2] != b"MZ" {
        return Err("not a readable PE image: missing MZ magic".into());
    }
    let e_lfanew = le_u32(&dos, 0x3c)
        .ok_or_else(|| "malformed PE image: missing e_lfanew field".to_string())?
        as u64;
    if e_lfanew < 0x40 {
        return Err(format!(
            "malformed PE image: header offset {e_lfanew} overlaps the DOS header"
        ));
    }
    let sig = read_at(file, e_lfanew, 4, file_len)
        .map_err(|_| "truncated PE image: PE signature lies outside file".to_string())?;
    if sig.as_slice() != b"PE\0\0" {
        return Err("not a readable PE image: missing PE signature".into());
    }
    let coff_off = e_lfanew
        .checked_add(4)
        .ok_or_else(|| "PE offset overflow".to_string())?;
    let coff = read_at(file, coff_off, 20, file_len)
        .map_err(|_| "truncated PE image: COFF header lies outside file".to_string())?;
    let declared_sections = le_u16(&coff, 2)
        .ok_or_else(|| "malformed PE image: missing section count".to_string())?
        as usize;
    let ptr_sym = le_u32(&coff, 8)
        .ok_or_else(|| "malformed PE image: missing symbol table pointer".to_string())?;
    let num_syms =
        le_u32(&coff, 12).ok_or_else(|| "malformed PE image: missing symbol count".to_string())?;
    let size_opt = le_u16(&coff, 16)
        .ok_or_else(|| "malformed PE image: missing optional header size".to_string())?
        as usize;
    if declared_sections == 0 {
        return Err("malformed PE image: no sections declared".into());
    }
    let opt_off = coff_off
        .checked_add(20)
        .ok_or_else(|| "PE offset overflow".to_string())?;
    if size_opt < 2 {
        return Err("malformed PE image: optional header size is too small".into());
    }
    let opt_end = opt_off
        .checked_add(size_opt as u64)
        .ok_or_else(|| "PE offset overflow".to_string())?;
    if opt_end > file_len {
        return Err("truncated PE image: optional header lies outside file".into());
    }
    let opt_read_len = size_opt.min(MAX_PE_OPTIONAL_HEADER_READ);
    let opt = read_at(file, opt_off, opt_read_len, file_len)?;
    let magic = le_u16(&opt, 0).ok_or_else(|| "truncated PE optional header".to_string())?;
    let (min_opt, dir_start, nrva_off) = match magic {
        0x10b => (96usize, 96usize, 92usize),
        0x20b => (112usize, 112usize, 108usize),
        other => {
            return Err(format!(
            "unsupported PE optional header magic 0x{other:x} (only PE32 and PE32+ are supported)"
        ))
        }
    };
    if size_opt < min_opt {
        return Err(format!(
            "malformed PE optional header: size {size_opt} is below the {min_opt}-byte minimum"
        ));
    }
    let nrva = le_u32(&opt, nrva_off)
        .ok_or_else(|| "truncated PE optional header: missing data directory count".to_string())?
        as usize;
    let avail_dirs = ((size_opt - dir_start) / 8).min(nrva).min(16);
    let (debug_rva, debug_size) = if avail_dirs > 6 {
        let dir_off = dir_start + 6 * 8;
        let rva = le_u32(&opt, dir_off)
            .ok_or_else(|| "truncated PE optional header: missing debug directory".to_string())?;
        let size = le_u32(&opt, dir_off + 4)
            .ok_or_else(|| "truncated PE optional header: missing debug directory".to_string())?;
        (rva, size)
    } else {
        (0, 0)
    };

    let mut audit = NativeAudit::new(NativeKind::Pe);
    let sections_to_read = declared_sections.min(MAX_PE_SECTIONS);
    if declared_sections > MAX_PE_SECTIONS {
        audit.truncated = true;
        audit.incomplete = true;
        audit.notes.push(format!(
            "PE declares {declared_sections} sections; inspection capped at {MAX_PE_SECTIONS}"
        ));
    }
    let table_len = sections_to_read
        .checked_mul(40)
        .ok_or_else(|| "PE section table size overflow".to_string())?;
    let table_end = opt_end
        .checked_add(table_len as u64)
        .ok_or_else(|| "PE section table offset overflow".to_string())?;
    if table_end > file_len {
        return Err(format!(
            "truncated PE image: section table requires {table_len} bytes at offset {opt_end}, file length {file_len}"
        ));
    }
    let table = read_at(file, opt_end, table_len, file_len)?;
    let mut sections: Vec<PeSection> = Vec::with_capacity(sections_to_read);
    for i in 0..sections_to_read {
        let h = &table[i * 40..(i + 1) * 40];
        let raw_name = trim_nul(&h[0..8]);
        let mut name = sanitize_section_name(&String::from_utf8_lossy(raw_name));
        if raw_name.starts_with(b"/") {
            match resolve_coff_section_name(file, file_len, ptr_sym, num_syms, raw_name) {
                Some(resolved) => name = sanitize_section_name(&resolved),
                None => {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "PE section #{i} uses a COFF string-table long name that could not be resolved"
                    ));
                    name = "(long-name)".into();
                }
            }
        }
        let virtual_size = le_u32(h, 8).ok_or_else(|| "truncated PE section header".to_string())?;
        let virtual_address =
            le_u32(h, 12).ok_or_else(|| "truncated PE section header".to_string())?;
        let raw_size = le_u32(h, 16).ok_or_else(|| "truncated PE section header".to_string())?;
        let raw_ptr = le_u32(h, 20).ok_or_else(|| "truncated PE section header".to_string())?;
        if raw_size > 0 {
            let end = raw_ptr as u64 + raw_size as u64;
            if raw_ptr == 0 || end > file_len {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "PE section '{name}' raw data range (offset {raw_ptr}, size {raw_size}) lies outside file length {file_len}"
                ));
            }
        }
        sections.push(PeSection {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_ptr,
        });
    }
    audit.sections = sections.len();

    let mut debug_section_names: Vec<String> = Vec::new();
    let mut debug_section_bytes: u64 = 0;
    for s in &sections {
        if is_debug_section_name(&s.name.to_ascii_lowercase()) {
            debug_section_names.push(s.name.clone());
            debug_section_bytes += s.raw_size as u64;
        }
    }
    audit.debug_sections = debug_section_names.len();
    if !debug_section_names.is_empty() {
        audit.findings.push(native_finding(
            "NREA-NATIVE-001",
            "Debug sections present in PE binary",
            Severity::Medium,
            rel,
            format!(
                "PE image contains {} debug section(s) ({debug_section_bytes} bytes total): {}.",
                debug_section_names.len(),
                section_list(&debug_section_names)
            ),
            REMEDIATION_DEBUG_SECTIONS,
        ));
    }

    if ptr_sym != 0 && num_syms != 0 {
        audit.has_symbol_table = true;
        let table_bytes = num_syms as u64 * 18;
        let end = ptr_sym as u64 + table_bytes;
        if end > file_len {
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE COFF symbol table range (offset {ptr_sym}, {num_syms} symbols) lies outside file length {file_len}"
            ));
        }
        audit.findings.push(native_finding(
            "NREA-NATIVE-003",
            "COFF symbol table present in PE binary",
            Severity::Medium,
            rel,
            format!(
                "PE COFF symbol table declares {num_syms} symbol(s) ({table_bytes} bytes at 18 bytes per entry); symbol names ease function and variable reconstruction."
            ),
            REMEDIATION_SYMBOLS,
        ));
    }

    if debug_rva != 0 && debug_size != 0 {
        match parse_pe_debug_directory(file, file_len, &sections, debug_rva, debug_size, &mut audit)
        {
            Ok(refs) => {
                if !refs.is_empty() {
                    audit.debug_refs = refs.len();
                    let mut unique: Vec<String> = Vec::new();
                    let mut any_dirs = false;
                    for r in &refs {
                        any_dirs = any_dirs || r.had_dirs;
                        if !unique.contains(&r.basename) {
                            unique.push(r.basename.clone());
                        }
                    }
                    let extra = unique.len().saturating_sub(MAX_EVIDENCE_SECTION_NAMES);
                    let mut names: Vec<String> = unique
                        .iter()
                        .take(MAX_EVIDENCE_SECTION_NAMES)
                        .map(|n| format!("'{n}'"))
                        .collect();
                    if extra > 0 {
                        names.push(format!("... (+{extra} more)"));
                    }
                    let redaction = if any_dirs {
                        " (directory components redacted)"
                    } else {
                        ""
                    };
                    audit.findings.push(native_finding(
                        "NREA-NATIVE-002",
                        "Embedded debug file path in PE binary",
                        Severity::High,
                        rel,
                        format!(
                            "PE debug directory contains {} CodeView PDB reference(s) to {}{}. Embedded PDB paths expose build layout and symbol file names.",
                            refs.len(),
                            names.join(", "),
                            redaction
                        ),
                        REMEDIATION_DEBUG_PATH,
                    ));
                }
            }
            Err(note) => {
                audit.incomplete = true;
                audit.notes.push(note);
            }
        }
    }

    sort_findings(&mut audit.findings);
    Ok(audit)
}

#[derive(Debug)]
struct ElfRawSection {
    name_off: u32,
    sh_type: u32,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

fn parse_elf_section(data: &[u8], is64: bool, be: bool) -> Option<ElfRawSection> {
    if is64 {
        Some(ElfRawSection {
            name_off: read_u32(data, 0, be)?,
            sh_type: read_u32(data, 4, be)?,
            offset: read_u64(data, 24, be)?,
            size: read_u64(data, 32, be)?,
            link: read_u32(data, 40, be)?,
            entsize: read_u64(data, 56, be)?,
        })
    } else {
        Some(ElfRawSection {
            name_off: read_u32(data, 0, be)?,
            sh_type: read_u32(data, 4, be)?,
            offset: read_u32(data, 16, be)? as u64,
            size: read_u32(data, 20, be)? as u64,
            link: read_u32(data, 24, be)?,
            entsize: read_u32(data, 36, be)? as u64,
        })
    }
}

#[derive(Debug)]
struct ElfSection {
    name: String,
    offset: u64,
    size: u64,
    entsize: u64,
}

fn parse_elf(rel: &str, file: &mut File, file_len: u64) -> Result<NativeAudit, String> {
    if file_len < 16 {
        return Err("truncated ELF image: identification is shorter than 16 bytes".into());
    }
    let ident = read_at(file, 0, 16, file_len)?;
    if &ident[0..4] != b"\x7fELF" {
        return Err("not a readable ELF image: missing ELF magic".into());
    }
    let is64 = match ident[4] {
        1 => false,
        2 => true,
        other => {
            return Err(format!(
                "unsupported ELF class {other} (only 32-bit and 64-bit are supported)"
            ))
        }
    };
    let be = match ident[5] {
        1 => false,
        2 => true,
        other => {
            return Err(format!(
                "unsupported ELF data encoding {other} (only little-endian and big-endian are supported)"
            ))
        }
    };
    if ident[6] != 1 {
        return Err(format!(
            "unsupported ELF identification version {}",
            ident[6]
        ));
    }
    let ehsize = if is64 { 64usize } else { 52usize };
    if file_len < ehsize as u64 {
        return Err("truncated ELF header".into());
    }
    let eh = read_at(file, 0, ehsize, file_len)?;
    let (shoff_off, shentsize_off, shnum_off, shstrndx_off) = if is64 {
        (0x28usize, 0x3ausize, 0x3cusize, 0x3eusize)
    } else {
        (0x20usize, 0x2eusize, 0x30usize, 0x32usize)
    };
    let e_shoff = if is64 {
        read_u64(&eh, shoff_off, be)
            .ok_or_else(|| "truncated ELF header: missing section header offset".to_string())?
    } else {
        read_u32(&eh, shoff_off, be)
            .ok_or_else(|| "truncated ELF header: missing section header offset".to_string())?
            as u64
    };
    let e_shentsize = read_u16(&eh, shentsize_off, be)
        .ok_or_else(|| "truncated ELF header: missing section header entry size".to_string())?;
    let e_shnum_raw = read_u16(&eh, shnum_off, be)
        .ok_or_else(|| "truncated ELF header: missing section count".to_string())?;
    let e_shstrndx_raw = read_u16(&eh, shstrndx_off, be)
        .ok_or_else(|| "truncated ELF header: missing section-name table index".to_string())?;
    let min_shentsize = if is64 { 64u16 } else { 40u16 };
    if e_shentsize < min_shentsize || e_shentsize > MAX_ELF_SHENTSIZE {
        return Err(format!(
            "malformed ELF section header entry size {e_shentsize} (expected {min_shentsize}..={MAX_ELF_SHENTSIZE})"
        ));
    }
    if e_shoff == 0 {
        return Err(
            "ELF has no section header table; section-level metadata cannot be inspected".into(),
        );
    }
    let mut audit = NativeAudit::new(NativeKind::Elf);
    let sh0 = read_at(file, e_shoff, e_shentsize as usize, file_len)
        .map_err(|_| "truncated ELF section header table".to_string())?;
    let sh0 = parse_elf_section(&sh0, is64, be)
        .ok_or_else(|| "malformed ELF section header #0".to_string())?;
    let declared_count: u64 = if e_shnum_raw == 0 {
        sh0.size
    } else {
        e_shnum_raw as u64
    };
    if declared_count == 0 {
        return Err("ELF section header table is empty".into());
    }
    let shstrndx: u32 = if e_shstrndx_raw == 0xffff {
        sh0.link
    } else {
        e_shstrndx_raw as u32
    };
    let count = declared_count.min(MAX_ELF_SECTIONS as u64) as usize;
    if declared_count > MAX_ELF_SECTIONS as u64 {
        audit.truncated = true;
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF declares {declared_count} sections; inspection capped at {MAX_ELF_SECTIONS}"
        ));
    }
    let declared_bytes = declared_count
        .checked_mul(e_shentsize as u64)
        .ok_or_else(|| "ELF section header table size overflow".to_string())?;
    let table_end = e_shoff
        .checked_add(declared_bytes)
        .ok_or_else(|| "ELF section header table offset overflow".to_string())?;
    if table_end > file_len {
        return Err(format!(
            "truncated ELF section header table: declared {declared_count} section(s) of {e_shentsize} bytes at offset {e_shoff}, file length {file_len}"
        ));
    }
    let table_len = count
        .checked_mul(e_shentsize as usize)
        .ok_or_else(|| "ELF section header table size overflow".to_string())?;
    let table = read_at(file, e_shoff, table_len, file_len)?;
    let mut raw_sections: Vec<ElfRawSection> = Vec::with_capacity(count);
    for i in 0..count {
        let start = i * e_shentsize as usize;
        let h = &table[start..start + e_shentsize as usize];
        let parsed = parse_elf_section(h, is64, be)
            .ok_or_else(|| format!("malformed ELF section header #{i}"))?;
        raw_sections.push(parsed);
    }

    let mut names: Vec<String> = vec!["(unnamed)".to_string(); count];
    if shstrndx == 0 {
        audit.incomplete = true;
        audit.notes.push(
            "ELF has no section-name string table (e_shstrndx=0); section names could not be inspected"
                .into(),
        );
    } else if shstrndx as usize >= count {
        if declared_count <= MAX_ELF_SECTIONS as u64 {
            return Err(format!(
                "ELF section-name string table index {shstrndx} is out of range for {declared_count} section(s)"
            ));
        }
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section-name string table index {shstrndx} lies beyond the inspected section cap"
        ));
        for name in names.iter_mut() {
            *name = "(unavailable)".to_string();
        }
    } else {
        let sh = &raw_sections[shstrndx as usize];
        if sh.sh_type != SHT_STRTAB {
            audit.incomplete = true;
            audit.notes.push(format!(
                "ELF section-name string table has unexpected type {}",
                sh.sh_type
            ));
        }
        if sh.size == 0 {
            audit.incomplete = true;
            audit
                .notes
                .push("ELF section-name string table is empty".into());
        }
        let end = sh
            .offset
            .checked_add(sh.size)
            .ok_or_else(|| "ELF section-name string table offset overflow".to_string())?;
        if end > file_len {
            return Err(format!(
                "ELF section-name string table range (offset {}, size {}) lies outside file length {file_len}",
                sh.offset, sh.size
            ));
        }
        let read_len = sh.size.min(MAX_SHSTRTAB_BYTES) as usize;
        if sh.size > MAX_SHSTRTAB_BYTES {
            audit.truncated = true;
            audit.incomplete = true;
            audit.notes.push(format!(
                "ELF section-name string table size {} exceeds limit {MAX_SHSTRTAB_BYTES} bytes; names beyond the limit were not read",
                sh.size
            ));
        }
        let data = read_at(file, sh.offset, read_len, file_len)?;
        for (i, sec) in raw_sections.iter().enumerate() {
            let off = sec.name_off as usize;
            if off == 0 {
                names[i] = "(unnamed)".into();
                continue;
            }
            if off >= data.len() {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "ELF section #{i} name offset {off} lies outside the inspected section-name string table"
                ));
                names[i] = "(unavailable)".into();
                continue;
            }
            let slice = &data[off..];
            match slice.iter().position(|&b| b == 0) {
                Some(nul) => {
                    names[i] = sanitize_section_name(&String::from_utf8_lossy(&slice[..nul]));
                }
                None => {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "ELF section #{i} name is not NUL-terminated within the inspected string table"
                    ));
                    names[i] = sanitize_section_name(&String::from_utf8_lossy(slice));
                }
            }
        }
    }

    let mut sections: Vec<ElfSection> = Vec::with_capacity(count);
    for (i, raw) in raw_sections.iter().enumerate() {
        let name = names[i].clone();
        if raw.sh_type != SHT_NOBITS && raw.size > 0 {
            let in_bounds = raw
                .offset
                .checked_add(raw.size)
                .map(|end| end <= file_len)
                .unwrap_or(false);
            if !in_bounds {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "ELF section '{name}' data range (offset {}, size {}) lies outside file length {file_len}",
                    raw.offset, raw.size
                ));
            }
        }
        sections.push(ElfSection {
            name,
            offset: raw.offset,
            size: raw.size,
            entsize: raw.entsize,
        });
    }
    audit.sections = sections.len();

    let mut debug_section_names: Vec<String> = Vec::new();
    let mut debug_section_bytes: u64 = 0;
    for s in &sections {
        if is_debug_section_name(&s.name.to_ascii_lowercase()) {
            debug_section_names.push(s.name.clone());
            debug_section_bytes += s.size;
        }
    }
    audit.debug_sections = debug_section_names.len();
    if !debug_section_names.is_empty() {
        audit.findings.push(native_finding(
            "NREA-NATIVE-001",
            "Debug sections present in ELF binary",
            Severity::Medium,
            rel,
            format!(
                "ELF image contains {} debug section(s) ({debug_section_bytes} bytes total): {}.",
                debug_section_names.len(),
                section_list(&debug_section_names)
            ),
            REMEDIATION_DEBUG_SECTIONS,
        ));
    }

    let symtab = sections
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(".symtab") && s.size > 0);
    if let Some(symtab) = symtab {
        audit.has_symbol_table = true;
        let symbol_count = symtab.size.checked_div(symtab.entsize).unwrap_or(0);
        let strtab_size = sections
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(".strtab"))
            .map(|s| s.size);
        let strtab_note = match strtab_size {
            Some(size) => format!("; '.strtab' is {size} bytes"),
            None => String::new(),
        };
        audit.findings.push(native_finding(
            "NREA-NATIVE-004",
            "ELF symbol table present (unstripped symbols)",
            Severity::Medium,
            rel,
            format!(
                "ELF section '.symtab' is present ({symbol_count} symbol entries, {} bytes{strtab_note}); local/global symbol names ease function and variable reconstruction.",
                symtab.size
            ),
            REMEDIATION_SYMBOLS,
        ));
    }

    let mut debug_refs: Vec<DebugRef> = Vec::new();
    for section in sections
        .iter()
        .filter(|s| s.name.eq_ignore_ascii_case(".gnu_debuglink"))
    {
        if section.size == 0 {
            audit.incomplete = true;
            audit
                .notes
                .push("ELF section '.gnu_debuglink' is empty".into());
            continue;
        }
        let in_bounds = section
            .offset
            .checked_add(section.size)
            .map(|end| end <= file_len)
            .unwrap_or(false);
        if !in_bounds {
            audit.incomplete = true;
            audit.notes.push(
                "ELF section '.gnu_debuglink' lies outside the file and could not be read".into(),
            );
            continue;
        }
        let read_len = section.size.min(MAX_DEBUGLINK_SECTION_BYTES) as usize;
        if section.size > MAX_DEBUGLINK_SECTION_BYTES {
            audit.truncated = true;
            audit.incomplete = true;
            audit.notes.push(format!(
                "ELF section '.gnu_debuglink' size {} exceeds limit {MAX_DEBUGLINK_SECTION_BYTES} bytes",
                section.size
            ));
        }
        let data = match read_at(file, section.offset, read_len, file_len) {
            Ok(d) => d,
            Err(e) => {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "ELF section '.gnu_debuglink' could not be read: {e}"
                ));
                continue;
            }
        };
        let (name_bytes, terminated) = match data.iter().position(|&b| b == 0) {
            Some(nul) => (&data[..nul], true),
            None => (&data[..], false),
        };
        if !terminated {
            audit.incomplete = true;
            audit.notes.push(
                "ELF section '.gnu_debuglink' file name is not NUL-terminated within the read bound"
                    .into(),
            );
        }
        let raw_name = String::from_utf8_lossy(name_bytes);
        let trimmed = raw_name.trim_matches(|c: char| c == '\0' || c.is_whitespace());
        if trimmed.is_empty() {
            audit.incomplete = true;
            audit
                .notes
                .push("ELF section '.gnu_debuglink' contains an empty debug file name".into());
            continue;
        }
        let (basename, had_dirs) = sanitize_debug_path(trimmed);
        debug_refs.push(DebugRef { basename, had_dirs });
    }
    if !debug_refs.is_empty() {
        audit.debug_refs = debug_refs.len();
        let mut unique: Vec<String> = Vec::new();
        let mut any_dirs = false;
        for r in &debug_refs {
            any_dirs = any_dirs || r.had_dirs;
            if !unique.contains(&r.basename) {
                unique.push(r.basename.clone());
            }
        }
        let names_text = unique
            .iter()
            .take(MAX_EVIDENCE_SECTION_NAMES)
            .map(|n| format!("'{n}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let extra = unique.len().saturating_sub(MAX_EVIDENCE_SECTION_NAMES);
        let extra_text = if extra > 0 {
            format!(", ... (+{extra} more)")
        } else {
            String::new()
        };
        let redaction = if any_dirs {
            " (directory components redacted)"
        } else {
            ""
        };
        audit.findings.push(native_finding(
            "NREA-NATIVE-002",
            "Embedded debug file reference in ELF binary",
            Severity::High,
            rel,
            format!(
                "ELF section '.gnu_debuglink' references separate debug file {names_text}{extra_text}{redaction}. Separate debug files expose symbol and source-level metadata when shipped or discoverable."
            ),
            REMEDIATION_DEBUG_PATH,
        ));
    }

    if sections
        .iter()
        .any(|s| s.name.eq_ignore_ascii_case(".note.gnu.build-id") && s.size > 0)
    {
        audit.build_id = true;
    }

    sort_findings(&mut audit.findings);
    Ok(audit)
}

/// Audit a native PE/ELF file on disk. Returns an error when the file is
/// empty, over the size limit, unreadable, uses an unsupported format
/// (Mach-O), or fails header validation; per-image inconsistencies and
/// bounds are recorded in `NativeAudit.notes` and set `incomplete`/`truncated`.
pub fn scan_native_file(native_rel: &str, native_abs: &Path) -> Result<NativeAudit, String> {
    let mut file = File::open(native_abs).map_err(|e| format!("open native binary: {e}"))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("stat native binary: {e}"))?;
    if !metadata.is_file() {
        return Err("native binary path is not a regular file".into());
    }
    let file_len = metadata.len();
    if file_len == 0 {
        return Err("native binary file is empty".into());
    }
    if file_len > MAX_NATIVE_BYTES {
        return Err(format!(
            "native binary file size {file_len} bytes exceeds limit {MAX_NATIVE_BYTES} bytes"
        ));
    }
    let probe_len = file_len.min(4) as usize;
    let probe = read_at(&mut file, 0, probe_len, file_len)?;
    if probe.starts_with(b"MZ") {
        return parse_pe(native_rel, &mut file, file_len);
    }
    if probe.starts_with(b"\x7fELF") {
        return parse_elf(native_rel, &mut file, file_len);
    }
    if probe_len >= 4 {
        let mach_o = matches!(
            probe.as_slice(),
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
        );
        if mach_o {
            return Err(
                "Mach-O binaries are not inspected by the bounded native metadata parser (planned/unsupported)"
                    .into(),
            );
        }
    }
    Err(format!(
        "not a readable PE/ELF native binary: unrecognized magic bytes {probe:02x?}"
    ))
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
            "nrea-native-unit-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn audit_bytes(tag: &str, name: &str, bytes: &[u8]) -> Result<NativeAudit, String> {
        let dir = temp_dir(tag);
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        let result = scan_native_file(name, &path);
        let _ = fs::remove_dir_all(&dir);
        result
    }

    fn align_up(v: usize, a: usize) -> usize {
        if a == 0 {
            return v;
        }
        v.div_ceil(a) * a
    }

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put_u16e(buf: &mut [u8], off: usize, v: u16, be: bool) {
        let b = if be { v.to_be_bytes() } else { v.to_le_bytes() };
        buf[off..off + 2].copy_from_slice(&b);
    }

    fn put_u32e(buf: &mut [u8], off: usize, v: u32, be: bool) {
        let b = if be { v.to_be_bytes() } else { v.to_le_bytes() };
        buf[off..off + 4].copy_from_slice(&b);
    }

    fn put_u64e(buf: &mut [u8], off: usize, v: u64, be: bool) {
        let b = if be { v.to_be_bytes() } else { v.to_le_bytes() };
        buf[off..off + 8].copy_from_slice(&b);
    }

    struct TestPe {
        is64: bool,
        sections: Vec<(String, Vec<u8>)>,
        debug_path: Option<String>,
        debug_nb10: bool,
        coff_symbols: u32,
        debug_rva_override: Option<u32>,
    }

    impl TestPe {
        fn clean(sections: &[(&str, usize)]) -> Self {
            TestPe {
                is64: true,
                sections: sections
                    .iter()
                    .map(|(n, len)| ((*n).to_string(), vec![0x90u8; *len]))
                    .collect(),
                debug_path: None,
                debug_nb10: false,
                coff_symbols: 0,
                debug_rva_override: None,
            }
        }
    }

    fn build_test_pe(cfg: &TestPe) -> Vec<u8> {
        let is64 = cfg.is64;
        let opt_size = if is64 { 240usize } else { 224usize };
        let dir_start = if is64 { 112usize } else { 96usize };
        let nrva_off = if is64 { 108usize } else { 92usize };
        let nsec = cfg.sections.len();
        let header_size = align_up(0x40 + 4 + 20 + opt_size + nsec * 40, 0x200);
        let mut contents: Vec<Vec<u8>> =
            cfg.sections.iter().map(|(_, data)| data.clone()).collect();
        let mut raw_ptrs = Vec::new();
        let mut raw_sizes = Vec::new();
        let mut cursor = header_size;
        for data in &contents {
            if data.is_empty() {
                raw_ptrs.push(0usize);
                raw_sizes.push(0usize);
            } else {
                let rs = align_up(data.len(), 0x200);
                raw_ptrs.push(cursor);
                raw_sizes.push(rs);
                cursor += rs;
            }
        }
        let vas: Vec<u32> = (0..nsec).map(|i| 0x1000 + (i as u32) * 0x1000).collect();
        let rdata_idx = cfg.sections.iter().position(|(n, _)| n == ".rdata");
        if let Some(path) = &cfg.debug_path {
            let ridx = rdata_idx.expect("debug PE builder requires a .rdata section");
            assert!(
                path.len() < 80,
                "test PDB path must fit in .rdata placeholder"
            );
            let va = vas[ridx];
            let raw_ptr = raw_ptrs[ridx];
            let rec_len = if cfg.debug_nb10 {
                16 + path.len() + 1
            } else {
                24 + path.len() + 1
            };
            let mut rdata = vec![0u8; 0x100];
            put_u32(&mut rdata, 12, IMAGE_DEBUG_TYPE_CODEVIEW);
            put_u32(&mut rdata, 16, rec_len as u32);
            put_u32(&mut rdata, 20, va + 0x40);
            put_u32(&mut rdata, 24, raw_ptr as u32 + 0x40);
            if cfg.debug_nb10 {
                rdata[0x40..0x44].copy_from_slice(b"NB10");
                put_u32(&mut rdata, 0x44, 0);
                put_u32(&mut rdata, 0x48, 0);
                put_u32(&mut rdata, 0x4c, 1);
                rdata[0x50..0x50 + path.len()].copy_from_slice(path.as_bytes());
            } else {
                rdata[0x40..0x44].copy_from_slice(b"RSDS");
                for (i, b) in rdata[0x44..0x54].iter_mut().enumerate() {
                    *b = i as u8;
                }
                put_u32(&mut rdata, 0x54, 1);
                rdata[0x58..0x58 + path.len()].copy_from_slice(path.as_bytes());
            }
            contents[ridx] = rdata;
        }

        let mut out = vec![0u8; header_size];
        out[0..2].copy_from_slice(b"MZ");
        put_u32(&mut out, 0x3c, 0x40);
        out[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        put_u16(&mut out, coff, 0x8664);
        put_u16(&mut out, coff + 2, nsec as u16);
        let sym_ptr = if cfg.coff_symbols > 0 { cursor } else { 0 };
        put_u32(&mut out, coff + 8, sym_ptr as u32);
        put_u32(&mut out, coff + 12, cfg.coff_symbols);
        put_u16(&mut out, coff + 16, opt_size as u16);
        put_u16(&mut out, coff + 18, 0x22);
        let opt = 0x58;
        put_u16(&mut out, opt, if is64 { 0x20b } else { 0x10b });
        put_u32(&mut out, opt + 32, 0x1000);
        put_u32(&mut out, opt + 36, 0x200);
        put_u32(&mut out, opt + 56, 0x1000 * (nsec as u32 + 1));
        put_u32(&mut out, opt + 60, header_size as u32);
        put_u16(&mut out, opt + 68, 3);
        put_u32(&mut out, opt + nrva_off, 16);
        if let Some(ridx) = rdata_idx {
            if cfg.debug_path.is_some() {
                let rva = cfg.debug_rva_override.unwrap_or(vas[ridx]);
                put_u32(&mut out, opt + dir_start + 6 * 8, rva);
                put_u32(&mut out, opt + dir_start + 6 * 8 + 4, 28);
            }
        }
        let sec_table = opt + opt_size;
        for i in 0..nsec {
            let h = sec_table + i * 40;
            let name = cfg.sections[i].0.as_bytes();
            let n = name.len().min(8);
            out[h..h + n].copy_from_slice(&name[..n]);
            put_u32(&mut out, h + 8, contents[i].len() as u32);
            put_u32(&mut out, h + 12, vas[i]);
            put_u32(&mut out, h + 16, raw_sizes[i] as u32);
            put_u32(&mut out, h + 20, raw_ptrs[i] as u32);
            put_u32(&mut out, h + 36, 0x6000_0020);
        }
        out.resize(cursor, 0);
        for i in 0..nsec {
            if !contents[i].is_empty() {
                let start = raw_ptrs[i];
                out[start..start + contents[i].len()].copy_from_slice(&contents[i]);
            }
        }
        if cfg.coff_symbols > 0 {
            out.extend(std::iter::repeat_n(0u8, cfg.coff_symbols as usize * 18));
            out.extend_from_slice(&4u32.to_le_bytes());
        }
        out
    }

    fn pe_with_debug() -> Vec<u8> {
        let mut cfg = TestPe::clean(&[(".text", 32), (".debug", 64), (".rdata", 256)]);
        cfg.debug_path = Some(concat!("C:\\", "Users", "\\alice\\private\\app.pdb").into());
        cfg.coff_symbols = 3;
        build_test_pe(&cfg)
    }

    struct TestElfSection {
        name: &'static str,
        sh_type: u32,
        data: Vec<u8>,
        entsize: u64,
        nobits: bool,
    }

    fn elf_sec(name: &'static str, sh_type: u32, data: &[u8], entsize: u64) -> TestElfSection {
        TestElfSection {
            name,
            sh_type,
            data: data.to_vec(),
            entsize,
            nobits: false,
        }
    }

    fn build_test_elf(is64: bool, be: bool, extra: &[TestElfSection]) -> Vec<u8> {
        let ehsize = if is64 { 64usize } else { 52usize };
        let shentsize = if is64 { 64usize } else { 40usize };
        let count = 2 + extra.len();
        let mut names: Vec<&str> = vec!["", ".shstrtab"];
        for s in extra {
            names.insert(names.len() - 1, s.name);
        }
        let mut shstr = vec![0u8];
        let mut name_offsets: Vec<u32> = vec![0];
        for n in names.iter().skip(1) {
            name_offsets.push(shstr.len() as u32);
            shstr.extend_from_slice(n.as_bytes());
            shstr.push(0);
        }
        let mut offsets = vec![0u64; count];
        let mut sizes = vec![0u64; count];
        let mut blob: Vec<u8> = Vec::new();
        let mut cur = ehsize as u64;
        for (idx, sec) in extra.iter().enumerate() {
            let i = idx + 1;
            if sec.nobits {
                offsets[i] = 0;
                sizes[i] = sec.data.len() as u64;
            } else if !sec.data.is_empty() {
                offsets[i] = cur;
                sizes[i] = sec.data.len() as u64;
                blob.extend_from_slice(&sec.data);
                cur += sec.data.len() as u64;
            }
        }
        let shstr_idx = count - 1;
        offsets[shstr_idx] = cur;
        sizes[shstr_idx] = shstr.len() as u64;
        blob.extend_from_slice(&shstr);
        cur += shstr.len() as u64;
        while !cur.is_multiple_of(8) {
            blob.push(0);
            cur += 1;
        }
        let shoff = cur;
        let total = shoff + count as u64 * shentsize as u64;
        let mut out = vec![0u8; total as usize];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = if is64 { 2 } else { 1 };
        out[5] = if be { 2 } else { 1 };
        out[6] = 1;
        if is64 {
            put_u16e(&mut out, 0x10, 2, be);
            put_u16e(&mut out, 0x12, 0x3e, be);
            put_u64e(&mut out, 0x28, shoff, be);
            put_u16e(&mut out, 0x3a, shentsize as u16, be);
            put_u16e(&mut out, 0x3c, count as u16, be);
            put_u16e(&mut out, 0x3e, shstr_idx as u16, be);
        } else {
            put_u16e(&mut out, 0x10, 2, be);
            put_u16e(&mut out, 0x12, 3, be);
            put_u32e(&mut out, 0x20, shoff as u32, be);
            put_u16e(&mut out, 0x2e, shentsize as u16, be);
            put_u16e(&mut out, 0x30, count as u16, be);
            put_u16e(&mut out, 0x32, shstr_idx as u16, be);
        }
        out[ehsize..ehsize + blob.len()].copy_from_slice(&blob);
        for i in 0..count {
            let h = shoff as usize + i * shentsize;
            let (name_off, sh_type, entsize) = if i == 0 {
                (0, 0, 0)
            } else if i == shstr_idx {
                (name_offsets[i], 3, 0)
            } else {
                let e = &extra[i - 1];
                (name_offsets[i], e.sh_type, e.entsize)
            };
            if is64 {
                put_u32e(&mut out, h, name_off, be);
                put_u32e(&mut out, h + 4, sh_type, be);
                put_u64e(&mut out, h + 24, offsets[i], be);
                put_u64e(&mut out, h + 32, sizes[i], be);
                put_u64e(&mut out, h + 56, entsize, be);
            } else {
                put_u32e(&mut out, h, name_off, be);
                put_u32e(&mut out, h + 4, sh_type, be);
                put_u32e(&mut out, h + 16, offsets[i] as u32, be);
                put_u32e(&mut out, h + 20, sizes[i] as u32, be);
                put_u32e(&mut out, h + 36, entsize as u32, be);
            }
        }
        out
    }

    fn elf_with_debug() -> Vec<u8> {
        let mut debuglink = b"../../secret/native-audit.debug\0".to_vec();
        debuglink.extend_from_slice(&[0u8; 4]);
        build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(".debug_info", 1, &[0u8; 32], 0),
                elf_sec(".debug_line", 1, &[0u8; 16], 0),
                elf_sec(".symtab", 2, &[0u8; 3 * 24], 24),
                elf_sec(".strtab", 3, &[0u8; 32], 0),
                elf_sec(".gnu_debuglink", 1, &debuglink, 0),
                elf_sec(".note.gnu.build-id", 7, &[0u8; 16], 0),
            ],
        )
    }

    #[test]
    fn native_candidate_extensions() {
        for yes in [
            "bin/app.exe",
            "lib/game.dll",
            "drivers/drv.sys",
            "lib/libdemo.so",
            "lib/libdemo.so.1",
            "lib/libdemo.so.1.2",
            "bin/app.elf",
            "bin/a.out",
            "lib/libfoo.dylib",
        ] {
            assert!(is_native_candidate(yes), "expected native candidate: {yes}");
        }
        for no in [
            "app.js",
            "lib/libdemo.so.txt",
            "lib/libdemo.so.x",
            "debug/app.pdb",
            "docs/readme.md",
            "bin/demo.txt",
            "bin/app.so.1x",
        ] {
            assert!(
                !is_native_candidate(no),
                "unexpected native candidate: {no}"
            );
        }
    }

    #[test]
    fn debug_path_sanitization_redacts_directories() {
        let (base, dirs) =
            sanitize_debug_path(concat!("C:\\", "Users", "\\alice\\private\\app.pdb"));
        assert_eq!(base, "app.pdb");
        assert!(dirs);
        assert!(!base.contains("alice") && !base.contains("Users"));
        let (base, dirs) = sanitize_debug_path("/home/alice/build/app.debug");
        assert_eq!(base, "app.debug");
        assert!(dirs);
        let (base, dirs) = sanitize_debug_path("app.pdb");
        assert_eq!(base, "app.pdb");
        assert!(!dirs);
        let (base, dirs) = sanitize_debug_path("../../x/");
        assert_eq!(base, "(unnamed)");
        assert!(dirs);
        let (base, dirs) = sanitize_debug_path("  \0 ");
        assert_eq!(base, "(empty)");
        assert!(!dirs);
        let long = format!("{}\\{}", "a".repeat(500), "p".repeat(500));
        let (base, dirs) = sanitize_debug_path(&long);
        assert_eq!(base.chars().count(), MAX_DEBUG_NAME_CHARS);
        assert!(dirs);
    }

    #[test]
    fn pe_debug_binary_reports_sections_symbols_and_redacted_pdb_path() {
        let bytes = pe_with_debug();
        let audit = audit_bytes("pe-debug", "app.exe", &bytes).unwrap();
        assert_eq!(audit.kind, NativeKind::Pe);
        assert_eq!(audit.sections, 3);
        assert_eq!(audit.debug_sections, 1);
        assert_eq!(audit.debug_refs, 1);
        assert!(audit.has_symbol_table);
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        assert_eq!(audit.findings.len(), 3);
        let rules: Vec<&str> = audit.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            rules,
            vec!["NREA-NATIVE-001", "NREA-NATIVE-002", "NREA-NATIVE-003"]
        );
        let pdb = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-002")
            .unwrap();
        assert_eq!(pdb.severity, Severity::High);
        assert_eq!(pdb.path, "app.exe");
        assert!(pdb.evidence.contains("'app.pdb'"), "{}", pdb.evidence);
        assert!(
            pdb.evidence.contains("directory components redacted"),
            "{}",
            pdb.evidence
        );
        let debug_text = format!("{:?}", audit);
        for needle in ["alice", "Users", "private\\\\app", "private/app"] {
            assert!(
                !debug_text.contains(needle),
                "leaked {needle}: {debug_text}"
            );
        }
        let sections = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-001")
            .unwrap();
        assert_eq!(sections.severity, Severity::Medium);
        assert!(
            sections.evidence.contains(".debug"),
            "{}",
            sections.evidence
        );
        let syms = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-003")
            .unwrap();
        assert!(syms.evidence.contains("3 symbol(s)"), "{}", syms.evidence);
    }

    #[test]
    fn pe32_and_nb10_records_are_supported() {
        let mut cfg = TestPe::clean(&[(".text", 32), (".rdata", 256)]);
        cfg.is64 = false;
        cfg.debug_path = Some(r"D:\build\out\legacy.pdb".into());
        cfg.debug_nb10 = true;
        let bytes = build_test_pe(&cfg);
        let audit = audit_bytes("pe32", "legacy.dll", &bytes).unwrap();
        assert_eq!(audit.kind, NativeKind::Pe);
        assert!(audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-NATIVE-002"));
        let pdb = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-002")
            .unwrap();
        assert!(pdb.evidence.contains("'legacy.pdb'"), "{}", pdb.evidence);
        assert!(!pdb.evidence.contains("D:\\"));
        assert!(!format!("{:?}", audit).contains("build\\out"));
    }

    #[test]
    fn clean_pe_has_no_findings() {
        let cfg = TestPe::clean(&[(".text", 64), (".rdata", 64)]);
        let bytes = build_test_pe(&cfg);
        let audit = audit_bytes("pe-clean", "clean.exe", &bytes).unwrap();
        assert!(audit.findings.is_empty(), "findings: {:?}", audit.findings);
        assert!(!audit.truncated);
        assert!(!audit.incomplete);
        assert_eq!(audit.sections, 2);
    }

    #[test]
    fn pe_bad_debug_directory_range_marks_incomplete() {
        let mut cfg = TestPe::clean(&[(".text", 32), (".debug", 32), (".rdata", 256)]);
        cfg.debug_path = Some("app.pdb".into());
        cfg.debug_rva_override = Some(0x9999_0000);
        let bytes = build_test_pe(&cfg);
        let audit = audit_bytes("pe-bad-dbg", "bad-debug.exe", &bytes).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("debug directory RVA")),
            "notes: {:?}",
            audit.notes
        );
        // Other metadata findings still survive.
        assert!(audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-NATIVE-001"));
        assert!(!audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-NATIVE-002"));
    }

    #[test]
    fn pe_section_cap_marks_truncated_and_incomplete() {
        let sections: Vec<(String, Vec<u8>)> =
            (0..100).map(|i| (format!("s{i}"), Vec::new())).collect();
        let cfg = TestPe {
            is64: true,
            sections,
            debug_path: None,
            debug_nb10: false,
            coff_symbols: 0,
            debug_rva_override: None,
        };
        let bytes = build_test_pe(&cfg);
        let audit = audit_bytes("pe-many", "many.exe", &bytes).unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert_eq!(audit.sections, MAX_PE_SECTIONS);
        assert!(audit.notes.iter().any(|n| n.contains("inspection capped")));
    }

    #[test]
    fn pe_corrupt_inputs_fail_closed() {
        let err = audit_bytes("pe-magic", "bad.exe", b"not a PE file at all").unwrap_err();
        assert!(err.contains("unrecognized magic"), "{err}");

        let err = audit_bytes("pe-mz-short", "short.exe", b"MZ").unwrap_err();
        assert!(err.contains("truncated PE image"), "{err}");

        let mut bad_sig = build_test_pe(&TestPe::clean(&[(".text", 16)]));
        bad_sig[0x40..0x44].copy_from_slice(b"PX\0\0");
        let err = audit_bytes("pe-sig", "badsig.exe", &bad_sig).unwrap_err();
        assert!(err.contains("missing PE signature"), "{err}");

        let mut bad_opt = build_test_pe(&TestPe::clean(&[(".text", 16)]));
        put_u16(&mut bad_opt, 0x58, 0x107);
        let err = audit_bytes("pe-opt", "rom.exe", &bad_opt).unwrap_err();
        assert!(
            err.contains("unsupported PE optional header magic"),
            "{err}"
        );

        let valid = build_test_pe(&TestPe::clean(&[(".text", 16)]));
        let err = audit_bytes("pe-trunc", "trunc.exe", &valid[..100]).unwrap_err();
        assert!(err.contains("truncated PE image"), "{err}");

        // Mutated/truncated PE bytes must never panic.
        for end in (0..=valid.len()).step_by(17) {
            let _ = audit_bytes("pe-mut", "mut.exe", &valid[..end]);
        }
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for round in 0..80usize {
            let mut next = || {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            };
            let mut data: Vec<u8> = (0..valid.len()).map(|_| next()).collect();
            data[..2].copy_from_slice(b"MZ");
            if round % 2 == 0 && data.len() > 0x40 {
                put_u32(&mut data, 0x3c, 0x40);
                data[0x40..0x44].copy_from_slice(b"PE\0\0");
            }
            let _ = audit_bytes("pe-fuzz", "fuzz.exe", &data);
        }
    }

    #[test]
    fn elf_debug_binary_reports_debug_sections_symtab_and_debuglink() {
        let bytes = elf_with_debug();
        let audit = audit_bytes("elf-debug", "app.so", &bytes).unwrap();
        assert_eq!(audit.kind, NativeKind::Elf);
        assert_eq!(audit.debug_sections, 2);
        assert_eq!(audit.debug_refs, 1);
        assert!(audit.has_symbol_table);
        assert!(audit.build_id);
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        let rules: Vec<&str> = audit.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            rules,
            vec!["NREA-NATIVE-001", "NREA-NATIVE-002", "NREA-NATIVE-004"]
        );
        let debug = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-001")
            .unwrap();
        assert!(debug.evidence.contains(".debug_info"), "{}", debug.evidence);
        assert!(debug.evidence.contains(".debug_line"), "{}", debug.evidence);
        let link = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-002")
            .unwrap();
        assert_eq!(link.severity, Severity::High);
        assert!(
            link.evidence.contains("'native-audit.debug'"),
            "{}",
            link.evidence
        );
        assert!(
            link.evidence.contains("directory components redacted"),
            "{}",
            link.evidence
        );
        let debug_text = format!("{:?}", audit);
        assert!(!debug_text.contains("secret"));
        let syms = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-004")
            .unwrap();
        assert!(
            syms.evidence.contains("3 symbol entries"),
            "{}",
            syms.evidence
        );
        assert!(syms.evidence.contains("'.strtab'"), "{}", syms.evidence);
    }

    #[test]
    fn stripped_elf_has_no_findings_and_build_id_is_not_a_finding() {
        let bytes = build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(".dynsym", 11, &[0u8; 48], 24),
                elf_sec(".dynstr", 3, b"\0printf\0", 0),
                elf_sec(".note.gnu.build-id", 7, &[0u8; 16], 0),
            ],
        );
        let audit = audit_bytes("elf-stripped", "stripped.so", &bytes).unwrap();
        assert!(audit.findings.is_empty(), "findings: {:?}", audit.findings);
        assert!(audit.build_id);
        assert!(!audit.has_symbol_table);
        assert!(!audit.truncated);
        assert!(!audit.incomplete);
    }

    #[test]
    fn elf32_big_endian_is_supported() {
        let bytes = build_test_elf(
            false,
            true,
            &[
                elf_sec(".text", 1, &[0x90; 8], 0),
                elf_sec(".debug_abbrev", 1, &[0u8; 12], 0),
            ],
        );
        let audit = audit_bytes("elf32be", "be.elf", &bytes).unwrap();
        assert_eq!(audit.kind, NativeKind::Elf);
        assert_eq!(audit.debug_sections, 1);
        assert!(audit
            .findings
            .iter()
            .any(|f| { f.rule_id == "NREA-NATIVE-001" && f.evidence.contains(".debug_abbrev") }));
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
    }

    #[test]
    fn elf_section_cap_marks_truncated_and_incomplete() {
        let extra: Vec<TestElfSection> = (0..MAX_ELF_SECTIONS + 1)
            .map(|_| TestElfSection {
                name: "s",
                sh_type: 1,
                data: Vec::new(),
                entsize: 0,
                nobits: false,
            })
            .collect();
        let bytes = build_test_elf(true, false, &extra);
        let audit = audit_bytes("elf-many", "many.elf", &bytes).unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert_eq!(audit.sections, MAX_ELF_SECTIONS);
        assert!(audit.notes.iter().any(|n| n.contains("inspection capped")));
    }

    #[test]
    fn elf_corrupt_and_unsupported_inputs_fail_closed() {
        let err = audit_bytes("elf-magic", "bad.so", b"not an ELF file").unwrap_err();
        assert!(err.contains("unrecognized magic"), "{err}");

        let mut short = vec![0u8; 8];
        short[..4].copy_from_slice(b"\x7fELF");
        let err = audit_bytes("elf-short", "short.so", &short).unwrap_err();
        assert!(err.contains("truncated ELF image"), "{err}");

        let mut bad_class = elf_with_debug();
        bad_class[4] = 9;
        let err = audit_bytes("elf-class", "class.so", &bad_class).unwrap_err();
        assert!(err.contains("unsupported ELF class"), "{err}");

        let mut bad_endian = elf_with_debug();
        bad_endian[5] = 9;
        let err = audit_bytes("elf-endian", "endian.so", &bad_endian).unwrap_err();
        assert!(err.contains("unsupported ELF data encoding"), "{err}");

        let mut bad_version = elf_with_debug();
        bad_version[6] = 2;
        let err = audit_bytes("elf-version", "version.so", &bad_version).unwrap_err();
        assert!(
            err.contains("unsupported ELF identification version"),
            "{err}"
        );

        let mut no_sections = elf_with_debug();
        put_u64e(&mut no_sections, 0x28, 0, false);
        let err = audit_bytes("elf-nosh", "nosh.elf", &no_sections).unwrap_err();
        assert!(err.contains("no section header table"), "{err}");

        let valid = elf_with_debug();
        let err = audit_bytes("elf-trunc", "trunc.elf", &valid[..40]).unwrap_err();
        assert!(err.contains("truncated ELF header"), "{err}");

        let mut bad_shstrndx = valid.clone();
        put_u16e(&mut bad_shstrndx, 0x3e, 0xffff, false);
        // Section 0 link is zero, so the extended shstrtab index resolves to 0.
        let audit = audit_bytes("elf-shstr0", "shstr0.elf", &bad_shstrndx).unwrap();
        assert!(audit.incomplete);
        assert!(audit.notes.iter().any(|n| n.contains("e_shstrndx=0")));

        let mut out_of_range = valid.clone();
        put_u16e(&mut out_of_range, 0x3e, 500, false);
        let err = audit_bytes("elf-shstridx", "idx.elf", &out_of_range).unwrap_err();
        assert!(err.contains("out of range"), "{err}");

        for end in (0..=valid.len()).step_by(23) {
            let _ = audit_bytes("elf-mut", "mut.elf", &valid[..end]);
        }
        let mut state: u64 = 0xD1B5_4A32_D192_ED03;
        for round in 0..80usize {
            let mut next = || {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            };
            let mut data: Vec<u8> = (0..valid.len()).map(|_| next()).collect();
            data[..4].copy_from_slice(b"\x7fELF");
            data[4] = if round % 2 == 0 { 2 } else { 1 };
            data[5] = 1;
            data[6] = 1;
            let _ = audit_bytes("elf-fuzz", "fuzz.elf", &data);
        }
    }

    #[test]
    fn mach_o_is_reported_as_unsupported() {
        let err =
            audit_bytes("macho", "lib.dylib", &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]).unwrap_err();
        assert!(err.contains("Mach-O"), "{err}");
    }

    #[test]
    fn oversized_native_file_is_rejected() {
        let dir = temp_dir("oversized");
        let path = dir.join("huge.exe");
        let file = File::create(&path).unwrap();
        file.set_len(MAX_NATIVE_BYTES + 1).unwrap();
        drop(file);
        let err = scan_native_file("huge.exe", &path).unwrap_err();
        assert!(err.contains("exceeds limit"), "{err}");
        let _ = fs::remove_dir_all(&dir);

        let dir = temp_dir("empty");
        let path = dir.join("empty.so");
        fs::write(&path, b"").unwrap();
        let err = scan_native_file("empty.so", &path).unwrap_err();
        assert!(err.contains("empty"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
