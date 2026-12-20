//! Built-in native binary (PE/ELF/Mach-O) metadata auditing.
//!
//! NREA inspects native executables, libraries, bundles, and object files
//! read-only with strict bounds and reports metadata-level debug exposure:
//! - debug sections in PE/ELF/Mach-O images (`NREA-NATIVE-001`),
//! - embedded debug file references: PE CodeView PDB paths and ELF
//!   `.gnu_debuglink` names (`NREA-NATIVE-002`; directory components are
//!   never echoed in evidence),
//! - PE COFF symbol tables (`NREA-NATIVE-003`),
//! - ELF `.symtab` symbol tables (`NREA-NATIVE-004`),
//! - Mach-O `LC_SYMTAB` symbol tables (`NREA-NATIVE-005`),
//! - PE export-directory exported symbol names (`NREA-NATIVE-006`, Low),
//! - ELF `.dynsym`/`.dynstr` defined exported symbol names (`NREA-NATIVE-007`,
//!   Low).
//!
//! Binaries are never executed, disassembled, decompiled, unpacked, signed,
//! or rewritten. Only headers, section tables, PE debug-directory CodeView
//! records, bounded PE export-directory tables and names, the ELF
//! section-name table (plus `.gnu_debuglink` content and bounded
//! `.dynsym`/`.dynstr` entries), and Mach-O load commands/section
//! headers/symbol-table metadata are read, each through bounded reads.
//! Corrupt, truncated, oversized, unsupported, or internally inconsistent
//! native candidates fail closed and mark the scan incomplete.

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
/// Hard cap on Mach-O load commands inspected per image/slice.
pub const MAX_MACHO_LOAD_COMMANDS: usize = 4096;
/// Hard cap on Mach-O sections inspected per image/slice.
pub const MAX_MACHO_SECTIONS: usize = 4096;
/// Hard cap on Mach-O load-command bytes read per image/slice.
pub const MAX_MACHO_LOAD_COMMAND_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap on architecture slices inspected in a fat/universal Mach-O.
pub const MAX_MACHO_FAT_ARCHS: usize = 32;
/// Cap on displayed section-name characters in evidence.
pub const MAX_SECTION_NAME_CHARS: usize = 64;
/// Cap on displayed debug file-name characters in evidence.
pub const MAX_DEBUG_NAME_CHARS: usize = 128;
/// Cap on section names listed in one finding's evidence.
pub const MAX_EVIDENCE_SECTION_NAMES: usize = 8;
/// Hard cap on PE exported names inspected per image.
pub const MAX_PE_EXPORT_NAMES: usize = 10_000;
/// Hard cap on PE export-directory declared bytes inspected per image.
pub const MAX_PE_EXPORT_DIR_BYTES: u64 = 4 * 1024 * 1024;
/// Hard cap on bytes read for one exported symbol name.
pub const MAX_EXPORT_NAME_READ_BYTES: u64 = 256;
/// Cap on exported symbol names shown in one finding's evidence.
pub const MAX_EXPORTED_NAMES_REPORTED: usize = 64;
/// Cap on displayed exported symbol name characters in evidence.
pub const MAX_EXPORT_NAME_CHARS: usize = 64;
/// Hard cap on ELF `.dynsym` symbols inspected per image.
pub const MAX_ELF_DYNSYM_SYMBOLS: usize = 20_000;
/// Hard cap on ELF `.dynstr` bytes read.
pub const MAX_ELF_DYNSTR_BYTES: u64 = 4 * 1024 * 1024;
/// Per-symbol bound for scanning a NUL-terminated name in `.dynstr` (prevents
/// quadratic CPU amplification from many symbols pointing into a huge no-NUL string).
pub const MAX_ELF_DYNSYM_NAME_SCAN_BYTES: usize = 4096;
/// Hard cap on ELF `.dynsym` section header entry size.
pub const MAX_ELF_DYNSYM_ENTSIZE: u64 = 256;

const MAX_SINGLE_READ_BYTES: usize = 8 * 1024 * 1024;
const MAX_COFF_NAME_READ_BYTES: u64 = 256;
const SHT_STRTAB: u32 = 3;
const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;
const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;

const REMEDIATION_DEBUG_SECTIONS: &str = "Rebuild release binaries without debug information (for example `gcc -O2 -s`, `strip --strip-debug`, or `strip -S`/`dsymutil`-less Xcode release builds) and archive symbols privately in a symbol store. See docs/native-hardening.md. NREA reports exposure only and does not rewrite binaries.";
const REMEDIATION_DEBUG_PATH: &str = "Remove embedded PDB/debug file references from release binaries (omit MSVC `/DEBUG`/`/Zi` in release links, strip debug sections, or use `/PDBALTPATH` only when the reference is intentional). Keep symbol files in a private symbol store outside the public artifact.";
const REMEDIATION_SYMBOLS: &str = "Strip the symbol table from release binaries (omit MSVC `/DEBUG`, link with `-s`/`strip`, or strip Mach-O binaries with `strip -S`/`strip -x` and keep dSYMs private) and archive symbols privately. Symbols raise reverse-engineering effort when removed but do not make native code unreadable.";
const REMEDIATION_EXPORTED_SYMBOLS: &str = "Limit exported symbol names to the intentional public API surface: on PE export only public functions (for example with a module-definition `.def` file or explicit `__declspec(dllexport)`) and avoid exporting internal helpers; on ELF compile with `-fvisibility=hidden` and mark only public API as `visibility(\"default\")`, then strip unneeded metadata. Exported names are advisory metadata, not secrets; see docs/native-hardening.md and docs/native-auditing.md.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeKind {
    Pe,
    Elf,
    MachO,
}

impl NativeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NativeKind::Pe => "PE",
            NativeKind::Elf => "ELF",
            NativeKind::MachO => "Mach-O",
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
    /// Number of defined/exported symbol names observed in bounded export
    /// metadata (PE export directory or ELF `.dynsym`).
    pub exported_symbols: usize,
    pub build_id: bool,
    /// True when a Mach-O `LC_CODE_SIGNATURE` load command is present.
    pub has_code_signature: bool,
    /// Number of successfully inspected architecture slices for a fat Mach-O.
    pub fat_slices: usize,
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
            exported_symbols: 0,
            build_id: false,
            has_code_signature: false,
            fat_slices: 0,
        }
    }
}

fn macos_bundle_slot(normalized: &str) -> bool {
    let Some((parent, name)) = normalized.rsplit_once('/') else {
        return false;
    };
    !name.is_empty()
        && !name.contains('.')
        && (parent == "contents/macos" || parent.ends_with(".app/contents/macos"))
}

pub fn is_native_candidate(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let file = normalized.rsplit('/').next().unwrap_or(&normalized);
    if macos_bundle_slot(&normalized)
        || file.ends_with(".exe")
        || file.ends_with(".dll")
        || file.ends_with(".sys")
        || file.ends_with(".elf")
        || file == "a.out"
        || file.ends_with(".so")
        || file.ends_with(".dylib")
        || file.ends_with(".macho")
        || file.ends_with(".bundle")
        || file.ends_with(".o")
        || file.ends_with(".out")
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

/// Sanitize a binary exported-symbol name for evidence. Symbol names are
/// binary metadata, not secrets, but path separators, drive/namespace colons,
/// and control characters are stripped and the displayed length is capped.
fn sanitize_export_symbol_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\' && *c != ':')
        .take(MAX_EXPORT_NAME_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "(unnamed)".to_string()
    } else {
        cleaned.to_string()
    }
}

fn export_name_list(names: &[String], total: usize) -> String {
    let shown: Vec<String> = names
        .iter()
        .take(MAX_EXPORTED_NAMES_REPORTED)
        .map(|n| format!("'{n}'"))
        .collect();
    let shown_count = shown.len();
    let shown = shown.join(", ");
    let extra = total.saturating_sub(shown_count);
    if extra > 0 {
        format!("{shown}, ... (+{extra} more)")
    } else {
        shown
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

fn is_macho_debug_section_name(lower: &str) -> bool {
    lower.starts_with("__debug")
        || lower.starts_with("__zdebug")
        || lower.starts_with(".debug")
        || lower.starts_with(".zdebug")
        || lower == "__dwarf"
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

#[derive(Debug)]
struct PeExportSummary {
    library_name: String,
    ordinal_base: u32,
    num_functions: u32,
    num_names: u32,
    names: Vec<String>,
}

fn pe_rva_to_file_span(sections: &[PeSection], rva: u32, len: u64) -> Result<u64, String> {
    let section = sections
        .iter()
        .find(|s| s.contains_rva(rva))
        .ok_or_else(|| format!("RVA 0x{rva:x} is not mapped by any inspected section"))?;
    let offset = section.rva_to_offset(rva).ok_or_else(|| {
        format!(
            "RVA 0x{rva:x} has no file-backed data in section '{}'",
            section.name
        )
    })?;
    let delta = rva
        .checked_sub(section.virtual_address)
        .ok_or_else(|| format!("RVA 0x{rva:x} underflows section '{}'", section.name))?
        as u64;
    let end = delta
        .checked_add(len)
        .ok_or_else(|| format!("PE export range at RVA 0x{rva:x} overflows"))?;
    if end > section.raw_size as u64 {
        return Err(format!(
            "PE export range at RVA 0x{rva:x} ({len} bytes) lies outside section '{}' raw data ({} bytes)",
            section.name, section.raw_size
        ));
    }
    Ok(offset)
}

fn read_pe_rva_bytes(
    file: &mut File,
    file_len: u64,
    sections: &[PeSection],
    rva: u32,
    len: usize,
) -> Result<Vec<u8>, String> {
    if len > MAX_SINGLE_READ_BYTES {
        return Err(format!("internal read bound exceeded ({len} bytes)"));
    }
    let offset = pe_rva_to_file_span(sections, rva, len as u64)?;
    read_at(file, offset, len, file_len)
}

/// Returns `(bytes_without_nul, terminated, hit_read_cap)`.
fn read_pe_rva_cstr(
    file: &mut File,
    file_len: u64,
    sections: &[PeSection],
    rva: u32,
) -> Result<(Vec<u8>, bool, bool), String> {
    let section = sections
        .iter()
        .find(|s| s.contains_rva(rva))
        .ok_or_else(|| format!("RVA 0x{rva:x} is not mapped by any inspected section"))?;
    let offset = section.rva_to_offset(rva).ok_or_else(|| {
        format!(
            "RVA 0x{rva:x} has no file-backed data in section '{}'",
            section.name
        )
    })?;
    let delta = rva
        .checked_sub(section.virtual_address)
        .ok_or_else(|| format!("RVA 0x{rva:x} underflows section '{}'", section.name))?
        as u64;
    let available = (section.raw_size as u64).saturating_sub(delta);
    let file_available = file_len.saturating_sub(offset);
    let read_len = available
        .min(file_available)
        .min(MAX_EXPORT_NAME_READ_BYTES);
    if read_len == 0 {
        return Err(format!("RVA 0x{rva:x} has no file-backed bytes"));
    }
    let data = read_at(file, offset, read_len as usize, file_len)?;
    if let Some(nul) = data.iter().position(|&b| b == 0) {
        Ok((data[..nul].to_vec(), true, false))
    } else {
        let cap_hit = available > read_len || file_available > read_len;
        Ok((data, false, cap_hit))
    }
}

fn parse_pe_export_directory(
    file: &mut File,
    file_len: u64,
    sections: &[PeSection],
    export_rva: u32,
    export_size: u32,
    audit: &mut NativeAudit,
) -> Option<PeExportSummary> {
    if export_size as u64 > MAX_PE_EXPORT_DIR_BYTES {
        audit.truncated = true;
        audit.incomplete = true;
        audit.notes.push(format!(
            "PE export directory declares {export_size} bytes; inspection capped at {MAX_PE_EXPORT_DIR_BYTES} bytes and the oversized export directory was not inspected"
        ));
        return None;
    }
    if export_size < 40 {
        audit.incomplete = true;
        audit.notes.push(format!(
            "PE export directory size {export_size} is smaller than the 40-byte IMAGE_EXPORT_DIRECTORY header"
        ));
        return None;
    }
    let dir_off = match pe_rva_to_file_span(sections, export_rva, 40) {
        Ok(off) => off,
        Err(e) => {
            audit.incomplete = true;
            audit
                .notes
                .push(format!("PE export directory could not be mapped: {e}"));
            return None;
        }
    };
    let header = match read_at(file, dir_off, 40, file_len) {
        Ok(h) => h,
        Err(e) => {
            audit.incomplete = true;
            audit
                .notes
                .push(format!("PE export directory could not be read: {e}"));
            return None;
        }
    };
    let name_rva = le_u32(&header, 12).unwrap_or(0);
    let ordinal_base = le_u32(&header, 16).unwrap_or(0);
    let num_functions = le_u32(&header, 20).unwrap_or(0);
    let num_names = le_u32(&header, 24).unwrap_or(0);
    let addr_functions = le_u32(&header, 28).unwrap_or(0);
    let addr_names = le_u32(&header, 32).unwrap_or(0);
    let addr_ordinals = le_u32(&header, 36).unwrap_or(0);

    let library_name = if name_rva == 0 {
        audit.incomplete = true;
        audit
            .notes
            .push("PE export directory has no library name RVA".into());
        "(unnamed)".to_string()
    } else {
        match read_pe_rva_cstr(file, file_len, sections, name_rva) {
            Ok((bytes, true, _)) => {
                if bytes.is_empty() {
                    audit.incomplete = true;
                    audit
                        .notes
                        .push("PE export directory library name is empty".into());
                    "(unnamed)".to_string()
                } else {
                    sanitize_export_symbol_name(&String::from_utf8_lossy(&bytes))
                }
            }
            Ok((_, false, cap_hit)) => {
                audit.incomplete = true;
                if cap_hit {
                    audit.truncated = true;
                    audit.notes.push(format!(
                        "PE export directory library name exceeds the {MAX_EXPORT_NAME_READ_BYTES}-byte read bound"
                    ));
                } else {
                    audit
                        .notes
                        .push("PE export directory library name is not NUL-terminated".into());
                }
                "(unnamed)".to_string()
            }
            Err(e) => {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "PE export directory library name could not be read: {e}"
                ));
                "(unnamed)".to_string()
            }
        }
    };

    if num_functions > 0 {
        if addr_functions == 0 {
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE export directory declares {num_functions} exported function(s) but AddressOfFunctions is zero"
            ));
        } else {
            match (num_functions as u64).checked_mul(4) {
                Some(table_len) => {
                    if let Err(e) = pe_rva_to_file_span(sections, addr_functions, table_len) {
                        audit.incomplete = true;
                        audit.notes.push(format!(
                            "PE export function address table could not be validated: {e}"
                        ));
                    }
                }
                None => {
                    audit.incomplete = true;
                    audit
                        .notes
                        .push("PE export function address table size overflow".into());
                }
            }
        }
    }

    let mut names: Vec<String> = Vec::new();
    if num_names > 0 {
        if addr_names == 0 || addr_ordinals == 0 {
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE export directory declares {num_names} exported name(s) but its name or ordinal table RVA is zero"
            ));
        } else {
            let declared_names = num_names as usize;
            let limit = if declared_names > MAX_PE_EXPORT_NAMES {
                audit.truncated = true;
                audit.incomplete = true;
                audit.notes.push(format!(
                    "PE export directory declares {declared_names} exported name(s); inspection capped at {MAX_PE_EXPORT_NAMES}"
                ));
                MAX_PE_EXPORT_NAMES
            } else {
                declared_names
            };
            let names_data = match limit
                .checked_mul(4)
                .map(|len| read_pe_rva_bytes(file, file_len, sections, addr_names, len))
            {
                Some(Ok(data)) => Some(data),
                Some(Err(e)) => {
                    audit.incomplete = true;
                    audit
                        .notes
                        .push(format!("PE export name table could not be read: {e}"));
                    None
                }
                None => {
                    audit.incomplete = true;
                    audit
                        .notes
                        .push("PE export name table size overflow".into());
                    None
                }
            };
            let ordinals_data = match limit
                .checked_mul(2)
                .map(|len| read_pe_rva_bytes(file, file_len, sections, addr_ordinals, len))
            {
                Some(Ok(data)) => Some(data),
                Some(Err(e)) => {
                    audit.incomplete = true;
                    audit
                        .notes
                        .push(format!("PE export ordinal table could not be read: {e}"));
                    None
                }
                None => {
                    audit.incomplete = true;
                    audit
                        .notes
                        .push("PE export ordinal table size overflow".into());
                    None
                }
            };
            if let (Some(names_data), Some(ordinals_data)) = (names_data, ordinals_data) {
                let mut bad_names = 0usize;
                let mut bad_ordinals = 0usize;
                let mut name_cap_hits = 0usize;
                for i in 0..limit {
                    let entry_rva = le_u32(&names_data, i * 4).unwrap_or(0);
                    let ordinal = le_u16(&ordinals_data, i * 2).unwrap_or(0) as u32;
                    if ordinal >= num_functions {
                        bad_ordinals += 1;
                    }
                    if entry_rva == 0 {
                        bad_names += 1;
                        continue;
                    }
                    match read_pe_rva_cstr(file, file_len, sections, entry_rva) {
                        Ok((bytes, true, _)) => {
                            if bytes.is_empty() {
                                bad_names += 1;
                            } else {
                                names.push(sanitize_export_symbol_name(&String::from_utf8_lossy(
                                    &bytes,
                                )));
                            }
                        }
                        Ok((_, false, cap_hit)) => {
                            bad_names += 1;
                            if cap_hit {
                                name_cap_hits += 1;
                                audit.truncated = true;
                            }
                        }
                        Err(_) => {
                            bad_names += 1;
                        }
                    }
                }
                if bad_names > 0 {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "PE export name table contains {bad_names} unreadable, empty, or unterminated exported symbol name(s)"
                    ));
                }
                if name_cap_hits > 0 {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "PE exported symbol name exceeds the {MAX_EXPORT_NAME_READ_BYTES}-byte read bound"
                    ));
                }
                if bad_ordinals > 0 {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "PE export ordinal table contains {bad_ordinals} out-of-range ordinal(s)"
                    ));
                }
            }
        }
    }
    audit.exported_symbols = names.len();
    Some(PeExportSummary {
        library_name,
        ordinal_base,
        num_functions,
        num_names,
        names,
    })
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
    let (export_rva, export_size) = if avail_dirs > 0 {
        let rva = le_u32(&opt, dir_start)
            .ok_or_else(|| "truncated PE optional header: missing export directory".to_string())?;
        let size = le_u32(&opt, dir_start + 4)
            .ok_or_else(|| "truncated PE optional header: missing export directory".to_string())?;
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
            debug_section_bytes = debug_section_bytes.saturating_add(s.raw_size as u64);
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

    if export_rva != 0 || export_size != 0 {
        if export_rva == 0 || export_size == 0 {
            audit.incomplete = true;
            audit.notes.push(format!(
                "PE export directory has inconsistent RVA 0x{export_rva:x} and size {export_size}"
            ));
        } else if let Some(exp) = parse_pe_export_directory(
            file,
            file_len,
            &sections,
            export_rva,
            export_size,
            &mut audit,
        ) {
            if !exp.names.is_empty() {
                audit.findings.push(native_finding(
                    "NREA-NATIVE-006",
                    "PE export directory exposes exported symbol names",
                    Severity::Low,
                    rel,
                    format!(
                        "PE export directory '{}' declares {} exported name(s) (ordinal base {}, {} exported function(s)): {}. Exported symbol names expose internal function/API naming and ease reverse engineering; this is advisory metadata, not a secret.",
                        exp.library_name,
                        exp.num_names,
                        exp.ordinal_base,
                        exp.num_functions,
                        export_name_list(&exp.names, exp.names.len())
                    ),
                    REMEDIATION_EXPORTED_SYMBOLS,
                ));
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
    sh_type: u32,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

#[derive(Debug)]
struct ElfDynsymSummary {
    declared_symbols: u64,
    defined_exports: usize,
    names: Vec<String>,
}

fn parse_elf_dynsym(
    file: &mut File,
    file_len: u64,
    is64: bool,
    be: bool,
    sections: &[ElfSection],
    dynsym_index: usize,
    audit: &mut NativeAudit,
) -> Option<ElfDynsymSummary> {
    let sym = &sections[dynsym_index];
    if sym.sh_type != SHT_DYNSYM {
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section '.dynsym' has unexpected type {} (expected SHT_DYNSYM)",
            sym.sh_type
        ));
        return None;
    }
    let min_entsize = if is64 { 24u64 } else { 16u64 };
    if sym.entsize < min_entsize || sym.entsize > MAX_ELF_DYNSYM_ENTSIZE {
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section '.dynsym' has malformed entry size {} (expected {min_entsize}..={MAX_ELF_DYNSYM_ENTSIZE})",
            sym.entsize
        ));
        return None;
    }
    if sym.offset.checked_add(sym.size).map(|end| end <= file_len) != Some(true) {
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section '.dynsym' data range (offset {}, size {}) lies outside file length {file_len}",
            sym.offset, sym.size
        ));
        return None;
    }
    if !sym.size.is_multiple_of(sym.entsize) {
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section '.dynsym' size {} is not a multiple of its {}-byte entry size",
            sym.size, sym.entsize
        ));
    }
    let declared_symbols = sym.size / sym.entsize;
    let limit = if declared_symbols > MAX_ELF_DYNSYM_SYMBOLS as u64 {
        audit.truncated = true;
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section '.dynsym' declares {declared_symbols} symbol(s); inspection capped at {MAX_ELF_DYNSYM_SYMBOLS}"
        ));
        MAX_ELF_DYNSYM_SYMBOLS as u64
    } else {
        declared_symbols
    };
    let table_len = match limit.checked_mul(sym.entsize) {
        Some(len) if len <= MAX_SINGLE_READ_BYTES as u64 => len as usize,
        _ => {
            audit.incomplete = true;
            audit
                .notes
                .push("ELF section '.dynsym' table size overflow or exceeds read bound".into());
            return None;
        }
    };
    let table = match read_at(file, sym.offset, table_len, file_len) {
        Ok(data) => data,
        Err(e) => {
            audit.incomplete = true;
            audit
                .notes
                .push(format!("ELF section '.dynsym' could not be read: {e}"));
            return None;
        }
    };

    let link = sym.link as usize;
    if link == 0 || link >= sections.len() {
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section '.dynsym' links to invalid string table section index {}",
            sym.link
        ));
        return None;
    }
    let dynstr = &sections[link];
    if dynstr.sh_type != SHT_STRTAB {
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section '.dynsym' links to section '{}' with unexpected type {} (expected SHT_STRTAB)",
            dynstr.name, dynstr.sh_type
        ));
        return None;
    }
    if dynstr.size == 0 {
        audit.incomplete = true;
        audit
            .notes
            .push("ELF section '.dynstr' linked by '.dynsym' is empty".into());
        return None;
    }
    if dynstr
        .offset
        .checked_add(dynstr.size)
        .map(|end| end <= file_len)
        != Some(true)
    {
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section '.dynstr' data range (offset {}, size {}) lies outside file length {file_len}",
            dynstr.offset, dynstr.size
        ));
        return None;
    }
    let str_read_len = if dynstr.size > MAX_ELF_DYNSTR_BYTES {
        audit.truncated = true;
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section '.dynstr' size {} exceeds limit {MAX_ELF_DYNSTR_BYTES} bytes; names beyond the limit were not read",
            dynstr.size
        ));
        MAX_ELF_DYNSTR_BYTES as usize
    } else {
        dynstr.size as usize
    };
    let strtab = match read_at(file, dynstr.offset, str_read_len, file_len) {
        Ok(data) => data,
        Err(e) => {
            audit.incomplete = true;
            audit
                .notes
                .push(format!("ELF section '.dynstr' could not be read: {e}"));
            return None;
        }
    };

    let stride = sym.entsize as usize;
    let mut names: Vec<String> = Vec::new();
    let mut defined_exports = 0usize;
    let mut bad_names = 0usize;
    for i in 0..limit as usize {
        let entry = &table[i * stride..i * stride + min_entsize as usize];
        let (st_name, st_info, st_shndx) = if is64 {
            (
                read_u32(entry, 0, be).unwrap_or(0),
                entry[4],
                read_u16(entry, 6, be).unwrap_or(0),
            )
        } else {
            (
                read_u32(entry, 0, be).unwrap_or(0),
                entry[12],
                read_u16(entry, 14, be).unwrap_or(0),
            )
        };
        let bind = st_info >> 4;
        // Only defined global/weak symbols are dynamic exports; local
        // symbols and SHN_UNDEF imports are skipped.
        if (bind != 1 && bind != 2) || st_shndx == 0 {
            continue;
        }
        let name_off = st_name as usize;
        if name_off == 0 || name_off >= strtab.len() {
            bad_names += 1;
            continue;
        }
        let slice = &strtab[name_off..];
        let scan = &slice[..slice.len().min(MAX_ELF_DYNSYM_NAME_SCAN_BYTES)];
        let Some(nul) = scan.iter().position(|&b| b == 0) else {
            bad_names += 1;
            continue;
        };
        if nul == 0 {
            bad_names += 1;
            continue;
        }
        let sanitized = sanitize_export_symbol_name(&String::from_utf8_lossy(&slice[..nul]));
        if names.len() < MAX_EXPORTED_NAMES_REPORTED {
            names.push(sanitized);
        }
        defined_exports += 1;
    }
    if bad_names > 0 {
        audit.incomplete = true;
        audit.notes.push(format!(
            "ELF section '.dynsym' contains {bad_names} defined exported symbol(s) with unreadable, empty, or unterminated names"
        ));
    }
    Some(ElfDynsymSummary {
        declared_symbols,
        defined_exports,
        names,
    })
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
            sh_type: raw.sh_type,
            offset: raw.offset,
            size: raw.size,
            link: raw.link,
            entsize: raw.entsize,
        });
    }
    audit.sections = sections.len();

    let mut debug_section_names: Vec<String> = Vec::new();
    let mut debug_section_bytes: u64 = 0;
    for s in &sections {
        if is_debug_section_name(&s.name.to_ascii_lowercase()) {
            debug_section_names.push(s.name.clone());
            debug_section_bytes = debug_section_bytes.saturating_add(s.size);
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

    if let Some(dynsym_index) = sections
        .iter()
        .position(|s| s.name.eq_ignore_ascii_case(".dynsym") && s.size > 0)
    {
        if let Some(exports) = parse_elf_dynsym(
            file,
            file_len,
            is64,
            be,
            &sections,
            dynsym_index,
            &mut audit,
        ) {
            if exports.defined_exports > 0 {
                audit.exported_symbols = exports.defined_exports;
                audit.findings.push(native_finding(
                    "NREA-NATIVE-007",
                    "ELF dynamic symbol table exposes defined exported symbol names",
                    Severity::Low,
                    rel,
                    format!(
                        "ELF section '.dynsym' declares {} dynamic symbol(s), of which {} defined exported symbol(s) (global/weak, non-UND) are named: {}. Exported symbol names expose internal function/API naming and ease reverse engineering; this is advisory metadata, not a secret.",
                        exports.declared_symbols,
                        exports.defined_exports,
                        export_name_list(&exports.names, exports.defined_exports)
                    ),
                    REMEDIATION_EXPORTED_SYMBOLS,
                ));
            }
        }
    }

    let mut debug_refs: Vec<DebugRef> = Vec::new();
    for section in sections
        .iter()
        .filter(|s| s.name.eq_ignore_ascii_case(".gnu_debuglink"))
    {
        if section.size == 0 {
            // An empty debuglink carries no companion name. The rest of the
            // image can still be audited; record the diagnostic without
            // treating the scan as incomplete.
            audit.notes.push(
                "ELF section '.gnu_debuglink' is empty; no separate debug file is named".into(),
            );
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
            audit.notes.push(
                "ELF section '.gnu_debuglink' contains an empty debug file name; no separate debug file is named"
                    .into(),
            );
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

// ---------------------------------------------------------------------------
// Mach-O metadata parsing (thin and fat/universal, 32/64-bit, LE/BE)
// ---------------------------------------------------------------------------

const MACHO_HEADER_32_SIZE: usize = 28;
const MACHO_HEADER_64_SIZE: usize = 32;
const MACHO_MAX_KNOWN_FILETYPE: u32 = 12;
const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1b;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const S_ZEROFILL: u32 = 0x1;
const S_GB_ZEROFILL: u32 = 0xc;
const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MachoFlavor {
    Thin { is64: bool, be: bool },
    Fat { is64: bool, be: bool },
}

fn macho_magic(probe: &[u8]) -> Option<MachoFlavor> {
    match probe {
        [0xce, 0xfa, 0xed, 0xfe] => Some(MachoFlavor::Thin {
            is64: false,
            be: false,
        }),
        [0xcf, 0xfa, 0xed, 0xfe] => Some(MachoFlavor::Thin {
            is64: true,
            be: false,
        }),
        [0xfe, 0xed, 0xfa, 0xce] => Some(MachoFlavor::Thin {
            is64: false,
            be: true,
        }),
        [0xfe, 0xed, 0xfa, 0xcf] => Some(MachoFlavor::Thin {
            is64: true,
            be: true,
        }),
        [0xca, 0xfe, 0xba, 0xbe] => Some(MachoFlavor::Fat {
            is64: false,
            be: true,
        }),
        [0xbe, 0xba, 0xfe, 0xca] => Some(MachoFlavor::Fat {
            is64: false,
            be: false,
        }),
        [0xca, 0xfe, 0xba, 0xbf] => Some(MachoFlavor::Fat {
            is64: true,
            be: true,
        }),
        [0xbf, 0xba, 0xfe, 0xca] => Some(MachoFlavor::Fat {
            is64: true,
            be: false,
        }),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct MachoSymtabInfo {
    nsyms: u32,
    nlist_size: u64,
    table_bytes: u64,
    strsize: u64,
}

#[derive(Debug, Default)]
struct MachoSliceAudit {
    sections: usize,
    debug_section_names: Vec<String>,
    debug_section_bytes: u64,
    symtab: Option<MachoSymtabInfo>,
    build_id: bool,
    has_code_signature: bool,
    truncated: bool,
    incomplete: bool,
    notes: Vec<String>,
    slice_index: Option<usize>,
}

fn macho_slice_read(
    file: &mut File,
    base: u64,
    rel_off: u64,
    len: usize,
    slice_len: u64,
    file_len: u64,
) -> Result<Vec<u8>, String> {
    let end = rel_off
        .checked_add(len as u64)
        .ok_or_else(|| "Mach-O offset overflow".to_string())?;
    if end > slice_len {
        return Err(format!(
            "truncated Mach-O data: expected {len} bytes at slice offset {rel_off}, slice length {slice_len}"
        ));
    }
    let abs = base
        .checked_add(rel_off)
        .ok_or_else(|| "Mach-O absolute offset overflow".to_string())?;
    read_at(file, abs, len, file_len)
}

fn parse_macho_slice(
    file: &mut File,
    base: u64,
    slice_len: u64,
    is64: bool,
    be: bool,
    file_len: u64,
) -> Result<MachoSliceAudit, String> {
    let header_size = if is64 {
        MACHO_HEADER_64_SIZE
    } else {
        MACHO_HEADER_32_SIZE
    };
    if slice_len < header_size as u64 {
        return Err(format!(
            "truncated Mach-O header: expected {header_size} bytes, slice length {slice_len}"
        ));
    }
    let h = macho_slice_read(file, base, 0, header_size, slice_len, file_len)?;
    let filetype = read_u32(&h, 12, be)
        .ok_or_else(|| "malformed Mach-O header: missing filetype".to_string())?;
    let ncmds = read_u32(&h, 16, be)
        .ok_or_else(|| "malformed Mach-O header: missing load command count".to_string())?;
    let sizeofcmds = read_u32(&h, 20, be)
        .ok_or_else(|| "malformed Mach-O header: missing load command size".to_string())?;
    let _flags =
        read_u32(&h, 24, be).ok_or_else(|| "malformed Mach-O header: missing flags".to_string())?;
    if filetype == 0 {
        return Err("malformed Mach-O header: filetype 0 is invalid".into());
    }
    let header_end = header_size as u64;
    let cmds_end = header_end
        .checked_add(sizeofcmds as u64)
        .ok_or_else(|| "Mach-O load command range overflow".to_string())?;
    if cmds_end > slice_len {
        return Err(format!(
            "truncated Mach-O load commands: header declares {sizeofcmds} bytes at offset {header_end}, slice length {slice_len}"
        ));
    }
    let mut audit = MachoSliceAudit::default();
    if filetype > MACHO_MAX_KNOWN_FILETYPE {
        audit.incomplete = true;
        audit.notes.push(format!(
            "Mach-O header declares unrecognized filetype {filetype}"
        ));
    }
    let mut capped_commands = false;
    let mut command_limit = ncmds as usize;
    if command_limit > MAX_MACHO_LOAD_COMMANDS {
        audit.truncated = true;
        audit.incomplete = true;
        audit.notes.push(format!(
            "Mach-O declares {ncmds} load commands; inspection capped at {MAX_MACHO_LOAD_COMMANDS}"
        ));
        command_limit = MAX_MACHO_LOAD_COMMANDS;
        capped_commands = true;
    }
    let declared_cmd_bytes = sizeofcmds as usize;
    let read_len = declared_cmd_bytes.min(MAX_MACHO_LOAD_COMMAND_BYTES);
    if declared_cmd_bytes > MAX_MACHO_LOAD_COMMAND_BYTES {
        audit.truncated = true;
        audit.incomplete = true;
        audit.notes.push(format!(
            "Mach-O load commands size {sizeofcmds} bytes exceeds limit {MAX_MACHO_LOAD_COMMAND_BYTES} bytes; commands beyond the limit were not read"
        ));
        capped_commands = true;
    }
    let cmds = if read_len > 0 {
        macho_slice_read(file, base, header_end, read_len, slice_len, file_len)?
    } else {
        Vec::new()
    };
    let mut cursor = 0usize;
    let mut parsed_cmds = 0usize;
    let mut section_budget = MAX_MACHO_SECTIONS;
    let mut stopped = false;
    for i in 0..command_limit {
        if cursor
            .checked_add(8)
            .map(|end| end > read_len)
            .unwrap_or(true)
        {
            if !capped_commands || cursor < read_len {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "Mach-O load command #{i} lies beyond the inspected command bytes"
                ));
            }
            stopped = true;
            break;
        }
        let cmd = read_u32(&cmds, cursor, be)
            .ok_or_else(|| "malformed Mach-O load command header".to_string())?;
        let cmdsize = read_u32(&cmds, cursor + 4, be)
            .ok_or_else(|| "malformed Mach-O load command size".to_string())?;
        if cmdsize < 8 || !cmdsize.is_multiple_of(4) {
            audit.incomplete = true;
            audit.notes.push(format!(
                "Mach-O load command #{i} has invalid size {cmdsize}"
            ));
            stopped = true;
            break;
        }
        let cmdsize_usize = cmdsize as usize;
        let cmd_end = cursor
            .checked_add(cmdsize_usize)
            .ok_or_else(|| "Mach-O load command size overflow".to_string())?;
        if cmd_end as u64 > sizeofcmds as u64 {
            audit.incomplete = true;
            audit.notes.push(format!(
                "Mach-O load command #{i} (cmd 0x{cmd:x}) size {cmdsize} exceeds declared load-command bytes {sizeofcmds}"
            ));
            stopped = true;
            break;
        }
        if cmd_end > read_len {
            if !capped_commands {
                audit.truncated = true;
                audit.incomplete = true;
                audit.notes.push(format!(
                    "Mach-O load command #{i} (cmd 0x{cmd:x}) lies beyond the inspected command bytes"
                ));
            }
            stopped = true;
            break;
        }
        let body = &cmds[cursor..cmd_end];
        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                let is_seg64 = cmd == LC_SEGMENT_64;
                let seg_header_size = if is_seg64 { 72usize } else { 56usize };
                let sect_size = if is_seg64 { 80usize } else { 68usize };
                if body.len() < seg_header_size {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "Mach-O load command #{i} (segment) is shorter than {seg_header_size} bytes"
                    ));
                    stopped = true;
                    break;
                }
                let seg_raw = String::from_utf8_lossy(trim_nul(&body[8..24])).into_owned();
                let seg_lower = seg_raw.to_ascii_lowercase();
                let seg_name = sanitize_section_name(&seg_raw);
                let (fileoff, filesize, nsects) = if is_seg64 {
                    (
                        read_u64(body, 40, be)
                            .ok_or_else(|| "malformed Mach-O segment command".to_string())?,
                        read_u64(body, 48, be)
                            .ok_or_else(|| "malformed Mach-O segment command".to_string())?,
                        read_u32(body, 64, be)
                            .ok_or_else(|| "malformed Mach-O segment command".to_string())?,
                    )
                } else {
                    (
                        read_u32(body, 32, be)
                            .ok_or_else(|| "malformed Mach-O segment command".to_string())?
                            as u64,
                        read_u32(body, 36, be)
                            .ok_or_else(|| "malformed Mach-O segment command".to_string())?
                            as u64,
                        read_u32(body, 48, be)
                            .ok_or_else(|| "malformed Mach-O segment command".to_string())?,
                    )
                };
                if filesize > 0 {
                    let seg_end = fileoff.checked_add(filesize);
                    if seg_end.map(|end| end > slice_len).unwrap_or(true) {
                        audit.incomplete = true;
                        audit.notes.push(format!(
                            "Mach-O segment '{seg_name}' file range (offset {fileoff}, size {filesize}) lies outside slice length {slice_len}"
                        ));
                    }
                }
                let max_fit = (body.len() - seg_header_size) / sect_size;
                let declared_nsects = nsects as usize;
                if declared_nsects > max_fit {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "Mach-O segment '{seg_name}' declares {nsects} sections that do not fit in its load command"
                    ));
                }
                let mut inspect_count = declared_nsects.min(max_fit);
                if inspect_count > section_budget {
                    audit.truncated = true;
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "Mach-O declares more than {MAX_MACHO_SECTIONS} sections; inspection capped at {MAX_MACHO_SECTIONS}"
                    ));
                    inspect_count = section_budget;
                }
                section_budget -= inspect_count;
                audit.sections += inspect_count;
                for j in 0..inspect_count {
                    let s_off = seg_header_size + j * sect_size;
                    let s = &body[s_off..s_off + sect_size];
                    let sect_raw = String::from_utf8_lossy(trim_nul(&s[0..16])).into_owned();
                    let sect_seg_raw = String::from_utf8_lossy(trim_nul(&s[16..32])).into_owned();
                    let sect_name = sanitize_section_name(&sect_raw);
                    let name_lower = sect_raw.to_ascii_lowercase();
                    let sect_seg_lower = sect_seg_raw.to_ascii_lowercase();
                    let (size, offset, flags) = if is_seg64 {
                        (
                            read_u64(s, 40, be)
                                .ok_or_else(|| "malformed Mach-O section header".to_string())?,
                            read_u32(s, 48, be)
                                .ok_or_else(|| "malformed Mach-O section header".to_string())?
                                as u64,
                            read_u32(s, 64, be)
                                .ok_or_else(|| "malformed Mach-O section header".to_string())?,
                        )
                    } else {
                        (
                            read_u32(s, 36, be)
                                .ok_or_else(|| "malformed Mach-O section header".to_string())?
                                as u64,
                            read_u32(s, 40, be)
                                .ok_or_else(|| "malformed Mach-O section header".to_string())?
                                as u64,
                            read_u32(s, 56, be)
                                .ok_or_else(|| "malformed Mach-O section header".to_string())?,
                        )
                    };
                    let section_type = flags & 0xff;
                    let zerofill = matches!(
                        section_type,
                        S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
                    );
                    if !zerofill && size > 0 {
                        let end = offset.checked_add(size);
                        if end.map(|e| e > slice_len).unwrap_or(true) {
                            audit.incomplete = true;
                            audit.notes.push(format!(
                                "Mach-O section '{sect_name}' data range (offset {offset}, size {size}) lies outside slice length {slice_len}"
                            ));
                        }
                    }
                    if seg_lower == "__dwarf"
                        || sect_seg_lower == "__dwarf"
                        || is_macho_debug_section_name(&name_lower)
                    {
                        audit.debug_section_names.push(sect_name);
                        audit.debug_section_bytes = audit.debug_section_bytes.saturating_add(size);
                    }
                }
            }
            LC_SYMTAB => {
                if body.len() < 24 {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "Mach-O load command #{i} (LC_SYMTAB) is shorter than 24 bytes"
                    ));
                    stopped = true;
                    break;
                }
                let symoff = read_u32(body, 8, be)
                    .ok_or_else(|| "malformed Mach-O LC_SYMTAB".to_string())?
                    as u64;
                let nsyms = read_u32(body, 12, be)
                    .ok_or_else(|| "malformed Mach-O LC_SYMTAB".to_string())?;
                let stroff = read_u32(body, 16, be)
                    .ok_or_else(|| "malformed Mach-O LC_SYMTAB".to_string())?
                    as u64;
                let strsize = read_u32(body, 20, be)
                    .ok_or_else(|| "malformed Mach-O LC_SYMTAB".to_string())?;
                let nlist_size = if is64 { 16u64 } else { 12u64 };
                let table_bytes = (nsyms as u64).checked_mul(nlist_size);
                if nsyms > 0 {
                    match table_bytes {
                        Some(bytes) => {
                            let end = symoff.checked_add(bytes);
                            if end.map(|e| e > slice_len).unwrap_or(true) {
                                audit.incomplete = true;
                                audit.notes.push(format!(
                                    "Mach-O LC_SYMTAB symbol range (offset {symoff}, {nsyms} symbols, {bytes} bytes) lies outside slice length {slice_len}"
                                ));
                            }
                        }
                        None => {
                            audit.incomplete = true;
                            audit
                                .notes
                                .push("Mach-O LC_SYMTAB symbol table size overflow".into());
                        }
                    }
                }
                if strsize > 0 {
                    let end = stroff.checked_add(strsize as u64);
                    if end.map(|e| e > slice_len).unwrap_or(true) {
                        audit.incomplete = true;
                        audit.notes.push(format!(
                            "Mach-O LC_SYMTAB string table range (offset {stroff}, size {strsize}) lies outside slice length {slice_len}"
                        ));
                    }
                }
                if nsyms > 0 {
                    let info = MachoSymtabInfo {
                        nsyms,
                        nlist_size,
                        table_bytes: table_bytes.unwrap_or(0),
                        strsize: strsize as u64,
                    };
                    match &mut audit.symtab {
                        Some(existing) => {
                            existing.nsyms = existing.nsyms.saturating_add(info.nsyms);
                            existing.table_bytes =
                                existing.table_bytes.saturating_add(info.table_bytes);
                            existing.strsize = existing.strsize.saturating_add(info.strsize);
                            existing.nlist_size = info.nlist_size;
                        }
                        None => audit.symtab = Some(info),
                    }
                }
            }
            LC_UUID => {
                if body.len() < 24 {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "Mach-O load command #{i} (LC_UUID) is shorter than 24 bytes"
                    ));
                } else {
                    audit.build_id = true;
                }
            }
            LC_CODE_SIGNATURE => {
                if body.len() < 16 {
                    audit.incomplete = true;
                    audit.notes.push(format!(
                        "Mach-O load command #{i} (LC_CODE_SIGNATURE) is shorter than 16 bytes"
                    ));
                } else {
                    let dataoff = read_u32(body, 8, be)
                        .ok_or_else(|| "malformed Mach-O LC_CODE_SIGNATURE".to_string())?
                        as u64;
                    let datasize = read_u32(body, 12, be)
                        .ok_or_else(|| "malformed Mach-O LC_CODE_SIGNATURE".to_string())?
                        as u64;
                    if datasize > 0 {
                        let end = dataoff.checked_add(datasize);
                        if end.map(|e| e > slice_len).unwrap_or(true) {
                            audit.incomplete = true;
                            audit.notes.push(format!(
                                "Mach-O LC_CODE_SIGNATURE range (offset {dataoff}, size {datasize}) lies outside slice length {slice_len}"
                            ));
                        }
                    }
                    audit.has_code_signature = true;
                }
            }
            _ => {}
        }
        parsed_cmds += 1;
        cursor = cmd_end;
    }
    if !stopped
        && !capped_commands
        && parsed_cmds == ncmds as usize
        && cursor as u64 != sizeofcmds as u64
    {
        audit.incomplete = true;
        audit.notes.push(format!(
            "Mach-O load commands cover {cursor} of {sizeofcmds} declared bytes"
        ));
    }
    Ok(audit)
}

fn build_macho_audit(
    rel: &str,
    slices: &[MachoSliceAudit],
    is_fat: bool,
    mut audit: NativeAudit,
) -> NativeAudit {
    let mut debug_names: Vec<String> = Vec::new();
    let mut debug_bytes: u64 = 0;
    let mut symtab_nsyms: u64 = 0;
    let mut symtab_table_bytes: u64 = 0;
    let mut symtab_strsize: u64 = 0;
    let mut symtab_nlist_size: u64 = 0;
    let mut symtab_slices: usize = 0;
    for (idx, slice) in slices.iter().enumerate() {
        audit.truncated = audit.truncated || slice.truncated;
        audit.incomplete = audit.incomplete || slice.incomplete;
        let slice_label = slice.slice_index.unwrap_or(idx);
        for note in &slice.notes {
            if is_fat {
                audit
                    .notes
                    .push(format!("Mach-O slice #{slice_label}: {note}"));
            } else {
                audit.notes.push(note.clone());
            }
        }
        audit.sections += slice.sections;
        audit.build_id = audit.build_id || slice.build_id;
        audit.has_code_signature = audit.has_code_signature || slice.has_code_signature;
        debug_names.extend(slice.debug_section_names.iter().cloned());
        debug_bytes = debug_bytes.saturating_add(slice.debug_section_bytes);
        if let Some(sym) = &slice.symtab {
            symtab_slices += 1;
            symtab_nsyms = symtab_nsyms.saturating_add(sym.nsyms as u64);
            symtab_table_bytes = symtab_table_bytes.saturating_add(sym.table_bytes);
            symtab_strsize = symtab_strsize.saturating_add(sym.strsize);
            symtab_nlist_size = sym.nlist_size;
        }
    }
    if is_fat {
        audit.fat_slices = slices.len();
    }
    audit.debug_sections = debug_names.len();
    let subject = if is_fat {
        format!("Mach-O universal binary ({} slice(s))", slices.len())
    } else {
        "Mach-O image".to_string()
    };
    if !debug_names.is_empty() {
        audit.findings.push(native_finding(
            "NREA-NATIVE-001",
            "Debug sections present in Mach-O binary",
            Severity::Medium,
            rel,
            format!(
                "{subject} contains {} debug section(s) ({debug_bytes} bytes total): {}.",
                debug_names.len(),
                section_list(&debug_names)
            ),
            REMEDIATION_DEBUG_SECTIONS,
        ));
    }
    if symtab_slices > 0 {
        audit.has_symbol_table = true;
        let slice_note = if is_fat && symtab_slices > 1 {
            format!(" across {symtab_slices} slice(s)")
        } else {
            String::new()
        };
        audit.findings.push(native_finding(
            "NREA-NATIVE-005",
            "Mach-O symbol table present (unstripped symbols)",
            Severity::Medium,
            rel,
            format!(
                "Mach-O LC_SYMTAB declares {symtab_nsyms} symbol(s){slice_note} ({symtab_table_bytes} bytes at {symtab_nlist_size} bytes per entry) and a {symtab_strsize}-byte string table; symbol names are not read."
            ),
            REMEDIATION_SYMBOLS,
        ));
    }
    sort_findings(&mut audit.findings);
    audit
}

fn parse_macho_thin(
    rel: &str,
    file: &mut File,
    file_len: u64,
    is64: bool,
    be: bool,
) -> Result<NativeAudit, String> {
    let slice = parse_macho_slice(file, 0, file_len, is64, be, file_len)?;
    let audit = NativeAudit::new(NativeKind::MachO);
    Ok(build_macho_audit(rel, &[slice], false, audit))
}

fn parse_fat_macho(
    rel: &str,
    file: &mut File,
    file_len: u64,
    is64_fat: bool,
    be: bool,
) -> Result<NativeAudit, String> {
    if file_len < 8 {
        return Err("truncated fat Mach-O header: shorter than 8 bytes".into());
    }
    let hdr = read_at(file, 0, 8, file_len)?;
    let nfat = read_u32(&hdr, 4, be)
        .ok_or_else(|| "malformed fat Mach-O header: missing slice count".to_string())?;
    if nfat == 0 {
        return Err("malformed fat Mach-O: zero architecture slices declared".into());
    }
    let entry_size: u64 = if is64_fat { 32 } else { 20 };
    let declared_bytes = (nfat as u64)
        .checked_mul(entry_size)
        .ok_or_else(|| "fat Mach-O architecture table size overflow".to_string())?;
    let table_end = 8u64
        .checked_add(declared_bytes)
        .ok_or_else(|| "fat Mach-O architecture table offset overflow".to_string())?;
    if table_end > file_len {
        return Err(format!(
            "truncated fat Mach-O architecture table: {nfat} slice(s) of {entry_size} bytes lie outside file length {file_len}"
        ));
    }
    let mut audit = NativeAudit::new(NativeKind::MachO);
    let inspect = (nfat as usize).min(MAX_MACHO_FAT_ARCHS);
    if nfat as usize > MAX_MACHO_FAT_ARCHS {
        audit.truncated = true;
        audit.incomplete = true;
        audit.notes.push(format!(
            "fat Mach-O declares {nfat} architecture slices; inspection capped at {MAX_MACHO_FAT_ARCHS}"
        ));
    }
    let table_len = inspect * entry_size as usize;
    let table = read_at(file, 8, table_len, file_len)?;
    let mut slices: Vec<MachoSliceAudit> = Vec::new();
    for i in 0..inspect {
        let e = &table[i * entry_size as usize..(i + 1) * entry_size as usize];
        let cputype =
            read_u32(e, 0, be).ok_or_else(|| "malformed fat Mach-O slice entry".to_string())?;
        let (offset, size) = if is64_fat {
            (
                read_u64(e, 8, be).ok_or_else(|| "malformed fat Mach-O slice entry".to_string())?,
                read_u64(e, 16, be)
                    .ok_or_else(|| "malformed fat Mach-O slice entry".to_string())?,
            )
        } else {
            (
                read_u32(e, 8, be).ok_or_else(|| "malformed fat Mach-O slice entry".to_string())?
                    as u64,
                read_u32(e, 12, be).ok_or_else(|| "malformed fat Mach-O slice entry".to_string())?
                    as u64,
            )
        };
        let slice_end = offset.checked_add(size);
        if size == 0 || slice_end.map(|end| end > file_len).unwrap_or(true) {
            audit.incomplete = true;
            audit.notes.push(format!(
                "fat Mach-O slice #{i} (cputype 0x{cputype:x}) range (offset {offset}, size {size}) lies outside file length {file_len}"
            ));
            continue;
        }
        if offset < table_end {
            audit.incomplete = true;
            audit.notes.push(format!(
                "fat Mach-O slice #{i} (cputype 0x{cputype:x}) starts inside the fat header table (offset {offset}, table ends at {table_end})"
            ));
            continue;
        }
        let probe = read_at(file, offset, 4, file_len)?;
        let (slice_is64, slice_be) = match macho_magic(&probe) {
            Some(MachoFlavor::Thin { is64, be }) => (is64, be),
            Some(MachoFlavor::Fat { .. }) => {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "fat Mach-O slice #{i} (cputype 0x{cputype:x}) is itself a fat/universal header; nested fat slices are not inspected"
                ));
                continue;
            }
            None => {
                audit.incomplete = true;
                audit.notes.push(format!(
                    "fat Mach-O slice #{i} (cputype 0x{cputype:x}) does not start with a Mach-O magic"
                ));
                continue;
            }
        };
        match parse_macho_slice(file, offset, size, slice_is64, slice_be, file_len) {
            Ok(mut slice) => {
                slice.slice_index = Some(i);
                slices.push(slice);
            }
            Err(e) => {
                audit.incomplete = true;
                audit
                    .notes
                    .push(format!("fat Mach-O slice #{i} could not be inspected: {e}"));
            }
        }
    }
    Ok(build_macho_audit(rel, &slices, true, audit))
}

/// Audit a native PE/ELF/Mach-O file on disk. Returns an error when the file
/// is empty, over the size limit, unreadable, or fails header validation;
/// per-image inconsistencies and bounds are recorded in `NativeAudit.notes`
/// and set `incomplete`/`truncated`.
pub fn scan_native_file(native_rel: &str, native_abs: &Path) -> Result<NativeAudit, String> {
    let (mut file, size, probe) = open_native(native_abs)?;
    inspect_open_file(native_rel, &mut file, size, &probe)
}

fn looks_like_git_or_hg_bundle(probe: &[u8], native_abs: &Path) -> bool {
    if probe.starts_with(b"HG10") || probe.starts_with(b"HG20") {
        return true;
    }
    if probe.starts_with(b"# v") {
        let mut file = match File::open(native_abs) {
            Ok(file) => file,
            Err(_) => return false,
        };
        let mut header = [0u8; 16];
        if file.read_exact(&mut header).is_err() {
            return false;
        }
        return header.starts_with(b"# v2 git bundle\n")
            || header.starts_with(b"# v3 git bundle\n");
    }
    false
}

fn native_magic_present(probe: &[u8]) -> bool {
    probe.starts_with(b"MZ") || probe.starts_with(b"\x7fELF") || macho_magic(probe).is_some()
}

pub(crate) fn scan_candidate(
    native_rel: &str,
    native_abs: &Path,
) -> Result<Option<NativeAudit>, String> {
    let normalized = native_rel.replace('\\', "/").to_ascii_lowercase();
    let file_name = normalized.rsplit('/').next().unwrap_or(&normalized);
    if macos_bundle_slot(&normalized) {
        let (mut file, size, probe) = open_native(native_abs)?;
        if macho_magic(&probe).is_none() {
            return Ok(None);
        }
        return inspect_open_file(native_rel, &mut file, size, &probe).map(Some);
    }
    // `.out` is a common text suffix for compiler/analyzer expected output.
    // Only `a.out` and files with native magic are treated as native candidates.
    if file_name.ends_with(".out") && file_name != "a.out" {
        let (_file, _size, probe) = open_native(native_abs)?;
        if !native_magic_present(&probe) {
            return Ok(None);
        }
    }
    if file_name.ends_with(".bundle") {
        let (_file, _size, probe) = open_native(native_abs)?;
        if looks_like_git_or_hg_bundle(&probe, native_abs) {
            return Ok(None);
        }
    }
    scan_native_file(native_rel, native_abs).map(Some)
}

fn open_native(native_abs: &Path) -> Result<(File, u64, Vec<u8>), String> {
    let mut file = File::open(native_abs).map_err(|e| format!("open native binary: {e}"))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("stat native binary: {e}"))?;
    if !metadata.is_file() {
        return Err("native binary path is not a regular file".into());
    }
    let size = metadata.len();
    let probe = read_at(&mut file, 0, size.min(4) as usize, size)?;
    Ok((file, size, probe))
}

fn inspect_open_file(
    native_rel: &str,
    file: &mut File,
    file_len: u64,
    probe: &[u8],
) -> Result<NativeAudit, String> {
    if file_len == 0 {
        return Err("native binary file is empty".into());
    }
    if file_len > MAX_NATIVE_BYTES {
        return Err(format!(
            "native binary file size {file_len} bytes exceeds limit {MAX_NATIVE_BYTES} bytes"
        ));
    }
    if probe.starts_with(b"MZ") {
        return parse_pe(native_rel, file, file_len);
    }
    if probe.starts_with(b"\x7fELF") {
        return parse_elf(native_rel, file, file_len);
    }
    if let Some(flavor) = macho_magic(probe) {
        return match flavor {
            MachoFlavor::Thin { is64, be } => {
                parse_macho_thin(native_rel, file, file_len, is64, be)
            }
            MachoFlavor::Fat { is64, be } => parse_fat_macho(native_rel, file, file_len, is64, be),
        };
    }
    Err(format!(
        "not a readable PE/ELF/Mach-O native binary: unrecognized magic bytes {probe:02x?}"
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
        export_names: Option<Vec<String>>,
        export_library: String,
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
                export_names: None,
                export_library: "demo.dll".into(),
            }
        }
    }

    fn build_test_pe_export_section(va: u32, library: &str, names: &[String]) -> Vec<u8> {
        let n = names.len();
        let funcs_off = 40usize;
        let names_off = funcs_off + n * 4;
        let ords_off = names_off + n * 4;
        let mut strings_off = ords_off + n * 2;
        let lib_bytes = library.as_bytes();
        let name_rva = va + strings_off as u32;
        strings_off += lib_bytes.len() + 1;
        let mut name_rvas = Vec::with_capacity(n);
        for name in names {
            name_rvas.push(va + strings_off as u32);
            strings_off += name.len() + 1;
        }
        let mut data = vec![0u8; strings_off];
        put_u32(&mut data, 12, name_rva);
        put_u32(&mut data, 16, 1);
        put_u32(&mut data, 20, n as u32);
        put_u32(&mut data, 24, n as u32);
        put_u32(&mut data, 28, va + funcs_off as u32);
        put_u32(&mut data, 32, va + names_off as u32);
        put_u32(&mut data, 36, va + ords_off as u32);
        for (i, rva) in name_rvas.iter().enumerate() {
            put_u32(&mut data, funcs_off + i * 4, va);
            put_u32(&mut data, names_off + i * 4, *rva);
            put_u16(&mut data, ords_off + i * 2, i as u16);
        }
        let lib_off = name_rva as usize - va as usize;
        data[lib_off..lib_off + lib_bytes.len()].copy_from_slice(lib_bytes);
        for (i, name) in names.iter().enumerate() {
            let bytes = name.as_bytes();
            let off = name_rvas[i] as usize - va as usize;
            data[off..off + bytes.len()].copy_from_slice(bytes);
        }
        data
    }

    fn build_test_pe(cfg: &TestPe) -> Vec<u8> {
        let is64 = cfg.is64;
        let opt_size = if is64 { 240usize } else { 224usize };
        let dir_start = if is64 { 112usize } else { 96usize };
        let nrva_off = if is64 { 108usize } else { 92usize };
        let mut sections_spec: Vec<(String, Vec<u8>)> = cfg
            .sections
            .iter()
            .map(|(n, data)| (n.clone(), data.clone()))
            .collect();
        let mut export_rva = 0u32;
        let mut export_size = 0u32;
        if let Some(names) = &cfg.export_names {
            let edata_idx = sections_spec.len();
            let va = 0x1000 + (edata_idx as u32) * 0x1000;
            let data = build_test_pe_export_section(va, &cfg.export_library, names);
            export_rva = va;
            export_size = data.len() as u32;
            sections_spec.push((".edata".to_string(), data));
        }
        let nsec = sections_spec.len();
        let header_size = align_up(0x40 + 4 + 20 + opt_size + nsec * 40, 0x200);
        let mut contents: Vec<Vec<u8>> =
            sections_spec.iter().map(|(_, data)| data.clone()).collect();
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
        let rdata_idx = sections_spec.iter().position(|(n, _)| n == ".rdata");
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
        if export_rva != 0 || export_size != 0 {
            put_u32(&mut out, opt + dir_start, export_rva);
            put_u32(&mut out, opt + dir_start + 4, export_size);
        }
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
            let name = sections_spec[i].0.as_bytes();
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

    fn pe_section_raw_ptr(bytes: &[u8], name: &str) -> usize {
        let coff = 0x44usize;
        let nsec = le_u16(bytes, coff + 2).unwrap() as usize;
        let opt_size = le_u16(bytes, coff + 16).unwrap() as usize;
        let sec_table = coff + 20 + opt_size;
        for i in 0..nsec {
            let h = sec_table + i * 40;
            if trim_nul(&bytes[h..h + 8]) == name.as_bytes() {
                return le_u32(bytes, h + 20).unwrap() as usize;
            }
        }
        panic!("section {name} not found");
    }

    fn pe_export_dir_entry_off(is64: bool) -> usize {
        let dir_start = if is64 { 112usize } else { 96usize };
        0x58 + dir_start
    }

    struct TestElfSection {
        name: &'static str,
        sh_type: u32,
        data: Vec<u8>,
        entsize: u64,
        link: Option<u32>,
        nobits: bool,
    }

    fn elf_sec(name: &'static str, sh_type: u32, data: &[u8], entsize: u64) -> TestElfSection {
        TestElfSection {
            name,
            sh_type,
            data: data.to_vec(),
            entsize,
            link: None,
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
            let (name_off, sh_type, entsize, link) = if i == 0 {
                (0, 0, 0, 0)
            } else if i == shstr_idx {
                (name_offsets[i], 3, 0, 0)
            } else {
                let e = &extra[i - 1];
                let link = e.link.unwrap_or_else(|| {
                    if e.sh_type == SHT_DYNSYM {
                        extra
                            .iter()
                            .position(|s| s.name == ".dynstr")
                            .map(|p| (p + 1) as u32)
                            .unwrap_or(0)
                    } else {
                        0
                    }
                });
                (name_offsets[i], e.sh_type, e.entsize, link)
            };
            if is64 {
                put_u32e(&mut out, h, name_off, be);
                put_u32e(&mut out, h + 4, sh_type, be);
                put_u64e(&mut out, h + 24, offsets[i], be);
                put_u64e(&mut out, h + 32, sizes[i], be);
                put_u32e(&mut out, h + 40, link, be);
                put_u64e(&mut out, h + 56, entsize, be);
            } else {
                put_u32e(&mut out, h, name_off, be);
                put_u32e(&mut out, h + 4, sh_type, be);
                put_u32e(&mut out, h + 16, offsets[i] as u32, be);
                put_u32e(&mut out, h + 20, sizes[i] as u32, be);
                put_u32e(&mut out, h + 24, link, be);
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

    /// Build ELF64 `.dynsym`/`.dynstr` contents from `(name, bind, type, shndx)`
    /// tuples. `bind` 0=local, 1=global, 2=weak; `shndx` 0=SHN_UNDEF.
    fn elf64_dynsym_data(symbols: &[(&str, u8, u8, u16)]) -> (Vec<u8>, Vec<u8>) {
        let mut strtab = vec![0u8];
        let mut table = Vec::new();
        for (name, bind, typ, shndx) in symbols {
            let name_off = if name.is_empty() {
                0u32
            } else {
                let off = strtab.len() as u32;
                strtab.extend_from_slice(name.as_bytes());
                strtab.push(0);
                off
            };
            let mut b = vec![0u8; 24];
            put_u32(&mut b, 0, name_off);
            b[4] = (bind << 4) | typ;
            put_u16(&mut b, 6, *shndx);
            put_u64e(&mut b, 8, 0x1000, false);
            table.extend_from_slice(&b);
        }
        (table, strtab)
    }

    fn elf_dynsym_with_symbols(symbols: &[(&str, u8, u8, u16)]) -> Vec<u8> {
        let (table, strtab) = elf64_dynsym_data(symbols);
        build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(".dynsym", SHT_DYNSYM, &table, 24),
                elf_sec(".dynstr", SHT_STRTAB, &strtab, 0),
                elf_sec(".note.gnu.build-id", 7, &[0u8; 16], 0),
            ],
        )
    }

    struct TestMachOSection {
        name: &'static str,
        size: u32,
        zerofill: bool,
    }

    struct TestMachOSegment {
        name: &'static str,
        sections: Vec<TestMachOSection>,
    }

    fn macho_sec(name: &'static str, size: u32) -> TestMachOSection {
        TestMachOSection {
            name,
            size,
            zerofill: false,
        }
    }

    fn macho_seg(name: &'static str, sections: Vec<TestMachOSection>) -> TestMachOSegment {
        TestMachOSegment { name, sections }
    }

    struct TestMachoCfg {
        is64: bool,
        be: bool,
        filetype: u32,
        segments: Vec<TestMachOSegment>,
        symtab: Option<(u32, u32)>,
        uuid: bool,
        code_signature: bool,
        ncmds_override: Option<u32>,
        sizeofcmds_override: Option<u32>,
        symoff_override: Option<u32>,
        section_offset_override: Option<u32>,
    }

    fn write_name16(buf: &mut [u8], off: usize, name: &str) {
        let bytes = name.as_bytes();
        let n = bytes.len().min(16);
        buf[off..off + n].copy_from_slice(&bytes[..n]);
    }

    fn build_test_macho(cfg: &TestMachoCfg) -> Vec<u8> {
        let header_size = if cfg.is64 { 32usize } else { 28usize };
        let seg_header = if cfg.is64 { 72usize } else { 56usize };
        let sect_size = if cfg.is64 { 80usize } else { 68usize };
        let mut cmd_sizes: Vec<usize> = Vec::new();
        for seg in &cfg.segments {
            cmd_sizes.push(seg_header + seg.sections.len() * sect_size);
        }
        if cfg.symtab.is_some() {
            cmd_sizes.push(24);
        }
        if cfg.uuid {
            cmd_sizes.push(24);
        }
        if cfg.code_signature {
            cmd_sizes.push(16);
        }
        let ncmds = cmd_sizes.len() as u32;
        let sizeofcmds: usize = cmd_sizes.iter().sum();
        let data_start = align_up(header_size + sizeofcmds, 16);
        let mut places: Vec<Vec<(u32, bool)>> = Vec::new();
        let mut seg_ranges: Vec<(u32, u32)> = Vec::new();
        let mut cursor = data_start;
        for seg in &cfg.segments {
            let mut seg_places = Vec::new();
            let mut min_off: Option<u32> = None;
            let mut max_end: u32 = 0;
            for sec in &seg.sections {
                if sec.zerofill || sec.size == 0 {
                    seg_places.push((0, sec.zerofill));
                } else {
                    let off = cursor as u32;
                    cursor += sec.size as usize;
                    seg_places.push((off, false));
                    min_off = Some(match min_off {
                        Some(m) => m.min(off),
                        None => off,
                    });
                    max_end = max_end.max(off + sec.size);
                }
            }
            let range = match min_off {
                Some(min) => (min, max_end - min),
                None => (0, 0),
            };
            seg_ranges.push(range);
            places.push(seg_places);
        }
        let nlist_size = if cfg.is64 { 16usize } else { 12usize };
        let (symoff, nsyms, stroff, strsize) = if let Some((n, s)) = cfg.symtab {
            let so = cursor;
            cursor += n as usize * nlist_size;
            let sto = cursor;
            cursor += s as usize;
            (so as u32, n, sto as u32, s)
        } else {
            (0, 0, 0, 0)
        };
        let (cs_off, cs_size) = if cfg.code_signature {
            let o = cursor;
            cursor += 16;
            (o as u32, 16u32)
        } else {
            (0, 0)
        };
        let mut out = vec![0u8; cursor];
        let magic: [u8; 4] = match (cfg.is64, cfg.be) {
            (false, false) => [0xce, 0xfa, 0xed, 0xfe],
            (true, false) => [0xcf, 0xfa, 0xed, 0xfe],
            (false, true) => [0xfe, 0xed, 0xfa, 0xce],
            (true, true) => [0xfe, 0xed, 0xfa, 0xcf],
        };
        out[0..4].copy_from_slice(&magic);
        put_u32e(&mut out, 4, 0x0100_0007, cfg.be);
        put_u32e(&mut out, 8, 3, cfg.be);
        put_u32e(&mut out, 12, cfg.filetype, cfg.be);
        put_u32e(&mut out, 16, cfg.ncmds_override.unwrap_or(ncmds), cfg.be);
        put_u32e(
            &mut out,
            20,
            cfg.sizeofcmds_override.unwrap_or(sizeofcmds as u32),
            cfg.be,
        );
        put_u32e(&mut out, 24, 0, cfg.be);
        if cfg.is64 {
            put_u32e(&mut out, 28, 0, cfg.be);
        }
        let mut off = header_size;
        for (si, seg) in cfg.segments.iter().enumerate() {
            let cmd = if cfg.is64 { LC_SEGMENT_64 } else { LC_SEGMENT };
            put_u32e(&mut out, off, cmd, cfg.be);
            put_u32e(&mut out, off + 4, cmd_sizes[si] as u32, cfg.be);
            write_name16(&mut out, off + 8, seg.name);
            let (fileoff, filesize) = seg_ranges[si];
            if cfg.is64 {
                put_u64e(&mut out, off + 40, fileoff as u64, cfg.be);
                put_u64e(&mut out, off + 48, filesize as u64, cfg.be);
                put_u32e(&mut out, off + 64, seg.sections.len() as u32, cfg.be);
            } else {
                put_u32e(&mut out, off + 32, fileoff, cfg.be);
                put_u32e(&mut out, off + 36, filesize, cfg.be);
                put_u32e(&mut out, off + 48, seg.sections.len() as u32, cfg.be);
            }
            let mut so = off + seg_header;
            for (ci, sec) in seg.sections.iter().enumerate() {
                let (mut sec_off, zerofill) = places[si][ci];
                if si == 0 && ci == 0 {
                    if let Some(ov) = cfg.section_offset_override {
                        sec_off = ov;
                    }
                }
                write_name16(&mut out, so, sec.name);
                write_name16(&mut out, so + 16, seg.name);
                if cfg.is64 {
                    put_u64e(&mut out, so + 40, sec.size as u64, cfg.be);
                    put_u32e(&mut out, so + 48, sec_off, cfg.be);
                    put_u32e(
                        &mut out,
                        so + 64,
                        if zerofill { S_ZEROFILL } else { 0 },
                        cfg.be,
                    );
                } else {
                    put_u32e(&mut out, so + 36, sec.size, cfg.be);
                    put_u32e(&mut out, so + 40, sec_off, cfg.be);
                    put_u32e(
                        &mut out,
                        so + 56,
                        if zerofill { S_ZEROFILL } else { 0 },
                        cfg.be,
                    );
                }
                so += sect_size;
            }
            off += cmd_sizes[si];
        }
        if cfg.symtab.is_some() {
            put_u32e(&mut out, off, LC_SYMTAB, cfg.be);
            put_u32e(&mut out, off + 4, 24, cfg.be);
            put_u32e(
                &mut out,
                off + 8,
                cfg.symoff_override.unwrap_or(symoff),
                cfg.be,
            );
            put_u32e(&mut out, off + 12, nsyms, cfg.be);
            put_u32e(&mut out, off + 16, stroff, cfg.be);
            put_u32e(&mut out, off + 20, strsize, cfg.be);
            off += 24;
        }
        if cfg.uuid {
            put_u32e(&mut out, off, LC_UUID, cfg.be);
            put_u32e(&mut out, off + 4, 24, cfg.be);
            for (k, b) in out[off + 8..off + 24].iter_mut().enumerate() {
                *b = k as u8;
            }
            off += 24;
        }
        if cfg.code_signature {
            put_u32e(&mut out, off, LC_CODE_SIGNATURE, cfg.be);
            put_u32e(&mut out, off + 4, 16, cfg.be);
            put_u32e(&mut out, off + 8, cs_off, cfg.be);
            put_u32e(&mut out, off + 12, cs_size, cfg.be);
            off += 16;
        }
        debug_assert_eq!(off, header_size + sizeofcmds);
        out
    }

    fn build_test_fat(slices: &[(u32, Vec<u8>)], is64_fat: bool, be: bool) -> Vec<u8> {
        let entry_size = if is64_fat { 32usize } else { 20usize };
        let table_end = 8 + slices.len() * entry_size;
        let first_off = align_up(table_end, 0x1000);
        let mut offsets = Vec::new();
        let mut cur = first_off;
        for (_, bytes) in slices {
            offsets.push(cur);
            cur = align_up(cur + bytes.len(), 0x1000);
        }
        let total = offsets
            .iter()
            .zip(slices.iter())
            .map(|(o, (_, b))| *o + b.len())
            .max()
            .unwrap_or(table_end);
        let mut out = vec![0u8; total];
        let magic: [u8; 4] = match (is64_fat, be) {
            (false, true) => [0xca, 0xfe, 0xba, 0xbe],
            (false, false) => [0xbe, 0xba, 0xfe, 0xca],
            (true, true) => [0xca, 0xfe, 0xba, 0xbf],
            (true, false) => [0xbf, 0xba, 0xfe, 0xca],
        };
        out[0..4].copy_from_slice(&magic);
        put_u32e(&mut out, 4, slices.len() as u32, be);
        for (i, (cpu, bytes)) in slices.iter().enumerate() {
            let e = 8 + i * entry_size;
            put_u32e(&mut out, e, *cpu, be);
            put_u32e(&mut out, e + 4, 3, be);
            if is64_fat {
                put_u64e(&mut out, e + 8, offsets[i] as u64, be);
                put_u64e(&mut out, e + 16, bytes.len() as u64, be);
                put_u32e(&mut out, e + 24, 12, be);
                put_u32e(&mut out, e + 28, 0, be);
            } else {
                put_u32e(&mut out, e + 8, offsets[i] as u32, be);
                put_u32e(&mut out, e + 12, bytes.len() as u32, be);
                put_u32e(&mut out, e + 16, 12, be);
            }
            out[offsets[i]..offsets[i] + bytes.len()].copy_from_slice(bytes);
        }
        out
    }

    fn macho_debug_cfg() -> TestMachoCfg {
        TestMachoCfg {
            is64: true,
            be: false,
            filetype: 2,
            segments: vec![
                macho_seg("__TEXT", vec![macho_sec("__text", 64)]),
                macho_seg(
                    "__DWARF",
                    vec![
                        macho_sec("__debug_info", 128),
                        macho_sec("__debug_line", 64),
                    ],
                ),
            ],
            symtab: Some((3, 48)),
            uuid: true,
            code_signature: true,
            ncmds_override: None,
            sizeofcmds_override: None,
            symoff_override: None,
            section_offset_override: None,
        }
    }

    fn macho_clean_cfg() -> TestMachoCfg {
        TestMachoCfg {
            is64: true,
            be: false,
            filetype: 2,
            segments: vec![
                macho_seg("__TEXT", vec![macho_sec("__text", 64)]),
                macho_seg("__DATA", vec![macho_sec("__data", 32)]),
            ],
            symtab: None,
            uuid: true,
            code_signature: true,
            ncmds_override: None,
            sizeofcmds_override: None,
            symoff_override: None,
            section_offset_override: None,
        }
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
            "lib/libfoo.macho",
            "plugins/plugin.bundle",
            "notes.out",
            "obj/module.o",
            "Contents/MacOS/App",
            "bin/Foo.app/Contents/MacOS/Launcher",
            r"Foo.APP\CONTENTS\MACOS\Launcher",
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
            "bin/App",
            "App.app/Contents/Resources/App",
            "App.app/Contents/MacOS/subdir/App",
            "App.app/Contents/MacOS/App.js",
            "NotApp/Contents/MacOS/App",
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
        assert_eq!(audit.exported_symbols, 0);
    }

    #[test]
    fn pe_export_directory_reports_sanitized_names_and_caps() {
        let long_name = "L".repeat(100);
        let mut cfg = TestPe::clean(&[(".text", 64)]);
        cfg.export_names = Some(vec![
            "DemoPricingEngine".into(),
            "ComputeQuote".into(),
            concat!("C:\\", "Users", "\\alice\\InternalSeatRate").into(),
            long_name,
        ]);
        let bytes = build_test_pe(&cfg);
        let audit = audit_bytes("pe-export", "pricing.dll", &bytes).unwrap();
        assert_eq!(audit.kind, NativeKind::Pe);
        assert_eq!(audit.exported_symbols, 4);
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        assert_eq!(audit.findings.len(), 1, "findings: {:?}", audit.findings);
        let f = &audit.findings[0];
        assert_eq!(f.rule_id, "NREA-NATIVE-006");
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.category, "debug-symbol-exposure");
        assert!(f.evidence.contains("'demo.dll'"), "{}", f.evidence);
        assert!(f.evidence.contains("'DemoPricingEngine'"), "{}", f.evidence);
        assert!(f.evidence.contains("'ComputeQuote'"), "{}", f.evidence);
        assert!(
            f.evidence.contains("'CUsersaliceInternalSeatRate'"),
            "{}",
            f.evidence
        );
        assert!(!f.evidence.contains('\\'), "{}", f.evidence);
        assert!(!f.evidence.contains("Users\\"), "{}", f.evidence);
        let truncated_long = format!("'{}'", "L".repeat(MAX_EXPORT_NAME_CHARS));
        assert!(f.evidence.contains(&truncated_long), "{}", f.evidence);
        assert!(
            !f.evidence.contains(&"L".repeat(MAX_EXPORT_NAME_CHARS + 1)),
            "{}",
            f.evidence
        );

        let mut cfg = TestPe::clean(&[(".text", 64)]);
        cfg.export_names = Some((0..70).map(|i| format!("Export{i}")).collect());
        let bytes = build_test_pe(&cfg);
        let audit = audit_bytes("pe-export-cap", "many.dll", &bytes).unwrap();
        assert_eq!(audit.exported_symbols, 70);
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        let f = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-006")
            .unwrap();
        assert!(
            f.evidence.contains("declares 70 exported name(s)"),
            "{}",
            f.evidence
        );
        assert!(f.evidence.contains("'Export0'"), "{}", f.evidence);
        assert!(f.evidence.contains("'Export63'"), "{}", f.evidence);
        assert!(!f.evidence.contains("'Export64'"), "{}", f.evidence);
        assert!(f.evidence.contains("(+6 more)"), "{}", f.evidence);
    }

    #[test]
    fn pe_export_malformed_and_bounds_mark_incomplete() {
        let mut cfg = TestPe::clean(&[(".text", 64)]);
        cfg.export_names = Some(vec!["DemoPricingEngine".into(), "ComputeQuote".into()]);
        let valid = build_test_pe(&cfg);

        let mut bad_rva = valid.clone();
        put_u32(&mut bad_rva, pe_export_dir_entry_off(true), 0x7fff_0000);
        let audit = audit_bytes("pe-exp-bad-rva", "bad.dll", &bad_rva).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("export directory could not be mapped")),
            "notes: {:?}",
            audit.notes
        );
        assert!(!audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-NATIVE-006"));
        assert_eq!(audit.exported_symbols, 0);

        let mut inconsistent = valid.clone();
        put_u32(&mut inconsistent, pe_export_dir_entry_off(true) + 4, 0);
        let audit = audit_bytes("pe-exp-inconsistent", "bad.dll", &inconsistent).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit.notes.iter().any(|n| n.contains("inconsistent RVA")),
            "notes: {:?}",
            audit.notes
        );

        let mut small = valid.clone();
        put_u32(&mut small, pe_export_dir_entry_off(true) + 4, 20);
        let audit = audit_bytes("pe-exp-small", "small.dll", &small).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("smaller than the 40-byte")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let mut huge = valid.clone();
        put_u32(
            &mut huge,
            pe_export_dir_entry_off(true) + 4,
            (MAX_PE_EXPORT_DIR_BYTES + 1) as u32,
        );
        let audit = audit_bytes("pe-exp-huge", "huge.dll", &huge).unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("inspection capped at")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let mut many_names = valid.clone();
        let edata = pe_section_raw_ptr(&many_names, ".edata");
        put_u32(&mut many_names, edata + 24, 20_000);
        let audit = audit_bytes("pe-exp-many", "many.dll", &many_names).unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("inspection capped at 10000")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let mut zero_table = valid.clone();
        let edata = pe_section_raw_ptr(&zero_table, ".edata");
        put_u32(&mut zero_table, edata + 32, 0);
        let audit = audit_bytes("pe-exp-zero-table", "zero.dll", &zero_table).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("name or ordinal table RVA is zero")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let mut cfg_long = TestPe::clean(&[(".text", 64)]);
        cfg_long.export_names = Some(vec!["A".repeat(300)]);
        let audit = audit_bytes("pe-exp-long", "long.dll", &build_test_pe(&cfg_long)).unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert!(
            audit.notes.iter().any(|n| n.contains("read bound")),
            "notes: {:?}",
            audit.notes
        );
        assert_eq!(audit.exported_symbols, 0);
        assert!(audit.findings.is_empty());

        let truncated = &valid[..0x220];
        let audit = audit_bytes("pe-exp-truncated", "truncated.dll", truncated).unwrap();
        assert!(audit.incomplete);
        assert!(!audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-NATIVE-006"));
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("export directory could not be read")),
            "notes: {:?}",
            audit.notes
        );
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
            export_names: None,
            export_library: "demo.dll".into(),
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

        let empty_link = build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(".gnu_debuglink", 1, &[], 0),
            ],
        );
        let empty_audit = audit_bytes("elf-empty-debuglink", "app.so", &empty_link).unwrap();
        assert!(
            !empty_audit.incomplete,
            "empty debuglink should not mark the image incomplete: {:?}",
            empty_audit.notes
        );
        assert!(empty_audit
            .notes
            .iter()
            .any(|n| n.contains(".gnu_debuglink") && n.contains("empty")));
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
    fn elf_dynsym_reports_defined_exports_and_skips_imports() {
        let long = format!("LongExport{}", "X".repeat(80));
        let bytes = elf_dynsym_with_symbols(&[
            ("", 0, 0, 0),
            ("__libc_start_main", 1, 2, 0),
            ("strcmp", 1, 2, 0),
            ("DemoPricingEngine", 1, 2, 1),
            ("ComputeQuote", 2, 2, 1),
            ("internal_helper", 0, 2, 1),
            (concat!("C:\\", "Users", "\\alice\\HiddenExport"), 1, 2, 1),
            (&long, 1, 2, 1),
        ]);
        let audit = audit_bytes("elf-dynsym", "libpricing.so", &bytes).unwrap();
        assert_eq!(audit.kind, NativeKind::Elf);
        assert_eq!(audit.exported_symbols, 4);
        assert!(audit.build_id);
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        let rules: Vec<&str> = audit.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(rules, vec!["NREA-NATIVE-007"]);
        let f = &audit.findings[0];
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.category, "debug-symbol-exposure");
        assert!(
            f.evidence.contains("declares 8 dynamic symbol(s)"),
            "{}",
            f.evidence
        );
        assert!(
            f.evidence.contains("4 defined exported symbol(s)"),
            "{}",
            f.evidence
        );
        assert!(f.evidence.contains("'DemoPricingEngine'"), "{}", f.evidence);
        assert!(f.evidence.contains("'ComputeQuote'"), "{}", f.evidence);
        assert!(
            f.evidence.contains("'CUsersaliceHiddenExport'"),
            "{}",
            f.evidence
        );
        assert!(!f.evidence.contains("internal_helper"), "{}", f.evidence);
        assert!(!f.evidence.contains("__libc_start_main"), "{}", f.evidence);
        assert!(!f.evidence.contains("strcmp"), "{}", f.evidence);
        assert!(!f.evidence.contains('\\'), "{}", f.evidence);
        assert!(
            !f.evidence.chars().any(|c| c.is_control()),
            "{}",
            f.evidence
        );
        let long_sanitized = format!(
            "LongExport{}",
            "X".repeat(MAX_EXPORT_NAME_CHARS - "LongExport".len())
        );
        assert!(
            f.evidence.contains(&format!("'{long_sanitized}'")),
            "{}",
            f.evidence
        );
        assert!(!f.evidence.contains(&"X".repeat(80)), "{}", f.evidence);
    }

    #[test]
    fn elf_dynsym_undefined_only_and_clean_controls_have_no_findings() {
        let bytes = elf_dynsym_with_symbols(&[
            ("", 0, 0, 0),
            ("__libc_start_main", 1, 2, 0),
            ("strcmp", 1, 2, 0),
            ("local_defined", 0, 2, 1),
        ]);
        let audit = audit_bytes("elf-dynsym-imports", "libclean.so", &bytes).unwrap();
        assert!(audit.findings.is_empty(), "findings: {:?}", audit.findings);
        assert_eq!(audit.exported_symbols, 0);
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);

        let bytes = build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(".note.gnu.build-id", 7, &[0u8; 16], 0),
            ],
        );
        let audit = audit_bytes("elf-nodynsym", "libnodyn.so", &bytes).unwrap();
        assert!(audit.findings.is_empty(), "findings: {:?}", audit.findings);
        assert_eq!(audit.exported_symbols, 0);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
    }

    #[test]
    fn elf_dynsym_caps_and_malformed_metadata_fail_closed() {
        let many = build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(
                    ".dynsym",
                    SHT_DYNSYM,
                    &vec![0u8; (MAX_ELF_DYNSYM_SYMBOLS + 1) * 24],
                    24,
                ),
                elf_sec(".dynstr", SHT_STRTAB, b"\0demo\0", 0),
            ],
        );
        let audit = audit_bytes("elf-dynsym-cap", "many.so", &many).unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("inspection capped at 20000")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let names: Vec<String> = (0..70).map(|i| format!("Export{i}")).collect();
        let syms: Vec<(&str, u8, u8, u16)> = names.iter().map(|n| (n.as_str(), 1, 2, 1)).collect();
        let bytes = elf_dynsym_with_symbols(&syms);
        let audit = audit_bytes("elf-dynsym-names-cap", "many-names.so", &bytes).unwrap();
        assert_eq!(audit.exported_symbols, 70);
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        let f = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-007")
            .unwrap();
        assert!(
            f.evidence.contains("70 defined exported symbol(s)"),
            "{}",
            f.evidence
        );
        assert!(f.evidence.contains("'Export0'"), "{}", f.evidence);
        assert!(f.evidence.contains("'Export63'"), "{}", f.evidence);
        assert!(!f.evidence.contains("'Export64'"), "{}", f.evidence);
        assert!(f.evidence.contains("(+6 more)"), "{}", f.evidence);

        let (table, strtab) = elf64_dynsym_data(&[("DemoQuote", 1, 2, 1)]);
        let mut dynsym = elf_sec(".dynsym", SHT_DYNSYM, &table, 24);
        dynsym.link = Some(999);
        let bytes = build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                dynsym,
                elf_sec(".dynstr", SHT_STRTAB, &strtab, 0),
            ],
        );
        let audit = audit_bytes("elf-dynsym-badlink", "badlink.so", &bytes).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("links to invalid string table section index")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let (table, strtab) = elf64_dynsym_data(&[("DemoQuote", 1, 2, 1)]);
        let bytes = build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(".dynsym", SHT_DYNSYM, &table, 24),
                elf_sec(".dynstr", 1, &strtab, 0),
            ],
        );
        let audit = audit_bytes("elf-dynsym-badstr", "badstr.so", &bytes).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit.notes.iter().any(|n| n.contains("unexpected type")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let bytes = build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(".dynsym", SHT_DYNSYM, &[0u8; 48], 0),
                elf_sec(".dynstr", SHT_STRTAB, b"\0x\0", 0),
            ],
        );
        let audit = audit_bytes("elf-dynsym-entsize", "entsize.so", &bytes).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("malformed entry size")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let mut bad_name = vec![0u8; 24];
        put_u32(&mut bad_name, 0, 9999);
        bad_name[4] = 0x12;
        put_u16(&mut bad_name, 6, 1);
        let bytes = build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(".dynsym", SHT_DYNSYM, &bad_name, 24),
                elf_sec(".dynstr", SHT_STRTAB, b"\0demo\0", 0),
            ],
        );
        let audit = audit_bytes("elf-dynsym-badname", "badname.so", &bytes).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("unreadable, empty, or unterminated names")),
            "notes: {:?}",
            audit.notes
        );
        assert_eq!(audit.exported_symbols, 0);
        assert!(audit.findings.is_empty());

        let mut unterminated = vec![0u8; 24];
        put_u32(&mut unterminated, 0, 1);
        unterminated[4] = 0x12;
        put_u16(&mut unterminated, 6, 1);
        let bytes = build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(".dynsym", SHT_DYNSYM, &unterminated, 24),
                elf_sec(".dynstr", SHT_STRTAB, b"\0abc", 0),
            ],
        );
        let audit = audit_bytes("elf-dynsym-unterminated", "unterm.so", &bytes).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|n| n.contains("unreadable, empty, or unterminated names")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let mut big_str = vec![0u8; MAX_ELF_DYNSTR_BYTES as usize + 1];
        big_str[1] = b'A';
        big_str[2] = 0;
        let mut sym = vec![0u8; 24];
        put_u32(&mut sym, 0, 1);
        sym[4] = 0x12;
        put_u16(&mut sym, 6, 1);
        let bytes = build_test_elf(
            true,
            false,
            &[
                elf_sec(".text", 1, &[0x90; 16], 0),
                elf_sec(".dynsym", SHT_DYNSYM, &sym, 24),
                elf_sec(".dynstr", SHT_STRTAB, &big_str, 0),
            ],
        );
        let audit = audit_bytes("elf-dynstr-cap", "bigstr.so", &bytes).unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert!(
            audit.notes.iter().any(|n| n.contains("exceeds limit")),
            "notes: {:?}",
            audit.notes
        );
        assert_eq!(audit.exported_symbols, 1);
        assert!(audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-NATIVE-007" && f.evidence.contains("'A'")));
    }

    #[test]
    fn elf32_big_endian_dynsym_is_supported() {
        let mut sym = vec![0u8; 16];
        put_u32e(&mut sym, 0, 1, true);
        sym[12] = 0x12;
        put_u16e(&mut sym, 14, 1, true);
        let bytes = build_test_elf(
            false,
            true,
            &[
                elf_sec(".text", 1, &[0x90; 8], 0),
                elf_sec(".dynsym", SHT_DYNSYM, &sym, 16),
                elf_sec(".dynstr", SHT_STRTAB, b"\0DemoQuote\0", 0),
            ],
        );
        let audit = audit_bytes("elf32be-dynsym", "be.so", &bytes).unwrap();
        assert_eq!(audit.kind, NativeKind::Elf);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        assert_eq!(audit.exported_symbols, 1);
        let f = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-007")
            .unwrap();
        assert!(f.evidence.contains("'DemoQuote'"), "{}", f.evidence);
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
                link: None,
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
    fn truncated_macho_header_fails_closed() {
        let err =
            audit_bytes("macho", "lib.dylib", &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]).unwrap_err();
        assert!(err.contains("Mach-O"), "{err}");
        assert!(err.contains("truncated Mach-O header"), "{err}");
    }

    #[test]
    fn macho_debug_binary_reports_debug_sections_and_symtab() {
        let bytes = build_test_macho(&macho_debug_cfg());
        let audit = audit_bytes("macho-debug", "app.macho", &bytes).unwrap();
        assert_eq!(audit.kind, NativeKind::MachO);
        assert_eq!(audit.sections, 3);
        assert_eq!(audit.debug_sections, 2);
        assert_eq!(audit.debug_refs, 0);
        assert!(audit.has_symbol_table);
        assert!(audit.build_id);
        assert!(audit.has_code_signature);
        assert_eq!(audit.fat_slices, 0);
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        let rules: Vec<&str> = audit.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(rules, vec!["NREA-NATIVE-001", "NREA-NATIVE-005"]);
        let debug = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-001")
            .unwrap();
        assert_eq!(debug.severity, Severity::Medium);
        assert_eq!(debug.path, "app.macho");
        assert!(
            debug.evidence.contains("__debug_info"),
            "{}",
            debug.evidence
        );
        assert!(
            debug.evidence.contains("__debug_line"),
            "{}",
            debug.evidence
        );
        assert!(
            debug.evidence.contains("2 debug section(s)"),
            "{}",
            debug.evidence
        );
        assert!(
            debug.evidence.contains("192 bytes total"),
            "{}",
            debug.evidence
        );
        let syms = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-005")
            .unwrap();
        assert_eq!(syms.severity, Severity::Medium);
        assert!(syms.evidence.contains("3 symbol(s)"), "{}", syms.evidence);
        assert!(
            syms.evidence.contains("48 bytes at 16 bytes per entry"),
            "{}",
            syms.evidence
        );
        assert!(
            syms.evidence.contains("48-byte string table"),
            "{}",
            syms.evidence
        );
    }

    #[test]
    fn macho_clean_stripped_has_no_findings() {
        let bytes = build_test_macho(&macho_clean_cfg());
        let audit = audit_bytes("macho-clean", "clean.dylib", &bytes).unwrap();
        assert!(audit.findings.is_empty(), "findings: {:?}", audit.findings);
        assert_eq!(audit.kind, NativeKind::MachO);
        assert_eq!(audit.sections, 2);
        assert_eq!(audit.debug_sections, 0);
        assert!(!audit.has_symbol_table);
        assert!(audit.build_id);
        assert!(audit.has_code_signature);
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);

        let mut zero = macho_clean_cfg();
        zero.symtab = Some((0, 0));
        let audit = audit_bytes("macho-zero-sym", "zero.macho", &build_test_macho(&zero)).unwrap();
        assert!(audit.findings.is_empty(), "findings: {:?}", audit.findings);
        assert!(!audit.has_symbol_table);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
    }

    #[test]
    fn macho_32bit_big_endian_and_fat_universal_are_supported() {
        let mut cfg = macho_debug_cfg();
        cfg.is64 = false;
        cfg.be = true;
        cfg.segments = vec![
            macho_seg("__TEXT", vec![macho_sec("__text", 16)]),
            macho_seg("__DWARF", vec![macho_sec("__debug_info", 40)]),
        ];
        cfg.symtab = Some((2, 16));
        let audit = audit_bytes("macho32be", "be.o", &build_test_macho(&cfg)).unwrap();
        assert_eq!(audit.kind, NativeKind::MachO);
        assert_eq!(audit.debug_sections, 1);
        assert!(audit.has_symbol_table);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        let rules: Vec<&str> = audit.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(rules, vec!["NREA-NATIVE-001", "NREA-NATIVE-005"]);
        let syms = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-005")
            .unwrap();
        assert!(
            syms.evidence.contains("24 bytes at 12 bytes per entry"),
            "{}",
            syms.evidence
        );
        assert!(
            syms.evidence.contains("16-byte string table"),
            "{}",
            syms.evidence
        );

        let debug_slice = build_test_macho(&macho_debug_cfg());
        let clean_slice = build_test_macho(&macho_clean_cfg());
        let fat = build_test_fat(
            &[(0x0100_0007, debug_slice), (0x0100_000c, clean_slice)],
            false,
            true,
        );
        let audit = audit_bytes("macho-fat", "universal.macho", &fat).unwrap();
        assert_eq!(audit.kind, NativeKind::MachO);
        assert_eq!(audit.fat_slices, 2);
        assert!(audit.has_symbol_table);
        assert!(audit.build_id);
        assert!(audit.has_code_signature);
        assert!(!audit.truncated);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        let rules: Vec<&str> = audit.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(rules, vec!["NREA-NATIVE-001", "NREA-NATIVE-005"]);
        let debug = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-001")
            .unwrap();
        assert!(
            debug.evidence.contains("universal binary (2 slice(s))"),
            "{}",
            debug.evidence
        );

        let clean_fat = build_test_fat(
            &[(0x0100_000c, build_test_macho(&macho_clean_cfg()))],
            true,
            false,
        );
        let audit = audit_bytes("macho-fat64", "clean-fat.macho", &clean_fat).unwrap();
        assert_eq!(audit.fat_slices, 1);
        assert!(audit.findings.is_empty(), "findings: {:?}", audit.findings);
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
    }

    #[test]
    fn macho_caps_and_inconsistent_metadata_mark_truncated_and_incomplete() {
        let n = MAX_MACHO_LOAD_COMMANDS + 1;
        let mut many = vec![0u8; 32 + n * 8];
        many[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        put_u32e(&mut many, 12, 2, false);
        put_u32e(&mut many, 16, n as u32, false);
        put_u32e(&mut many, 20, (n * 8) as u32, false);
        for i in 0..n {
            let o = 32 + i * 8;
            put_u32e(&mut many, o, 0x7fff, false);
            put_u32e(&mut many, o + 4, 8, false);
        }
        let audit = audit_bytes("macho-many-cmds", "many.macho", &many).unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|note| note.contains("inspection capped at 4096")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let sections: Vec<TestMachOSection> = (0..MAX_MACHO_SECTIONS + 1)
            .map(|_| macho_sec("s", 0))
            .collect();
        let mut cfg = macho_clean_cfg();
        cfg.segments = vec![macho_seg("__TEXT", sections)];
        cfg.symtab = None;
        cfg.uuid = false;
        cfg.code_signature = false;
        let audit = audit_bytes(
            "macho-many-sections",
            "many-sections.macho",
            &build_test_macho(&cfg),
        )
        .unwrap();
        assert!(audit.truncated);
        assert!(audit.incomplete);
        assert_eq!(audit.sections, MAX_MACHO_SECTIONS);
        assert!(
            audit
                .notes
                .iter()
                .any(|note| note.contains("inspection capped")),
            "notes: {:?}",
            audit.notes
        );

        let mut bad_size = build_test_macho(&macho_debug_cfg());
        put_u32e(&mut bad_size, 20, 0xffff_ffff, false);
        let err = audit_bytes("macho-cmds-trunc", "trunc.macho", &bad_size).unwrap_err();
        assert!(err.contains("truncated Mach-O load commands"), "{err}");

        let mut bad_cmd = build_test_macho(&macho_debug_cfg());
        put_u32e(&mut bad_cmd, 32 + 4, 6, false);
        let audit = audit_bytes("macho-bad-cmd", "bad-cmd.macho", &bad_cmd).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|note| note.contains("invalid size 6")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit.findings.is_empty());

        let mut bad_sym = macho_debug_cfg();
        bad_sym.symoff_override = Some(0x00ff_ffff);
        let audit = audit_bytes(
            "macho-bad-sym",
            "bad-sym.macho",
            &build_test_macho(&bad_sym),
        )
        .unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|note| note.contains("LC_SYMTAB symbol range")),
            "notes: {:?}",
            audit.notes
        );
        assert!(audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-NATIVE-005"));

        let mut bad_sec = macho_clean_cfg();
        bad_sec.section_offset_override = Some(0x7fff_ffff);
        let audit = audit_bytes(
            "macho-bad-sec",
            "bad-sec.macho",
            &build_test_macho(&bad_sec),
        )
        .unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|note| note.contains("section '__text' data range")),
            "notes: {:?}",
            audit.notes
        );

        let mut extra = build_test_macho(&macho_clean_cfg());
        let declared = read_u32(&extra, 20, false).unwrap();
        put_u32e(&mut extra, 20, declared + 4, false);
        extra.extend_from_slice(&[0u8; 4]);
        let audit = audit_bytes("macho-cmds-gap", "gap.macho", &extra).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|note| note.contains("load commands cover")),
            "notes: {:?}",
            audit.notes
        );

        let mut unknown_ft = macho_clean_cfg();
        unknown_ft.filetype = 99;
        let audit = audit_bytes(
            "macho-unknown-ft",
            "unknown-ft.macho",
            &build_test_macho(&unknown_ft),
        )
        .unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|note| note.contains("unrecognized filetype 99")),
            "notes: {:?}",
            audit.notes
        );
    }

    #[test]
    fn macho_corrupt_and_fat_errors_fail_closed_without_panics() {
        let mut zero_type = build_test_macho(&macho_clean_cfg());
        put_u32e(&mut zero_type, 12, 0, false);
        let err = audit_bytes("macho-ft0", "ft0.macho", &zero_type).unwrap_err();
        assert!(err.contains("filetype 0"), "{err}");

        let mut zero_fat = vec![0u8; 8];
        zero_fat[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        let err = audit_bytes("fat-zero", "zero.macho", &zero_fat).unwrap_err();
        assert!(err.contains("zero architecture slices"), "{err}");

        let mut short_fat = vec![0u8; 8];
        short_fat[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        short_fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        let err = audit_bytes("fat-short", "short.macho", &short_fat).unwrap_err();
        assert!(
            err.contains("truncated fat Mach-O architecture table"),
            "{err}"
        );

        let mut bad_slice = vec![0u8; 64];
        bad_slice[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        bad_slice[4..8].copy_from_slice(&1u32.to_be_bytes());
        bad_slice[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
        bad_slice[12..16].copy_from_slice(&3u32.to_be_bytes());
        bad_slice[16..20].copy_from_slice(&0x1000u32.to_be_bytes());
        bad_slice[20..24].copy_from_slice(&0x100u32.to_be_bytes());
        bad_slice[24..28].copy_from_slice(&12u32.to_be_bytes());
        let audit = audit_bytes("fat-bad-slice", "bad-slice.macho", &bad_slice).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|note| note.contains("lies outside file length")),
            "notes: {:?}",
            audit.notes
        );

        let mut outer = vec![0u8; 0x1000 + 16];
        outer[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        outer[4..8].copy_from_slice(&1u32.to_be_bytes());
        outer[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
        outer[12..16].copy_from_slice(&3u32.to_be_bytes());
        outer[16..20].copy_from_slice(&0x1000u32.to_be_bytes());
        outer[20..24].copy_from_slice(&16u32.to_be_bytes());
        outer[24..28].copy_from_slice(&12u32.to_be_bytes());
        outer[0x1000..0x1004].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
        outer[0x1004..0x1008].copy_from_slice(&1u32.to_be_bytes());
        let audit = audit_bytes("fat-nested", "nested.macho", &outer).unwrap();
        assert!(audit.incomplete);
        assert!(
            audit
                .notes
                .iter()
                .any(|note| note.contains("nested fat slices")),
            "notes: {:?}",
            audit.notes
        );

        let valid = build_test_macho(&macho_debug_cfg());
        for end in (0..=valid.len()).step_by(29) {
            let _ = audit_bytes("macho-mut", "mut.macho", &valid[..end]);
        }
        let magics: [[u8; 4]; 4] = [
            [0xce, 0xfa, 0xed, 0xfe],
            [0xcf, 0xfa, 0xed, 0xfe],
            [0xfe, 0xed, 0xfa, 0xce],
            [0xfe, 0xed, 0xfa, 0xcf],
        ];
        let mut state: u64 = 0xA076_1D64_78BD_642F;
        for round in 0..80usize {
            let mut next = || {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            };
            let mut data: Vec<u8> = (0..valid.len()).map(|_| next()).collect();
            data[..4].copy_from_slice(&magics[round % magics.len()]);
            let _ = audit_bytes("macho-fuzz", "fuzz.macho", &data);
        }
    }

    #[test]
    fn macho_section_names_are_sanitized_and_zerofill_is_bounded() {
        let mut cfg = macho_clean_cfg();
        cfg.symtab = None;
        cfg.uuid = false;
        cfg.code_signature = false;
        cfg.segments = vec![macho_seg(
            "__DWARF",
            vec![
                TestMachOSection {
                    name: "__debug/../x",
                    size: 16,
                    zerofill: false,
                },
                TestMachOSection {
                    name: "__debug\x01line",
                    size: 8,
                    zerofill: false,
                },
                TestMachOSection {
                    name: "__debug_zf",
                    size: 64,
                    zerofill: true,
                },
            ],
        )];
        let audit = audit_bytes("macho-names", "names.macho", &build_test_macho(&cfg)).unwrap();
        assert!(!audit.incomplete, "notes: {:?}", audit.notes);
        assert_eq!(audit.debug_sections, 3);
        let debug = audit
            .findings
            .iter()
            .find(|f| f.rule_id == "NREA-NATIVE-001")
            .unwrap();
        assert!(debug.evidence.contains("__debug..x"), "{}", debug.evidence);
        assert!(!debug.evidence.contains('/'), "{}", debug.evidence);
        assert!(!debug.evidence.contains('\\'), "{}", debug.evidence);
        assert!(
            !debug.evidence.chars().any(|c| c.is_control()),
            "{}",
            debug.evidence
        );
        assert!(
            debug.evidence.contains("88 bytes total"),
            "{}",
            debug.evidence
        );
        let text = format!("{:?}", audit);
        assert!(!text.contains("../"), "{text}");

        let mut dot = macho_clean_cfg();
        dot.symtab = None;
        dot.segments = vec![macho_seg("__TEXT", vec![macho_sec(".debug_info", 24)])];
        let audit = audit_bytes("macho-dotdebug", "dot.macho", &build_test_macho(&dot)).unwrap();
        assert!(audit
            .findings
            .iter()
            .any(|f| f.rule_id == "NREA-NATIVE-001" && f.evidence.contains(".debug_info")));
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
