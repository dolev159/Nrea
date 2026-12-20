//! Native binary release hardening for ELF, PE, and Mach-O artifacts.
//!
//! This is **not** native x86_64/ARM64 lifting. `nrea protect --vm` still
//! virtualizes `.nrea` / marked JS / supported WASM modules. For native
//! binaries in the staged copy, NREA strips debug and non-dynamic symbol
//! metadata where the rewrite does not relocate loadable segments, then writes
//! an Ed25519-signed integrity manifest. Tampering fails closed.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use nrea_core::fsutil::{ensure_within, sha256_bytes, validate_rel};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const NATIVE_MANIFEST_FILE: &str = "nrea-native-integrity.json";
pub const NATIVE_SIGNATURE_FILE: &str = "nrea-native-integrity.sig.json";
const MAX_NATIVE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeIntegrityManifest {
    pub schema: String,
    pub note: String,
    pub artifacts: Vec<NativeArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeArtifact {
    pub path: String,
    pub format: String,
    pub sha256_before: String,
    pub sha256_after: String,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub stripped_debug: bool,
    pub stripped_symbols: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeSignature {
    pub schema: String,
    pub public_key: String,
    pub signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeFormat {
    Elf,
    Pe,
    MachO,
}

pub fn detect_native(bytes: &[u8]) -> Option<NativeFormat> {
    if bytes.len() >= 4 && bytes[..4] == [0x7f, b'E', b'L', b'F'] {
        return Some(NativeFormat::Elf);
    }
    if bytes.len() >= 2 && bytes[..2] == *b"MZ" {
        return Some(NativeFormat::Pe);
    }
    if bytes.len() >= 4 {
        let mag = u32::from_le_bytes(bytes[..4].try_into().ok()?);
        if matches!(
            mag,
            0xFEEDFACE | 0xFEEDFACF | 0xCEFAEDFE | 0xCFFAEDFE | 0xCAFEBABE | 0xBEBAFECA
        ) {
            return Some(NativeFormat::MachO);
        }
    }
    None
}

/// Strip debug/symbol metadata in place where safe. Returns flags.
pub fn strip_native(bytes: &mut [u8]) -> Result<(NativeFormat, bool, bool), String> {
    let format = detect_native(bytes).ok_or("not a recognized ELF/PE/Mach-O artifact")?;
    let (debug, symbols) = match format {
        NativeFormat::Elf => strip_elf(bytes)?,
        NativeFormat::Pe => strip_pe(bytes)?,
        NativeFormat::MachO => strip_macho(bytes)?,
    };
    Ok((format, debug, symbols))
}

pub fn harden_native_release(
    output_root: &Path,
    signing_key: &SigningKey,
) -> Result<NativeIntegrityManifest, String> {
    let mut artifacts = Vec::new();
    walk_native(output_root, output_root, &mut artifacts)?;
    artifacts.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = NativeIntegrityManifest {
        schema: "nrea-native-integrity/v1".into(),
        note: "Native artifacts were debug/symbol stripped where safe and sealed with SHA-256. This is not native instruction lifting or bytecode virtualization of machine code.".into(),
        artifacts,
    };
    let json = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    fs::write(output_root.join(NATIVE_MANIFEST_FILE), &json)
        .map_err(|e| format!("write native manifest: {e}"))?;
    let sig = signing_key.sign(&json);
    let envelope = NativeSignature {
        schema: "nrea-native-integrity-sig/v1".into(),
        public_key: hex::encode(signing_key.verifying_key().as_bytes()),
        signature: hex::encode(sig.to_bytes()),
    };
    let sig_json = serde_json::to_vec_pretty(&envelope).map_err(|e| e.to_string())?;
    fs::write(output_root.join(NATIVE_SIGNATURE_FILE), sig_json)
        .map_err(|e| format!("write native signature: {e}"))?;
    Ok(manifest)
}

const NATIVE_MANIFEST_SCHEMA: &str = "nrea-native-integrity/v1";
const NATIVE_SIGNATURE_SCHEMA: &str = "nrea-native-integrity-sig/v1";

fn native_semantic_issues(manifest: &NativeIntegrityManifest) -> Vec<String> {
    let mut issues = Vec::new();
    if manifest.schema != NATIVE_MANIFEST_SCHEMA {
        issues.push(format!(
            "unsupported native integrity schema '{}' (expected {NATIVE_MANIFEST_SCHEMA})",
            manifest.schema
        ));
    }
    let mut seen = BTreeSet::new();
    for artifact in &manifest.artifacts {
        if let Err(e) = validate_rel(&artifact.path) {
            issues.push(format!(
                "native manifest contains unsafe path '{}': {e}",
                artifact.path
            ));
        }
        if artifact.sha256_after.len() != 64
            || !artifact
                .sha256_after
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            issues.push(format!(
                "native manifest contains invalid sha256_after for '{}'",
                artifact.path
            ));
        }
        if !seen.insert(artifact.path.clone()) {
            issues.push(format!(
                "native manifest lists duplicate artifact path '{}'",
                artifact.path
            ));
        }
    }
    issues.sort();
    issues.dedup();
    issues
}

fn collect_native_paths(root: &Path, dir: &Path, out: &mut BTreeSet<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == ".git" || name == "node_modules" {
                continue;
            }
            collect_native_paths(root, &path, out)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_NATIVE_BYTES {
            let mut probe = [0u8; 4];
            let mut file =
                fs::File::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
            let n = file
                .read(&mut probe)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            if detect_native(&probe[..n]).is_some() {
                out.insert(rel(root, &path));
            }
            continue;
        }
        let mut probe = [0u8; 4];
        let mut file =
            fs::File::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let n = file
            .read(&mut probe)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if detect_native(&probe[..n]).is_some() {
            let label = rel(root, &path);
            validate_rel(&label).map_err(|e| format!("unsafe native path '{label}': {e}"))?;
            out.insert(label);
        }
    }
    Ok(())
}

pub fn verify_native_release(
    root: &Path,
    trusted: Option<&VerifyingKey>,
) -> Result<NativeIntegrityManifest, String> {
    let manifest_path = root.join(NATIVE_MANIFEST_FILE);
    if !manifest_path.exists() {
        return Err("native integrity manifest missing".into());
    }
    let json = fs::read(&manifest_path).map_err(|e| format!("read native manifest: {e}"))?;
    let sig_path = root.join(NATIVE_SIGNATURE_FILE);
    let sig_bytes = fs::read(&sig_path).map_err(|e| format!("read native signature: {e}"))?;
    let envelope: NativeSignature =
        serde_json::from_slice(&sig_bytes).map_err(|e| format!("invalid native signature: {e}"))?;
    if envelope.schema != NATIVE_SIGNATURE_SCHEMA {
        return Err(format!(
            "unsupported native signature schema '{}' (expected {NATIVE_SIGNATURE_SCHEMA})",
            envelope.schema
        ));
    }
    let pk_bytes = hex::decode(&envelope.public_key).map_err(|_| "invalid native public key")?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "native public key must be 32 bytes")?;
    let verifying = VerifyingKey::from_bytes(&pk_arr).map_err(|_| "invalid native public key")?;
    if let Some(trusted) = trusted {
        if trusted.as_bytes() != verifying.as_bytes() {
            return Err("native integrity public key does not match the trusted key".into());
        }
    }
    let sig_raw = hex::decode(&envelope.signature).map_err(|_| "invalid native signature hex")?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| "native signature must be 64 bytes")?;
    verifying
        .verify(&json, &Signature::from_bytes(&sig_arr))
        .map_err(|_| "native integrity signature verification failed")?;
    let manifest: NativeIntegrityManifest =
        serde_json::from_slice(&json).map_err(|e| format!("invalid native manifest: {e}"))?;
    let semantic = native_semantic_issues(&manifest);
    if !semantic.is_empty() {
        return Err(semantic.join("; "));
    }
    let root_canon = fs::canonicalize(root).map_err(|e| format!("canonicalize root: {e}"))?;
    let mut expected = BTreeSet::new();
    let mut issues = Vec::new();
    for artifact in &manifest.artifacts {
        expected.insert(artifact.path.clone());
        let rel_path = match validate_rel(&artifact.path) {
            Ok(path) => path,
            Err(e) => {
                issues.push(format!("unsafe native path '{}': {e}", artifact.path));
                continue;
            }
        };
        let path = root.join(&rel_path);
        if let Err(e) = ensure_within(&root_canon, &path) {
            issues.push(format!(
                "native path '{}' escapes release root: {e}",
                artifact.path
            ));
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) => {
                issues.push(format!(
                    "native artifact '{}' is missing or unreadable: {e}",
                    artifact.path
                ));
                continue;
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            issues.push(format!(
                "native artifact '{}' is missing or unreadable: not a regular file",
                artifact.path
            ));
            continue;
        }
        if meta.len() > MAX_NATIVE_BYTES {
            issues.push(format!(
                "native artifact '{}' exceeds size limit ({MAX_NATIVE_BYTES} bytes)",
                artifact.path
            ));
            continue;
        }
        if meta.len() != artifact.bytes_after {
            issues.push(format!(
                "native integrity mismatch for {}: expected {} bytes, found {}",
                artifact.path,
                artifact.bytes_after,
                meta.len()
            ));
        }
        let mut file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(e) => {
                issues.push(format!(
                    "native artifact '{}' is missing or unreadable: {e}",
                    artifact.path
                ));
                continue;
            }
        };
        let mut bytes = Vec::new();
        if let Err(e) = file
            .by_ref()
            .take(MAX_NATIVE_BYTES + 1)
            .read_to_end(&mut bytes)
        {
            issues.push(format!(
                "native artifact '{}' is missing or unreadable: {e}",
                artifact.path
            ));
            continue;
        }
        if bytes.len() as u64 > MAX_NATIVE_BYTES {
            issues.push(format!(
                "native artifact '{}' exceeds size limit ({MAX_NATIVE_BYTES} bytes)",
                artifact.path
            ));
            continue;
        }
        let actual = sha256_bytes(&bytes);
        if actual != artifact.sha256_after {
            issues.push(format!(
                "native integrity mismatch for {}: file was modified",
                artifact.path
            ));
        }
    }
    let mut present = BTreeSet::new();
    collect_native_paths(root, root, &mut present)?;
    let unexpected: Vec<_> = present.difference(&expected).cloned().collect();
    if !unexpected.is_empty() {
        issues.push(format!(
            "unexpected native artifact(s) not listed in the native integrity manifest: {}",
            unexpected.join(", ")
        ));
    }
    let missing: Vec<_> = expected.difference(&present).cloned().collect();
    if !missing.is_empty() {
        issues.push(format!(
            "native artifact(s) listed in the manifest are missing: {}",
            missing.join(", ")
        ));
    }
    if !issues.is_empty() {
        issues.sort();
        issues.dedup();
        return Err(issues.join("; "));
    }
    Ok(manifest)
}

fn walk_native(root: &Path, dir: &Path, out: &mut Vec<NativeArtifact>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == ".git" || name == "node_modules" {
                continue;
            }
            walk_native(root, &path, out)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_NATIVE_BYTES {
            let mut probe = [0u8; 4];
            let mut file =
                fs::File::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
            let n = file
                .read(&mut probe)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            if detect_native(&probe[..n]).is_some() {
                return Err(format!(
                    "native binary {} exceeds size limit ({MAX_NATIVE_BYTES} bytes)",
                    rel(root, &path)
                ));
            }
            continue;
        }
        let mut bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if detect_native(&bytes).is_none() {
            continue;
        }
        let before = sha256_bytes(&bytes);
        let bytes_before = bytes.len() as u64;
        let (format, stripped_debug, stripped_symbols) = strip_native(&mut bytes)?;
        fs::write(&path, &bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
        let artifact_path = rel(root, &path);
        validate_rel(&artifact_path)
            .map_err(|e| format!("unsafe native path '{artifact_path}': {e}"))?;
        out.push(NativeArtifact {
            path: artifact_path,
            format: match format {
                NativeFormat::Elf => "elf".into(),
                NativeFormat::Pe => "pe".into(),
                NativeFormat::MachO => "macho".into(),
            },
            sha256_before: before,
            sha256_after: sha256_bytes(&bytes),
            bytes_before,
            bytes_after: bytes.len() as u64,
            stripped_debug,
            stripped_symbols,
        });
    }
    Ok(())
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn strip_elf(bytes: &mut [u8]) -> Result<(bool, bool), String> {
    if bytes.len() < 16 {
        return Err("truncated ELF".into());
    }
    let class = bytes[4];
    let little = match bytes[5] {
        1 => true,
        2 => false,
        other => {
            return Err(format!(
                "unsupported ELF data encoding {other} (only little-endian and big-endian are supported)"
            ));
        }
    };
    let (shoff, shentsize, shnum, shstrndx) = if class == 2 {
        if bytes.len() < 64 {
            return Err("truncated ELF64".into());
        }
        (
            read_u64(&bytes[40..48], little) as usize,
            read_u16(&bytes[58..60], little) as usize,
            read_u16(&bytes[60..62], little) as usize,
            read_u16(&bytes[62..64], little) as usize,
        )
    } else if class == 1 {
        if bytes.len() < 52 {
            return Err("truncated ELF32".into());
        }
        (
            read_u32(&bytes[32..36], little) as usize,
            read_u16(&bytes[46..48], little) as usize,
            read_u16(&bytes[48..50], little) as usize,
            read_u16(&bytes[50..52], little) as usize,
        )
    } else {
        return Err("unsupported ELF class".into());
    };
    if shentsize == 0 || shnum == 0 || shstrndx >= shnum {
        return Ok((false, false));
    }
    let table_end = shoff
        .checked_add(shentsize.saturating_mul(shnum))
        .ok_or("ELF section table overflow")?;
    if table_end > bytes.len() {
        return Err("ELF section table out of bounds".into());
    }
    let shstr = elf_section(bytes, class, little, shoff, shentsize, shstrndx)?;
    let mut debug = false;
    let mut symbols = false;
    for i in 0..shnum {
        let (name_off, sh_type, offset, size) =
            elf_section_fields(bytes, class, little, shoff, shentsize, i)?;
        let name = elf_name(bytes, shstr.0, shstr.1, name_off);
        let is_debug = name.starts_with(".debug")
            || name.starts_with(".zdebug")
            || name == ".gnu_debuglink"
            || name == ".comment";
        let is_sym = (sh_type == 2 && name != ".dynsym") || name == ".strtab";
        if !(is_debug || is_sym) {
            continue;
        }
        if size == 0 {
            continue;
        }
        let end = offset.checked_add(size).ok_or("ELF section overflow")?;
        if end > bytes.len() {
            return Err("ELF section payload out of bounds".into());
        }
        bytes[offset..end].fill(0);
        if is_debug {
            debug = true;
        }
        if is_sym {
            symbols = true;
        }
    }
    Ok((debug, symbols))
}

fn read_u16(bytes: &[u8], little: bool) -> u16 {
    let arr = bytes.try_into().unwrap();
    if little {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    }
}

fn read_u32(bytes: &[u8], little: bool) -> u32 {
    let arr = bytes.try_into().unwrap();
    if little {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}

fn read_u64(bytes: &[u8], little: bool) -> u64 {
    let arr = bytes.try_into().unwrap();
    if little {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    }
}

fn elf_section(
    bytes: &[u8],
    class: u8,
    little: bool,
    shoff: usize,
    shentsize: usize,
    idx: usize,
) -> Result<(usize, usize), String> {
    let (_, _, offset, size) = elf_section_fields(bytes, class, little, shoff, shentsize, idx)?;
    Ok((offset, size))
}

fn elf_section_fields(
    bytes: &[u8],
    class: u8,
    little: bool,
    shoff: usize,
    shentsize: usize,
    idx: usize,
) -> Result<(u32, u32, usize, usize), String> {
    let start = shoff + idx * shentsize;
    let hdr = bytes
        .get(start..start + shentsize)
        .ok_or("truncated ELF section header")?;
    if class == 2 {
        if hdr.len() < 64 {
            return Err("short ELF64 section header".into());
        }
        Ok((
            read_u32(&hdr[0..4], little),
            read_u32(&hdr[4..8], little),
            read_u64(&hdr[24..32], little) as usize,
            read_u64(&hdr[32..40], little) as usize,
        ))
    } else {
        if hdr.len() < 40 {
            return Err("short ELF32 section header".into());
        }
        Ok((
            read_u32(&hdr[0..4], little),
            read_u32(&hdr[4..8], little),
            read_u32(&hdr[16..20], little) as usize,
            read_u32(&hdr[20..24], little) as usize,
        ))
    }
}

fn elf_name(bytes: &[u8], str_off: usize, str_size: usize, name_off: u32) -> String {
    let start = str_off.saturating_add(name_off as usize);
    let end = str_off.saturating_add(str_size).min(bytes.len());
    if start >= end {
        return String::new();
    }
    let slice = &bytes[start..end];
    let n = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..n]).into_owned()
}

fn strip_pe(bytes: &mut [u8]) -> Result<(bool, bool), String> {
    if bytes.len() < 64 {
        return Err("truncated PE".into());
    }
    let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    if pe_off.checked_add(24).ok_or("PE header overflow")? > bytes.len() {
        return Err("truncated PE header".into());
    }
    if &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Ok((false, false));
    }
    let coff = pe_off + 4;
    let opt_size = u16::from_le_bytes(bytes[coff + 16..coff + 18].try_into().unwrap()) as usize;
    let opt = coff + 20;
    if opt + opt_size > bytes.len() || opt_size < 2 {
        return Err("truncated PE optional header".into());
    }
    let magic = u16::from_le_bytes(bytes[opt..opt + 2].try_into().unwrap());
    let dd_off = if magic == 0x20b {
        opt + 112
    } else if magic == 0x10b {
        opt + 96
    } else {
        return Ok((false, false));
    };
    // Debug directory is data directory index 6.
    let debug_entry = dd_off + 6 * 8;
    if debug_entry + 8 > opt + opt_size || debug_entry + 8 > bytes.len() {
        return Ok((false, false));
    }
    let rva = u32::from_le_bytes(bytes[debug_entry..debug_entry + 4].try_into().unwrap());
    let size = u32::from_le_bytes(bytes[debug_entry + 4..debug_entry + 8].try_into().unwrap());
    let mut debug = false;
    if rva != 0 && size != 0 {
        if let Some(file_off) = pe_rva_to_offset(bytes, pe_off, rva) {
            let dir_end = file_off.saturating_add(size as usize).min(bytes.len());
            let mut cursor = file_off;
            // IMAGE_DEBUG_DIRECTORY entries are 28 bytes. Follow PointerToRawData
            // so CodeView/PDB payloads are stripped, not just the directory table.
            while cursor + 28 <= dir_end {
                let payload_size =
                    u32::from_le_bytes(bytes[cursor + 16..cursor + 20].try_into().unwrap())
                        as usize;
                let payload_ptr =
                    u32::from_le_bytes(bytes[cursor + 24..cursor + 28].try_into().unwrap())
                        as usize;
                if payload_ptr != 0 && payload_size != 0 {
                    zero_range(bytes, payload_ptr, payload_size);
                }
                cursor += 28;
            }
            if file_off < dir_end {
                bytes[file_off..dir_end].fill(0);
            }
        }
        bytes[debug_entry..debug_entry + 8].fill(0);
        debug = true;
    }
    // COFF symbol table pointer/count sit at the end of the COFF header.
    let sym_ptr = u32::from_le_bytes(bytes[coff + 8..coff + 12].try_into().unwrap()) as usize;
    let sym_count = u32::from_le_bytes(bytes[coff + 12..coff + 16].try_into().unwrap()) as usize;
    let mut symbols = false;
    if sym_ptr != 0 && sym_count != 0 {
        let table_bytes = sym_count.saturating_mul(18);
        let end = sym_ptr.saturating_add(table_bytes).min(bytes.len());
        if sym_ptr < bytes.len() {
            bytes[sym_ptr..end].fill(0);
            symbols = true;
        }
        bytes[coff + 8..coff + 16].fill(0);
    }
    Ok((debug, symbols))
}

fn pe_rva_to_offset(bytes: &[u8], pe_off: usize, rva: u32) -> Option<usize> {
    let coff = pe_off + 4;
    let nsec = u16::from_le_bytes(bytes.get(coff + 2..coff + 4)?.try_into().ok()?) as usize;
    let opt_size = u16::from_le_bytes(bytes.get(coff + 16..coff + 18)?.try_into().ok()?) as usize;
    let mut sec = coff + 20 + opt_size;
    for _ in 0..nsec.min(96) {
        let hdr = bytes.get(sec..sec + 40)?;
        let va = u32::from_le_bytes(hdr[12..16].try_into().ok()?);
        let raw_size = u32::from_le_bytes(hdr[16..20].try_into().ok()?);
        let raw_ptr = u32::from_le_bytes(hdr[20..24].try_into().ok()?);
        let vsize = u32::from_le_bytes(hdr[8..12].try_into().ok()?);
        let span = raw_size.max(vsize);
        if rva >= va && rva < va.saturating_add(span) {
            return Some(raw_ptr as usize + (rva - va) as usize);
        }
        sec += 40;
    }
    None
}

fn strip_macho(bytes: &mut [u8]) -> Result<(bool, bool), String> {
    if bytes.len() < 32 {
        return Err("truncated Mach-O".into());
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if magic == 0xCAFEBABE || magic == 0xBEBAFECA {
        // Fat archives: leave slices intact rather than risk breaking the table.
        return Ok((false, false));
    }
    let swap = magic == 0xCEFAEDFE || magic == 0xCFFAEDFE;
    let is64 = magic == 0xFEEDFACF || magic == 0xCFFAEDFE;
    let ncmds = read_u32_endian(bytes, 16, swap)? as usize;
    let sizeofcmds = read_u32_endian(bytes, 20, swap)? as usize;
    let header = if is64 { 32 } else { 28 };
    if header + sizeofcmds > bytes.len() {
        return Err("Mach-O load commands out of bounds".into());
    }
    let mut off = header;
    let mut debug = false;
    let mut symbols = false;
    for _ in 0..ncmds.min(4096) {
        if off + 8 > bytes.len() {
            break;
        }
        let cmd = read_u32_endian(bytes, off, swap)?;
        let cmdsize = read_u32_endian(bytes, off + 4, swap)? as usize;
        if cmdsize < 8 || off + cmdsize > bytes.len() {
            break;
        }
        // LC_SYMTAB = 0x2. Keep load-time symbols for dylibs/bundles; strip
        // execute/object images where the table is debug metadata.
        if cmd == 0x2 && cmdsize >= 24 {
            let filetype = read_u32_endian(bytes, 12, swap)?;
            let safe_to_strip_symbols = matches!(filetype, 1 | 2); // MH_OBJECT, MH_EXECUTE
            if safe_to_strip_symbols {
                let symoff = read_u32_endian(bytes, off + 8, swap)? as usize;
                let nsyms = read_u32_endian(bytes, off + 12, swap)? as usize;
                let stroff = read_u32_endian(bytes, off + 16, swap)? as usize;
                let strsize = read_u32_endian(bytes, off + 20, swap)? as usize;
                let nlist = if is64 { 16 } else { 12 };
                zero_range(bytes, symoff, nsyms.saturating_mul(nlist));
                zero_range(bytes, stroff, strsize);
                symbols = true;
            }
        }
        // LC_SEGMENT_64 = 0x19, LC_SEGMENT = 0x1
        if (cmd == 0x19 || cmd == 0x1) && cmdsize >= 16 {
            let segname = &bytes[off + 8..off + 24.min(off + cmdsize)];
            if segname.starts_with(b"__DWARF") {
                let (fileoff, filesize) = if cmd == 0x19 && cmdsize >= 72 {
                    (
                        read_u64_endian(bytes, off + 40, swap)? as usize,
                        read_u64_endian(bytes, off + 48, swap)? as usize,
                    )
                } else if cmdsize >= 56 {
                    (
                        read_u32_endian(bytes, off + 32, swap)? as usize,
                        read_u32_endian(bytes, off + 36, swap)? as usize,
                    )
                } else {
                    (0, 0)
                };
                zero_range(bytes, fileoff, filesize);
                debug = true;
            }
        }
        off += cmdsize;
    }
    Ok((debug, symbols))
}

fn zero_range(bytes: &mut [u8], off: usize, len: usize) {
    if off >= bytes.len() || len == 0 {
        return;
    }
    let end = off.saturating_add(len).min(bytes.len());
    bytes[off..end].fill(0);
}

fn read_u32_endian(bytes: &[u8], off: usize, swap: bool) -> Result<u32, String> {
    let raw: [u8; 4] = bytes
        .get(off..off + 4)
        .ok_or("truncated Mach-O field")?
        .try_into()
        .unwrap();
    Ok(if swap {
        u32::from_be_bytes(raw)
    } else {
        u32::from_le_bytes(raw)
    })
}

fn read_u64_endian(bytes: &[u8], off: usize, swap: bool) -> Result<u64, String> {
    let raw: [u8; 8] = bytes
        .get(off..off + 8)
        .ok_or("truncated Mach-O field")?
        .try_into()
        .unwrap();
    Ok(if swap {
        u64::from_be_bytes(raw)
    } else {
        u64::from_le_bytes(raw)
    })
}

/// Tiny ELF64 fixture with a `.debug_info` marker and a `.symtab` name.
pub fn encode_elf_fixture(debug_marker: &str, symbol: &str) -> Vec<u8> {
    // Layout:
    // 0x00 ELF header (64)
    // 0x40 section headers: null, .shstrtab, .debug_info, .symtab, .strtab (5 * 64)
    // then payloads
    let shstr = b"\0.shstrtab\0.debug_info\0.symtab\0.strtab\0";
    let debug = debug_marker.as_bytes();
    let strtab = {
        let mut s = vec![0u8];
        s.extend_from_slice(symbol.as_bytes());
        s.push(0);
        s
    };
    let symtab = vec![0u8; 24];
    let ehsize = 64usize;
    let shentsize = 64usize;
    let shnum = 5usize;
    let shoff = ehsize;
    let mut cursor = shoff + shentsize * shnum;
    let shstr_off = cursor;
    cursor += shstr.len();
    let debug_off = cursor;
    cursor += debug.len();
    let sym_off = cursor;
    cursor += symtab.len();
    let str_off = cursor;
    cursor += strtab.len();

    let mut out = vec![0u8; cursor];
    out[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    out[4] = 2; // ELF64
    out[5] = 1; // little endian
    out[6] = 1;
    out[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    out[52..54].copy_from_slice(&(ehsize as u16).to_le_bytes());
    out[58..60].copy_from_slice(&(shentsize as u16).to_le_bytes());
    out[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
    out[62..64].copy_from_slice(&1u16.to_le_bytes()); // shstrndx

    write_shdr(&mut out, shoff, 1, 1, 3, shstr_off, shstr.len()); // .shstrtab
    write_shdr(&mut out, shoff, 2, 11, 1, debug_off, debug.len()); // .debug_info SHT_PROGBITS
    write_shdr(&mut out, shoff, 3, 23, 2, sym_off, symtab.len()); // .symtab
    write_shdr(&mut out, shoff, 4, 31, 3, str_off, strtab.len()); // .strtab
    out[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
    out[debug_off..debug_off + debug.len()].copy_from_slice(debug);
    out[sym_off..sym_off + symtab.len()].copy_from_slice(&symtab);
    out[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
    out
}

fn write_shdr(
    out: &mut [u8],
    shoff: usize,
    idx: usize,
    name: u32,
    sh_type: u32,
    offset: usize,
    size: usize,
) {
    let start = shoff + idx * 64;
    out[start..start + 4].copy_from_slice(&name.to_le_bytes());
    out[start + 4..start + 8].copy_from_slice(&sh_type.to_le_bytes());
    out[start + 24..start + 32].copy_from_slice(&(offset as u64).to_le_bytes());
    out[start + 32..start + 40].copy_from_slice(&(size as u64).to_le_bytes());
}

pub fn find_native_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
        for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if meta.is_dir() {
                walk(&path, out)?;
            } else if meta.is_file() {
                if let Ok(bytes) = fs::read(&path) {
                    if detect_native(&bytes).is_some() {
                        out.push(path);
                    }
                }
            }
        }
        Ok(())
    }
    walk(root, &mut out)?;
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    #[test]
    fn elf_strip_removes_debug_marker_and_symbol() {
        let mut bytes = encode_elf_fixture("NREA-DEBUG-MARKER", "secret_symbol");
        assert!(bytes.windows(17).any(|w| w == b"NREA-DEBUG-MARKER"));
        assert!(bytes.windows(13).any(|w| w == b"secret_symbol"));
        let (fmt, debug, symbols) = strip_native(&mut bytes).unwrap();
        assert_eq!(fmt, NativeFormat::Elf);
        assert!(debug);
        assert!(symbols);
        assert!(!bytes.windows(17).any(|w| w == b"NREA-DEBUG-MARKER"));
        assert!(!bytes.windows(13).any(|w| w == b"secret_symbol"));
    }

    fn elf64_le_to_be(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes[5] = 2;
        bytes[16..18].reverse();
        bytes[18..20].reverse();
        bytes[20..24].reverse();
        bytes[24..32].reverse();
        bytes[32..40].reverse();
        bytes[40..48].reverse();
        bytes[48..52].reverse();
        bytes[52..54].reverse();
        bytes[54..56].reverse();
        bytes[56..58].reverse();
        bytes[58..60].reverse();
        bytes[60..62].reverse();
        bytes[62..64].reverse();
        let shoff = u64::from_be_bytes(bytes[40..48].try_into().unwrap()) as usize;
        let shentsize = u16::from_be_bytes(bytes[58..60].try_into().unwrap()) as usize;
        let shnum = u16::from_be_bytes(bytes[60..62].try_into().unwrap()) as usize;
        for i in 0..shnum {
            let start = shoff + i * shentsize;
            bytes[start..start + 4].reverse();
            bytes[start + 4..start + 8].reverse();
            bytes[start + 8..start + 16].reverse();
            bytes[start + 16..start + 24].reverse();
            bytes[start + 24..start + 32].reverse();
            bytes[start + 32..start + 40].reverse();
            bytes[start + 40..start + 44].reverse();
            bytes[start + 44..start + 48].reverse();
            bytes[start + 48..start + 56].reverse();
            bytes[start + 56..start + 64].reverse();
        }
        bytes
    }

    #[test]
    fn elf_strip_supports_big_endian() {
        let mut bytes = elf64_le_to_be(encode_elf_fixture("NREA-DEBUG-MARKER", "secret_symbol"));
        assert_eq!(bytes[5], 2);
        assert!(bytes.windows(17).any(|w| w == b"NREA-DEBUG-MARKER"));
        let (fmt, debug, symbols) = strip_native(&mut bytes).unwrap();
        assert_eq!(fmt, NativeFormat::Elf);
        assert!(debug);
        assert!(symbols);
        assert!(!bytes.windows(17).any(|w| w == b"NREA-DEBUG-MARKER"));
        assert!(!bytes.windows(13).any(|w| w == b"secret_symbol"));
    }

    fn fixture(rel: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel);
        fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    }

    #[test]
    fn strip_real_elf_pe_and_macho_debug_metadata() {
        let mut elf =
            fixture("fixtures/native-audit-demo/release/baseline/linux/native-audit-debug.elf");
        let elf_marker = b"src/native_audit_demo.c";
        assert!(elf.windows(elf_marker.len()).any(|w| w == elf_marker));
        let (fmt, debug, symbols) = strip_native(&mut elf).unwrap();
        assert_eq!(fmt, NativeFormat::Elf);
        assert!(debug);
        assert!(symbols);
        assert!(!elf.windows(elf_marker.len()).any(|w| w == elf_marker));
        assert!(elf.windows(7).any(|w| w == b".dynsym"));

        let mut pe =
            fixture("fixtures/native-audit-demo/release/baseline/win/native-audit-debug.exe");
        let pe_marker = b"native-audit-debug.pdb";
        assert!(pe.windows(pe_marker.len()).any(|w| w == pe_marker));
        let (fmt, debug, _) = strip_native(&mut pe).unwrap();
        assert_eq!(fmt, NativeFormat::Pe);
        assert!(debug);
        assert!(!pe.windows(pe_marker.len()).any(|w| w == pe_marker));

        let mut macho =
            fixture("fixtures/macho-audit-demo/release/baseline/macho/native-audit-debug.macho");
        // The committed fixture's DWARF payload is already zeroed; plant a marker
        // in the __DWARF file range so the strip is observable.
        let dwarf_off = 624usize;
        let macho_marker = b"NREA-MACHO-DWARF";
        macho[dwarf_off..dwarf_off + macho_marker.len()].copy_from_slice(macho_marker);
        assert!(macho.windows(macho_marker.len()).any(|w| w == macho_marker));
        let (fmt, debug, symbols) = strip_native(&mut macho).unwrap();
        assert_eq!(fmt, NativeFormat::MachO);
        assert!(debug);
        assert!(symbols);
        assert!(!macho.windows(macho_marker.len()).any(|w| w == macho_marker));
        assert!(macho.windows(6).any(|w| w == b"__TEXT"));
    }

    #[test]
    fn native_manifest_detects_tamper() {
        let dir = std::env::temp_dir().join(format!(
            "nrea-native-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let elf = encode_elf_fixture("DBG", "sym");
        fs::write(dir.join("game.bin"), elf).unwrap();
        let key = SigningKey::generate(&mut UnwrapErr(SysRng));
        harden_native_release(&dir, &key).unwrap();
        verify_native_release(&dir, Some(&key.verifying_key())).unwrap();
        let mut tampered = fs::read(dir.join("game.bin")).unwrap();
        tampered[0] ^= 0x01;
        fs::write(dir.join("game.bin"), tampered).unwrap();
        let err = verify_native_release(&dir, Some(&key.verifying_key())).unwrap_err();
        assert!(err.contains("mismatch") || err.contains("modified"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_verify_detects_missing_unexpected_and_unsafe_paths() {
        let dir = std::env::temp_dir().join(format!(
            "nrea-native-inventory-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let elf = encode_elf_fixture("DBG", "sym");
        fs::write(dir.join("game.bin"), &elf).unwrap();
        let key = SigningKey::generate(&mut UnwrapErr(SysRng));
        harden_native_release(&dir, &key).unwrap();
        verify_native_release(&dir, Some(&key.verifying_key())).unwrap();

        fs::write(dir.join("extra.bin"), encode_elf_fixture("X", "y")).unwrap();
        let err = verify_native_release(&dir, Some(&key.verifying_key())).unwrap_err();
        assert!(err.contains("unexpected native"), "{err}");
        fs::remove_file(dir.join("extra.bin")).unwrap();

        fs::remove_file(dir.join("game.bin")).unwrap();
        let err = verify_native_release(&dir, Some(&key.verifying_key())).unwrap_err();
        assert!(
            err.contains("missing") || err.contains("unreadable"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_verify_reports_missing_and_unexpected_together() {
        let dir = std::env::temp_dir().join(format!(
            "nrea-native-inventory-both-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("game.bin"), encode_elf_fixture("DBG", "sym")).unwrap();
        let key = SigningKey::generate(&mut UnwrapErr(SysRng));
        harden_native_release(&dir, &key).unwrap();
        fs::remove_file(dir.join("game.bin")).unwrap();
        fs::write(dir.join("extra.bin"), encode_elf_fixture("X", "y")).unwrap();
        let err = verify_native_release(&dir, Some(&key.verifying_key())).unwrap_err();
        assert!(err.contains("unexpected native"), "{err}");
        assert!(
            err.contains("missing") || err.contains("unreadable"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_verify_rejects_unsupported_schema() {
        let dir = std::env::temp_dir().join(format!(
            "nrea-native-schema-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("game.bin"), encode_elf_fixture("DBG", "sym")).unwrap();
        let key = SigningKey::generate(&mut UnwrapErr(SysRng));
        harden_native_release(&dir, &key).unwrap();
        let mut manifest: NativeIntegrityManifest =
            serde_json::from_slice(&fs::read(dir.join(NATIVE_MANIFEST_FILE)).unwrap()).unwrap();
        manifest.schema = "nrea-native-integrity/v0".into();
        let json = serde_json::to_vec_pretty(&manifest).unwrap();
        fs::write(dir.join(NATIVE_MANIFEST_FILE), &json).unwrap();
        let sig = key.sign(&json);
        let envelope = NativeSignature {
            schema: NATIVE_SIGNATURE_SCHEMA.into(),
            public_key: hex::encode(key.verifying_key().as_bytes()),
            signature: hex::encode(sig.to_bytes()),
        };
        fs::write(
            dir.join(NATIVE_SIGNATURE_FILE),
            serde_json::to_vec_pretty(&envelope).unwrap(),
        )
        .unwrap();
        let err = verify_native_release(&dir, Some(&key.verifying_key())).unwrap_err();
        assert!(err.contains("unsupported native integrity schema"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_native_binary_fails_closed() {
        let dir = std::env::temp_dir().join(format!(
            "nrea-native-oversize-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("huge.bin");
        let mut file = fs::File::create(&path).unwrap();
        use std::io::Write;
        file.write_all(b"\x7fELF").unwrap();
        file.set_len(MAX_NATIVE_BYTES + 1).unwrap();
        drop(file);
        let key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let err = harden_native_release(&dir, &key).unwrap_err();
        assert!(err.contains("exceeds size limit"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
