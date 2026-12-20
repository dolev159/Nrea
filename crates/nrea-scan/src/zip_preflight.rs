//! Bounded ZIP/JAR central-directory preflight.
//!
//! The `zip` crate parses the full central directory in `ZipArchive::new`.
//! This module reads only the End of Central Directory (and ZIP64 records)
//! so entry-count and directory-size limits can be enforced *before* that
//! expensive parse.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
const EOCD_MIN_LEN: u64 = 22;
const MAX_COMMENT: u64 = 65_535;
const ZIP64_LOCATOR_LEN: u64 = 20;
const ZIP64_EOCD_MIN_LEN: u64 = 56;

/// Result of a successful ZIP directory preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipPreflight {
    pub entries: u64,
    pub central_directory_bytes: u64,
    pub central_directory_offset: u64,
}

fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn read_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < EOCD_MIN_LEN as usize {
        return None;
    }
    let max_back = tail.len() - EOCD_MIN_LEN as usize;
    for back in 0..=max_back {
        let i = max_back - back;
        if read_u32(tail, i) != EOCD_SIG {
            continue;
        }
        let comment_len = read_u16(tail, i + 20) as usize;
        if i + EOCD_MIN_LEN as usize + comment_len == tail.len() {
            return Some(i);
        }
    }
    None
}

fn validate_zip_limits(len: u64, max_archive_bytes: u64) -> Result<(), String> {
    if len == 0 {
        return Err("archive file is empty (not a readable zip/jar archive)".into());
    }
    if len > max_archive_bytes {
        return Err(format!(
            "archive file size {len} bytes exceeds limit {max_archive_bytes} bytes"
        ));
    }
    if len < EOCD_MIN_LEN {
        return Err("archive is truncated (no ZIP end-of-central-directory record)".into());
    }
    Ok(())
}

fn finish_preflight(
    len: u64,
    entries: u64,
    cd_size: u64,
    cd_offset: u64,
    max_entries: u64,
    max_cd_bytes: u64,
) -> Result<ZipPreflight, String> {
    if entries > max_entries {
        return Err(format!(
            "archive declares {entries} central-directory entries; limit is {max_entries} (refusing to parse the directory)"
        ));
    }
    if cd_size > max_cd_bytes {
        return Err(format!(
            "archive central directory is {cd_size} bytes; memory limit is {max_cd_bytes} bytes (refusing to parse the directory)"
        ));
    }
    if cd_offset.saturating_add(cd_size) > len {
        return Err("archive central directory is truncated or out of bounds".into());
    }
    Ok(ZipPreflight {
        entries,
        central_directory_bytes: cd_size,
        central_directory_offset: cd_offset,
    })
}

fn parse_eocd_fields(eocd: &[u8]) -> Result<(u64, u64, u64, bool), String> {
    if eocd.len() < EOCD_MIN_LEN as usize {
        return Err("archive is truncated (no ZIP end-of-central-directory record)".into());
    }
    let entries = read_u16(eocd, 10) as u64;
    let cd_size = read_u32(eocd, 12) as u64;
    let cd_offset = read_u32(eocd, 16) as u64;
    let disk = read_u16(eocd, 4);
    let cd_disk = read_u16(eocd, 6);
    if disk != 0 || cd_disk != 0 {
        return Err("multi-disk ZIP archives are not supported".into());
    }
    let needs_zip64 = entries == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff;
    Ok((entries, cd_size, cd_offset, needs_zip64))
}

fn parse_zip64_records(locator: &[u8], z64: &[u8], len: u64) -> Result<(u64, u64, u64), String> {
    if locator.len() < ZIP64_LOCATOR_LEN as usize || read_u32(locator, 0) != ZIP64_LOCATOR_SIG {
        return Err("ZIP64 archive is missing a valid locator record".into());
    }
    let zip64_off = read_u64(locator, 8);
    if zip64_off.saturating_add(ZIP64_EOCD_MIN_LEN) > len {
        return Err("ZIP64 end-of-central-directory offset is out of bounds".into());
    }
    if z64.len() < ZIP64_EOCD_MIN_LEN as usize || read_u32(z64, 0) != ZIP64_EOCD_SIG {
        return Err("ZIP64 end-of-central-directory record is invalid".into());
    }
    Ok((read_u64(z64, 32), read_u64(z64, 40), read_u64(z64, 48)))
}

/// Inspect ZIP metadata without constructing a `ZipArchive`.
///
/// Fails closed when the archive is empty, oversized, missing an EOCD,
/// declares more entries than `max_entries`, or declares a central directory
/// larger than `max_cd_bytes`.
pub fn preflight_zip_file(
    path: &Path,
    max_archive_bytes: u64,
    max_entries: u64,
    max_cd_bytes: u64,
) -> Result<ZipPreflight, String> {
    let mut file = File::open(path).map_err(|e| format!("open archive: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("stat archive: {e}"))?;
    if !meta.is_file() {
        return Err("archive path is not a regular file".into());
    }
    let len = meta.len();
    validate_zip_limits(len, max_archive_bytes)?;

    let tail_len = len.min(EOCD_MIN_LEN + MAX_COMMENT);
    file.seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|e| format!("seek archive: {e}"))?;
    let mut tail = vec![0u8; tail_len as usize];
    file.read_exact(&mut tail)
        .map_err(|e| format!("read archive trailer: {e}"))?;

    let eocd_rel = find_eocd(&tail).ok_or_else(|| {
        "archive is not a readable zip/jar archive (missing end-of-central-directory)".to_string()
    })?;
    let (mut entries, mut cd_size, mut cd_offset, needs_zip64) =
        parse_eocd_fields(&tail[eocd_rel..])?;

    if needs_zip64 {
        let eocd_abs = len - tail_len + eocd_rel as u64;
        if eocd_abs < ZIP64_LOCATOR_LEN {
            return Err("ZIP64 archive is missing the locator record".into());
        }
        file.seek(SeekFrom::Start(eocd_abs - ZIP64_LOCATOR_LEN))
            .map_err(|e| format!("seek ZIP64 locator: {e}"))?;
        let mut locator = [0u8; ZIP64_LOCATOR_LEN as usize];
        file.read_exact(&mut locator)
            .map_err(|e| format!("read ZIP64 locator: {e}"))?;
        let zip64_off = read_u64(&locator, 8);
        if zip64_off.saturating_add(ZIP64_EOCD_MIN_LEN) > len {
            return Err("ZIP64 end-of-central-directory offset is out of bounds".into());
        }
        file.seek(SeekFrom::Start(zip64_off))
            .map_err(|e| format!("seek ZIP64 EOCD: {e}"))?;
        let mut z64 = [0u8; ZIP64_EOCD_MIN_LEN as usize];
        file.read_exact(&mut z64)
            .map_err(|e| format!("read ZIP64 EOCD: {e}"))?;
        (entries, cd_size, cd_offset) = parse_zip64_records(&locator, &z64, len)?;
    }

    finish_preflight(len, entries, cd_size, cd_offset, max_entries, max_cd_bytes)
}

/// In-memory ZIP preflight for nested archive bytes.
pub fn preflight_zip_bytes(
    bytes: &[u8],
    max_archive_bytes: u64,
    max_entries: u64,
    max_cd_bytes: u64,
) -> Result<ZipPreflight, String> {
    let len = bytes.len() as u64;
    validate_zip_limits(len, max_archive_bytes)?;
    let tail_len = (len.min(EOCD_MIN_LEN + MAX_COMMENT)) as usize;
    let tail = &bytes[bytes.len() - tail_len..];
    let eocd_rel = find_eocd(tail).ok_or_else(|| {
        "archive is not a readable zip/jar archive (missing end-of-central-directory)".to_string()
    })?;
    let (mut entries, mut cd_size, mut cd_offset, needs_zip64) =
        parse_eocd_fields(&tail[eocd_rel..])?;
    if needs_zip64 {
        let eocd_abs = len - tail_len as u64 + eocd_rel as u64;
        if eocd_abs < ZIP64_LOCATOR_LEN {
            return Err("ZIP64 archive is missing the locator record".into());
        }
        let locator_off = (eocd_abs - ZIP64_LOCATOR_LEN) as usize;
        let locator = bytes
            .get(locator_off..locator_off + ZIP64_LOCATOR_LEN as usize)
            .ok_or_else(|| "ZIP64 archive is missing a valid locator record".to_string())?;
        let zip64_off = read_u64(locator, 8);
        if zip64_off.saturating_add(ZIP64_EOCD_MIN_LEN) > len {
            return Err("ZIP64 end-of-central-directory offset is out of bounds".into());
        }
        let z64_off = zip64_off as usize;
        let z64 = bytes
            .get(z64_off..z64_off + ZIP64_EOCD_MIN_LEN as usize)
            .ok_or_else(|| "ZIP64 end-of-central-directory record is invalid".to_string())?;
        (entries, cd_size, cd_offset) = parse_zip64_records(locator, z64, len)?;
    }
    finish_preflight(len, entries, cd_size, cd_offset, max_entries, max_cd_bytes)
}

/// True for packed containers the built-in Rust scanner still does not inspect.
pub fn is_uninspected_packed_archive(_rel: &str) -> bool {
    false
}

/// True for nested archive names found inside an inspected JAR/WAR/ZIP.
pub fn is_nested_archive_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".jar")
        || lower.ends_with(".war")
        || lower.ends_with(".zip")
        || lower.ends_with(".apk")
        || lower.ends_with(".aab")
        || lower.ends_with(".whl")
        || lower.ends_with(".tar")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.bz2")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "nrea-zip-preflight-{tag}-{}-{nanos}",
            std::process::id()
        ))
    }

    fn write_minimal_zip(path: &Path, entries: u16, cd_size: u32) {
        // Local file header + empty stored file "a" + central directory + EOCD.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        bytes.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(&0u32.to_le_bytes()); // crc
        bytes.extend_from_slice(&0u32.to_le_bytes()); // compressed
        bytes.extend_from_slice(&0u32.to_le_bytes()); // uncompressed
        bytes.extend_from_slice(&1u16.to_le_bytes()); // name len
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.push(b'a');
        let cd_offset = bytes.len() as u32;
        bytes.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        bytes.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.push(b'a');
        let actual_cd = (bytes.len() as u32) - cd_offset;
        bytes.extend_from_slice(&EOCD_SIG.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&entries.to_le_bytes());
        bytes.extend_from_slice(&entries.to_le_bytes());
        bytes.extend_from_slice(&cd_size.max(actual_cd).to_le_bytes());
        bytes.extend_from_slice(&cd_offset.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        let mut f = File::create(path).unwrap();
        f.write_all(&bytes).unwrap();
    }

    #[test]
    fn preflight_reads_entry_count_without_ziparchive() {
        let path = temp_path("ok");
        write_minimal_zip(&path, 1, 0);
        let pre = preflight_zip_file(&path, 1024 * 1024, 10, 1024 * 1024).unwrap();
        assert_eq!(pre.entries, 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn preflight_rejects_entry_count_before_parse() {
        let path = temp_path("many");
        write_minimal_zip(&path, 50, 0);
        let err = preflight_zip_file(&path, 1024 * 1024, 10, 1024 * 1024).unwrap_err();
        assert!(err.contains("central-directory entries"), "{err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn preflight_rejects_oversized_central_directory() {
        let path = temp_path("cd");
        write_minimal_zip(&path, 1, 4096);
        let err = preflight_zip_file(&path, 1024 * 1024, 10, 128).unwrap_err();
        assert!(
            err.contains("central directory") || err.contains("truncated"),
            "{err}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn packed_archive_detection() {
        assert!(!is_uninspected_packed_archive("app.apk"));
        assert!(!is_uninspected_packed_archive("game.aab"));
        assert!(!is_uninspected_packed_archive("ios/app.ipa"));
        assert!(!is_uninspected_packed_archive("resources/app.asar"));
        assert!(!is_uninspected_packed_archive("bundle.zip"));
        assert!(!is_uninspected_packed_archive("bundle.tar.gz"));
        assert!(!is_uninspected_packed_archive("lib.jar"));
        assert!(is_nested_archive_entry("BOOT-INF/lib/dep.jar"));
        assert!(is_nested_archive_entry("vendor/pkg.whl"));
    }
}
