use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

pub type NreaResult<T> = Result<T, String>;

/// UTC timestamp formatted as YYYY-MM-DDTHH:MM:SSZ without external crates.
pub fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_utc(secs)
}

pub fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn sha256_file(path: &Path) -> NreaResult<(String, u64)> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        h.update(&buf[..n]);
    }
    Ok((hex::encode(h.finalize()), total))
}

/// Read a regular file as lossy UTF-8 text, failing closed when the file
/// exceeds `max_bytes` or is a symlink/reparse point.
pub fn read_text_bounded(path: &Path, max_bytes: u64) -> NreaResult<String> {
    reject_link_components(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let link_meta =
        fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if is_link_or_reparse(&link_meta) {
        return Err(format!(
            "refusing to read symlink or reparse point: {}",
            path.display()
        ));
    }
    if !link_meta.is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    if link_meta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds size limit ({} bytes)",
            path.display(),
            max_bytes
        ));
    }
    let f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file {} exceeds size limit ({} bytes)",
            path.display(),
            max_bytes
        ));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn path_label(root: &Path) -> String {
    root.canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
        .or_else(|| root.file_name().map(|s| s.to_string_lossy().into_owned()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "artifact".to_string())
}

/// Reject symlink/reparse points on every existing component of `path`.
pub fn reject_link_components(path: &Path) -> NreaResult<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        // A drive prefix (including verbatim `\\?\C:`) or the root cannot be
        // a link and cannot always be stat'ed on its own.
        if matches!(
            component,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_link_or_reparse(&meta) {
                    return Err(format!(
                        "path '{}' contains a symlink or reparse point at '{}'",
                        path.display(),
                        current.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!(
                    "cannot stat path component '{}': {e}",
                    current.display()
                ));
            }
        }
    }
    Ok(())
}

/// Detect symlinks and Windows reparse points (junctions, mount points).
#[cfg(windows)]
pub fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// Detect symlinks and Windows reparse points (junctions, mount points).
#[cfg(not(windows))]
pub fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub max_depth: usize,
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub compute_hashes: bool,
    pub exclude_dirs: Vec<String>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        WalkOptions {
            max_depth: 32,
            max_files: 20_000,
            max_total_bytes: 4 * 1024 * 1024 * 1024,
            compute_hashes: false,
            exclude_dirs: vec![".git".to_string()],
        }
    }
}

#[derive(Debug, Clone)]
pub struct WalkedFile {
    /// Relative path with forward slashes.
    pub rel: String,
    pub abs: PathBuf,
    pub size: u64,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SkippedEntry {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct WalkResult {
    pub files: Vec<WalkedFile>,
    pub skipped: Vec<SkippedEntry>,
    pub directories: usize,
    pub total_bytes: u64,
    pub truncated: bool,
    /// Entries that exist but could not be stat'ed or read (permission errors,
    /// files removed or locked mid-walk). They are listed in `skipped` and are
    /// never counted as inspected.
    pub unreadable: usize,
}

impl WalkResult {
    /// True when the walk did not cover every regular file under the root:
    /// a limit was hit or an entry could not be read.
    pub fn is_partial(&self) -> bool {
        self.truncated || self.unreadable > 0
    }
}

pub fn normalize_rel(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Bounded, deterministic traversal. Never follows symlinks or junctions,
/// never scans disk roots, and stops at explicit depth/file/byte limits.
pub fn walk(root: &Path, opts: &WalkOptions) -> NreaResult<WalkResult> {
    let root_meta =
        fs::symlink_metadata(root).map_err(|e| format!("stat {}: {e}", root.display()))?;
    if is_link_or_reparse(&root_meta) {
        return Err(format!(
            "refusing to scan a symlink or reparse point root: {}",
            root.display()
        ));
    }
    if !root_meta.is_dir() {
        return Err(format!("not a directory: {}", root.display()));
    }
    let root_canon = root
        .canonicalize()
        .map_err(|e| format!("canonicalize {}: {e}", root.display()))?;
    if root_canon.parent().is_none() {
        return Err("refusing to scan a filesystem root".to_string());
    }
    let mut result = WalkResult::default();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root_canon.clone(), String::new(), 0)];
    while let Some((dir, rel_dir, depth)) = stack.pop() {
        result.directories = result.directories.saturating_add(1);
        let rd = fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        let mut entries: Vec<fs::DirEntry> = Vec::new();
        let entry_cap = opts.max_files.saturating_mul(2).clamp(1024, 200_000);
        for e in rd {
            if entries.len() >= entry_cap {
                result.skipped.push(SkippedEntry {
                    path: if rel_dir.is_empty() {
                        ".".to_string()
                    } else {
                        rel_dir.clone()
                    },
                    reason: format!("directory entry cap {entry_cap} exceeded"),
                });
                result.truncated = true;
                break;
            }
            entries.push(e.map_err(|e| format!("read_dir entry {}: {e}", dir.display()))?);
        }
        entries.sort_by_key(|e| e.file_name());
        let mut subdirs: Vec<(PathBuf, String, usize)> = Vec::new();
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let abs = entry.path();
            let meta = match fs::symlink_metadata(&abs) {
                Ok(m) => m,
                Err(e) => {
                    result.skipped.push(SkippedEntry {
                        path: rel,
                        reason: format!("stat failed: {e}"),
                    });
                    result.unreadable += 1;
                    continue;
                }
            };
            if is_link_or_reparse(&meta) {
                result.skipped.push(SkippedEntry {
                    path: rel,
                    reason: "symlink or reparse point not followed".to_string(),
                });
                continue;
            }
            if meta.is_dir() {
                if opts
                    .exclude_dirs
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&name))
                {
                    result.skipped.push(SkippedEntry {
                        path: rel,
                        reason: "excluded directory".to_string(),
                    });
                    continue;
                }
                let next_depth = depth.saturating_add(1);
                if next_depth > opts.max_depth {
                    result.skipped.push(SkippedEntry {
                        path: rel,
                        reason: format!("max depth {} exceeded", opts.max_depth),
                    });
                    result.truncated = true;
                    continue;
                }
                subdirs.push((abs, rel, next_depth));
            } else if meta.is_file() {
                if result.files.len() >= opts.max_files {
                    result.skipped.push(SkippedEntry {
                        path: rel,
                        reason: format!("max files {} exceeded", opts.max_files),
                    });
                    result.truncated = true;
                    break;
                }
                let size = meta.len();
                let exceeds_total = match result.total_bytes.checked_add(size) {
                    Some(total) => total > opts.max_total_bytes,
                    None => true,
                };
                if exceeds_total {
                    result.skipped.push(SkippedEntry {
                        path: rel,
                        reason: format!("max total bytes {} exceeded", opts.max_total_bytes),
                    });
                    result.truncated = true;
                    break;
                }
                let sha256 = if opts.compute_hashes {
                    match sha256_file(&abs) {
                        Ok((h, _)) => Some(h),
                        Err(e) => {
                            result.skipped.push(SkippedEntry {
                                path: rel,
                                reason: format!("unreadable: {e}"),
                            });
                            result.unreadable += 1;
                            continue;
                        }
                    }
                } else {
                    None
                };
                result.total_bytes += size;
                result.files.push(WalkedFile {
                    rel,
                    abs,
                    size,
                    sha256,
                });
            } else {
                result.skipped.push(SkippedEntry {
                    path: rel,
                    reason: "not a regular file or directory".to_string(),
                });
            }
        }
        // Reverse so sorted ascending order is processed (stack is LIFO).
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
        if result.truncated {
            break;
        }
    }
    result.files.sort_by(|a, b| a.rel.cmp(&b.rel));
    result.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(result)
}

/// Validate one normal path component against ambiguous/unsafe platform forms.
fn validate_rel_component(name: &str, rel: &str) -> NreaResult<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!("unsafe path component in: {rel}"));
    }
    if name.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(format!("control character in path: {rel}"));
    }
    // Apply Windows-ambiguity checks on every platform so manifests produced on
    // Linux/macOS verify identically on Windows (cross-platform path safety).
    // Reject backslashes, NTFS alternate data streams, and drive-relative syntax.
    if name.contains('\\') || name.contains(':') {
        return Err(format!(
            "unsafe separator or colon in path component: {rel}"
        ));
    }
    // Win32 strips trailing dots and spaces from non-verbatim components,
    // so "foo." / ".. " can alias other names or escape upward.
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(format!("trailing dot or space in path component: {rel}"));
    }
    let trimmed = name.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(format!("Windows-ambiguous path component in: {rel}"));
    }
    if is_windows_reserved_name(name) {
        return Err(format!("Windows reserved device name in path: {rel}"));
    }
    Ok(())
}

fn is_windows_reserved_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name);
    let base = base.trim_end_matches(' ').to_ascii_uppercase();
    if matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let bytes = base.as_bytes();
    bytes.len() == 4
        && (base.starts_with("COM") || base.starts_with("LPT"))
        && bytes[3].is_ascii_digit()
        && bytes[3] != b'0'
}

/// Validate that a relative path contains only normal components (no `..`, no root, no prefix).
pub fn validate_rel(rel: &str) -> NreaResult<PathBuf> {
    if rel.is_empty() {
        return Err("empty relative path".to_string());
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!("absolute path not allowed: {rel}"));
    }
    let mut out = PathBuf::new();
    let mut normal_components = 0usize;
    for c in p.components() {
        match c {
            Component::Normal(s) => {
                let name = s
                    .to_str()
                    .ok_or_else(|| format!("non-unicode path component in: {rel}"))?;
                validate_rel_component(name, rel)?;
                out.push(s);
                normal_components += 1;
            }
            _ => return Err(format!("unsafe path component in: {rel}")),
        }
    }
    if normal_components == 0 {
        return Err(format!("empty relative path: {rel}"));
    }
    Ok(out)
}

/// Canonicalize `candidate` (or its nearest existing ancestor) and require it to stay inside
/// `root_canon`. Any existing symlink/reparse point in the path is rejected (including dangling
/// links), and relative candidates are resolved against the current directory first.
pub fn ensure_within(root_canon: &Path, candidate: &Path) -> NreaResult<PathBuf> {
    let abs = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("current_dir: {e}"))?
            .join(candidate)
    };
    let mut cur = abs;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_link_or_reparse(&meta) {
                    return Err(format!(
                        "path contains a symlink or reparse point: {}",
                        candidate.display()
                    ));
                }
                let canon = cur
                    .canonicalize()
                    .map_err(|e| format!("canonicalize {}: {e}", cur.display()))?;
                if !canon.starts_with(root_canon) {
                    return Err(format!(
                        "path escapes staging boundary: {}",
                        candidate.display()
                    ));
                }
                let mut full = canon;
                for t in tail.iter().rev() {
                    full.push(t);
                }
                return Ok(full);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match cur.file_name() {
                Some(name) => {
                    tail.push(name.to_os_string());
                    if !cur.pop() {
                        return Err(format!("cannot resolve path: {}", candidate.display()));
                    }
                }
                None => return Err(format!("cannot resolve path: {}", candidate.display())),
            },
            Err(e) => return Err(format!("stat {}: {e}", cur.display())),
        }
    }
}

/// Copy a file with a byte limit, creating parent directories inside `dest_root`.
pub fn copy_file_within(
    src: &Path,
    dest_root_canon: &Path,
    rel: &str,
    max_bytes: u64,
) -> NreaResult<u64> {
    let rel_path = validate_rel(rel)?;
    let dest = dest_root_canon.join(&rel_path);
    let meta = fs::symlink_metadata(src).map_err(|e| format!("stat {}: {e}", src.display()))?;
    if is_link_or_reparse(&meta) || !meta.is_file() {
        return Err(format!(
            "refusing to copy non-regular file: {}",
            src.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!("file exceeds byte limit: {}", rel));
    }
    // Verify containment before creating anything, then re-check after creation.
    if let Some(parent) = dest.parent() {
        ensure_within(dest_root_canon, parent)?;
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        ensure_within(dest_root_canon, parent)?;
    }
    // Never follow an existing symlink/junction at the destination: File::create
    // would otherwise overwrite a file outside the staging boundary.
    if let Ok(existing) = fs::symlink_metadata(&dest) {
        if is_link_or_reparse(&existing) || !existing.is_file() {
            return Err(format!(
                "refusing to overwrite non-regular destination: {}",
                dest.display()
            ));
        }
        ensure_within(dest_root_canon, &dest)?;
    }
    let mut input = File::open(src).map_err(|e| format!("open {}: {e}", src.display()))?;
    let mut output = File::create(&dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
    let mut buf = [0u8; 64 * 1024];
    let mut copied = 0u64;
    loop {
        let n = input
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", src.display()))?;
        if n == 0 {
            break;
        }
        copied += n as u64;
        if copied > max_bytes {
            drop(output);
            let _ = fs::remove_file(&dest);
            return Err(format!("file exceeds byte limit while copying: {rel}"));
        }
        output
            .write_all(&buf[..n])
            .map_err(|e| format!("write {}: {e}", dest.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = fs::metadata(src) {
            let mode = m.permissions().mode() & 0o777;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(mode));
        }
    }
    Ok(copied)
}

fn write_atomic_mode(path: &Path, bytes: &[u8], private: bool) -> NreaResult<()> {
    #[cfg(not(unix))]
    let _ = private;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let mut tmp_opt = None;
    for _ in 0..32 {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!(
            "tmp-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            seq
        ));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(bytes) {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("write {}: {e}", tmp.display()));
                }
                tmp_opt = Some(tmp);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("write {}: {e}", tmp.display())),
        }
    }
    let tmp = tmp_opt.ok_or_else(|| "could not create unique temp file".to_string())?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {}: {e}", path.display())
    })
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> NreaResult<()> {
    write_atomic_mode(path, bytes, false)
}

/// Atomic write for secret material (private keys, mappings): 0600 on Unix, exclusive create.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> NreaResult<()> {
    write_atomic_mode(path, bytes, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_check_accepts_canonical_paths() {
        // On Windows canonicalize() returns a verbatim `\\?\C:\...` path whose
        // prefix component cannot be stat'ed on its own.
        let dir = std::env::temp_dir().canonicalize().unwrap();
        reject_link_components(&dir).unwrap();
        reject_link_components(&dir.join("nrea-missing-child")).unwrap();
    }

    #[test]
    fn utc_epoch_and_date() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn rejects_traversal() {
        assert!(validate_rel("../etc/passwd").is_err());
        assert!(validate_rel("/abs/path").is_err());
        assert!(validate_rel("a/../../b").is_err());
        assert!(validate_rel("a/b.txt").is_ok());
    }

    #[test]
    fn rejects_prefixes_roots_and_empty_components() {
        for bad in [
            "",
            ".",
            "..",
            "a/../b",
            "a/./../b",
            "/etc/passwd",
            "\\Windows\\System32",
            "//server/share/file",
            "\\\\server\\share\\file",
            "C:\\Windows\\win.ini",
            "C:relative",
            "\\\\?\\C:\\temp\\x",
            "\\\\.\\pipe\\name",
        ] {
            assert!(validate_rel(bad).is_err(), "expected rejection: {bad:?}");
        }
        assert!(validate_rel("a/b.txt").is_ok());
        assert!(validate_rel("a/./b.txt").is_ok());
        assert!(validate_rel("folder/文件 с пробелом.txt").is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_ambiguous_components() {
        for bad in [
            "foo.",
            "foo ",
            "dir./file.txt",
            "dir /file.txt",
            "...",
            ".. ",
            ". .",
            "file:stream",
            "dir/file:stream",
            "CON",
            "con.txt",
            "NUL",
            "COM1",
            "LPT9.log",
            "a\u{0000}b",
            "line\nbreak",
        ] {
            assert!(validate_rel(bad).is_err(), "expected rejection: {bad:?}");
        }
        assert!(validate_rel("dir\\sub\\file.txt").is_ok());
        assert!(validate_rel("console.txt").is_ok());
        assert!(validate_rel("COM10.txt").is_ok());
    }

    #[test]
    fn format_utc_handles_extreme_values() {
        let s = format_utc(u64::MAX);
        assert!(s.ends_with('Z'));
        assert!(s.len() > 10);
    }

    #[test]
    fn ensure_within_rejects_escape_and_missing_ancestors() {
        let root = std::env::temp_dir();
        let root_canon = root.canonicalize().unwrap();
        let inside = root_canon.join("nrea-ensure-inside.txt");
        assert!(ensure_within(&root_canon, &inside).is_ok());
        let escaped = root_canon.join("..").join("nrea-ensure-outside.txt");
        assert!(ensure_within(&root_canon, &escaped).is_err());
        // A path that climbs above a non-existing ancestor must not resolve.
        let fake_root = root_canon.join("nrea-nonexistent-root-xyz");
        let climbing = fake_root.join("..").join("..").join("escape.txt");
        assert!(ensure_within(&fake_root, &climbing).is_err());
    }

    #[test]
    fn copy_file_within_enforces_limit_and_relative_paths() {
        let base = std::env::temp_dir().join(format!(
            "nrea-core-copy-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let dest = base.join("dest");
        fs::create_dir_all(&dest).unwrap();
        let dest_canon = dest.canonicalize().unwrap();
        let src = base.join("src.txt");
        fs::write(&src, b"0123456789").unwrap();

        assert!(copy_file_within(&src, &dest_canon, "../escape.txt", 100).is_err());
        assert!(copy_file_within(&src, &dest_canon, "a/b.txt", 5).is_err());
        let copied = copy_file_within(&src, &dest_canon, "a/b.txt", 10).unwrap();
        assert_eq!(copied, 10);
        assert_eq!(fs::read(dest_canon.join("a/b.txt")).unwrap(), b"0123456789");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn walk_respects_limits_without_overflow() {
        let base = std::env::temp_dir().join(format!(
            "nrea-core-walk-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(base.join("a/b/c")).unwrap();
        fs::write(base.join("a/b/c/file.txt"), b"hello").unwrap();
        let opts = WalkOptions {
            max_depth: 1,
            max_files: 10,
            max_total_bytes: u64::MAX,
            compute_hashes: false,
            exclude_dirs: vec![],
        };
        let res = walk(&base, &opts).unwrap();
        assert!(res.truncated);
        assert!(res.skipped.iter().any(|s| s.reason.contains("max depth")));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn walk_partial_covers_truncation_and_unreadable_entries() {
        let mut res = WalkResult::default();
        assert!(!res.is_partial());
        res.unreadable = 1;
        assert!(res.is_partial());
        res.unreadable = 0;
        res.truncated = true;
        assert!(res.is_partial());
    }

    #[test]
    fn read_text_bounded_fails_closed_on_oversize_and_non_files() {
        let base = std::env::temp_dir().join(format!(
            "nrea-core-read-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&base).unwrap();
        let path = base.join("note.txt");
        fs::write(&path, b"abcdef").unwrap();
        assert_eq!(read_text_bounded(&path, 6).unwrap(), "abcdef");
        let err = read_text_bounded(&path, 5).unwrap_err();
        assert!(err.contains("exceeds size limit"), "{err}");
        let err = read_text_bounded(&base, 100).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn read_text_bounded_property_never_returns_truncated_oversize() {
        let base = std::env::temp_dir().join(format!(
            "nrea-core-read-prop-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&base).unwrap();
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for i in 0..64 {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            let len = (seed % 48) as usize;
            let max = seed % 32;
            let path = base.join(format!("f{i}.txt"));
            fs::write(&path, vec![b'a'; len]).unwrap();
            match read_text_bounded(&path, max) {
                Ok(text) => {
                    assert!(len as u64 <= max, "accepted oversize file");
                    assert_eq!(text.len(), len);
                }
                Err(err) => {
                    assert!(len as u64 > max, "rejected in-limit file: {err}");
                    assert!(err.contains("exceeds size limit"), "{err}");
                }
            }
        }
        let _ = fs::remove_dir_all(&base);
    }
}
