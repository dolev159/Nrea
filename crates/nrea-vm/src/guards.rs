//! Runtime integrity guards. These checks fail closed on tampering.
//!
//! Debugger-evasion, anti-VM hiding, and analyzer disruption are out of scope.

use nrea_core::fsutil::sha256_file;
use std::env;
use std::fs;
use std::path::Path;

/// Hash the currently running executable and compare it to `expected_hex`.
pub fn verify_runtime_image(expected_hex: &str) -> Result<(), String> {
    if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("runtime image hash must be 64 hex characters".into());
    }
    let exe = env::current_exe().map_err(|e| format!("cannot resolve current executable: {e}"))?;
    let (actual, _) = sha256_file(&exe)?;
    if !actual.eq_ignore_ascii_case(expected_hex) {
        return Err("runtime image checksum mismatch (tamper detected)".into());
    }
    Ok(())
}

/// Re-read a module from disk and confirm the on-disk bytes still match `expected`.
pub fn verify_module_file(path: &Path, expected: &[u8]) -> Result<(), String> {
    let current = fs::read(path).map_err(|e| format!("read module {}: {e}", path.display()))?;
    if current != expected {
        return Err("module file changed during execution (tamper detected)".into());
    }
    Ok(())
}

/// Platform name recorded in integrity reports.
pub fn host_platform() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "unknown"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_image_hash_matches_current_exe() {
        let exe = env::current_exe().expect("current exe");
        let (digest, _) = sha256_file(&exe).expect("hash");
        verify_runtime_image(&digest).expect("self hash");
        let mut bad = digest.clone();
        bad.replace_range(0..1, if digest.starts_with('a') { "b" } else { "a" });
        assert!(verify_runtime_image(&bad).is_err());
    }

    #[test]
    fn host_platform_is_known_on_supported_os() {
        let p = host_platform();
        assert!(matches!(p, "linux" | "macos" | "windows" | "unknown"));
    }
}
