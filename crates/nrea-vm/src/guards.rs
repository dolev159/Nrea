//! Runtime integrity and anti-debug guards for protected modules.

use sha2::{Digest, Sha256};

/// SHA-256 of `bytes` as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Fail closed unless `actual` matches the checksum recorded at build time.
pub fn verify_checksum(bytes: &[u8], expected_hex: &str) -> Result<(), String> {
    let actual = sha256_hex(bytes);
    if actual != expected_hex {
        return Err("runtime self-checksum mismatch: protected payload was modified".into());
    }
    Ok(())
}

/// Best-effort debugger presence check for the current process.
///
/// Linux: `/proc/self/status` TracerPid. macOS: `proc_pidinfo` `PROC_FLAG_TRACED`.
/// Windows: `IsDebuggerPresent`. A true result means a debugger is attached; callers
/// that request strict runtime refuse to execute the protected module.
pub fn debugger_present() -> bool {
    debugger_present_impl()
}

#[cfg(target_os = "linux")]
fn debugger_present_impl() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            return rest.trim().parse::<u32>().unwrap_or(0) != 0;
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn debugger_present_impl() -> bool {
    // Apple sys/proc_info.h: PROC_FLAG_TRACED is bit 1 of proc_bsdinfo.pbi_flags.
    // libc 0.2 no longer exports kinfo_proc / P_TRACED on Darwin, so use libproc.
    const PROC_FLAG_TRACED: u32 = 0x0000_0002;
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let pid = unsafe { libc::getpid() };
    let rc = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr() as *mut libc::c_void,
            size,
        )
    };
    if rc != size {
        return false;
    }
    let info = unsafe { info.assume_init() };
    (info.pbi_flags & PROC_FLAG_TRACED) != 0
}

#[cfg(windows)]
fn debugger_present_impl() -> bool {
    unsafe { windows_sys::Win32::System::Diagnostics::Debug::IsDebuggerPresent() != 0 }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn debugger_present_impl() -> bool {
    false
}

/// Integrity checks applied before a protected module runs.
pub fn enforce_runtime(strict_debugger: bool) -> Result<(), String> {
    enforce_runtime_checked(strict_debugger, debugger_present())
}

/// Testable fail-closed debugger gate. Production callers use [`enforce_runtime`].
pub fn enforce_runtime_checked(
    strict_debugger: bool,
    debugger_is_present: bool,
) -> Result<(), String> {
    if strict_debugger && debugger_is_present {
        return Err("runtime integrity check failed: debugger attached".into());
    }
    Ok(())
}
