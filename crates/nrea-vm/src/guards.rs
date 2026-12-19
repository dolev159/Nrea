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
/// Linux: `/proc/self/status` TracerPid. macOS: `P_TRACED`. Windows: `IsDebuggerPresent`.
/// A true result means a debugger is attached; callers that request strict runtime
/// refuse to execute the protected module.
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
    // CTL_KERN=1, KERN_PROC=14, KERN_PROC_PID=1
    let mut info: libc::kinfo_proc = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::kinfo_proc>();
    let pid = unsafe { libc::getpid() };
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            4,
            &mut info as *mut _ as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return false;
    }
    (info.kp_proc.p_flag & libc::P_TRACED) != 0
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
    if strict_debugger && debugger_present() {
        return Err("runtime integrity check failed: debugger attached".into());
    }
    Ok(())
}
