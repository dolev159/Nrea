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

/// Result of the best-effort debugger probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebuggerProbe {
    /// A debugger is attached to this process.
    Present,
    /// The supported OS probe ran and no debugger is attached.
    Absent,
    /// The probe could not run (unsupported OS or OS query failure).
    Unknown,
}

/// Best-effort debugger presence check for the current process.
///
/// Linux: `/proc/self/status` TracerPid. macOS: `proc_pidinfo` `PROC_FLAG_TRACED`.
/// Windows: `IsDebuggerPresent`. A true result means a debugger is attached.
/// Probe failure is reported as not present by this boolean helper; strict
/// runtime uses [`debugger_probe`] and fails closed on [`DebuggerProbe::Unknown`].
pub fn debugger_present() -> bool {
    matches!(debugger_probe(), DebuggerProbe::Present)
}

/// Query debugger state, distinguishing a failed probe from a clean negative.
pub fn debugger_probe() -> DebuggerProbe {
    debugger_probe_impl()
}

#[cfg(target_os = "linux")]
fn debugger_probe_impl() -> DebuggerProbe {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return DebuggerProbe::Unknown;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            return match rest.trim().parse::<u32>() {
                Ok(0) => DebuggerProbe::Absent,
                Ok(_) => DebuggerProbe::Present,
                Err(_) => DebuggerProbe::Unknown,
            };
        }
    }
    DebuggerProbe::Unknown
}

#[cfg(target_os = "macos")]
fn debugger_probe_impl() -> DebuggerProbe {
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
        return DebuggerProbe::Unknown;
    }
    let info = unsafe { info.assume_init() };
    if (info.pbi_flags & PROC_FLAG_TRACED) != 0 {
        DebuggerProbe::Present
    } else {
        DebuggerProbe::Absent
    }
}

#[cfg(windows)]
fn debugger_probe_impl() -> DebuggerProbe {
    if unsafe { windows_sys::Win32::System::Diagnostics::Debug::IsDebuggerPresent() != 0 } {
        DebuggerProbe::Present
    } else {
        DebuggerProbe::Absent
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn debugger_probe_impl() -> DebuggerProbe {
    DebuggerProbe::Unknown
}

/// Integrity checks applied before a protected module runs.
pub fn enforce_runtime(strict_debugger: bool) -> Result<(), String> {
    enforce_runtime_probe(strict_debugger, debugger_probe())
}

/// Testable fail-closed debugger gate. Production callers use [`enforce_runtime`].
pub fn enforce_runtime_checked(
    strict_debugger: bool,
    debugger_is_present: bool,
) -> Result<(), String> {
    enforce_runtime_probe(
        strict_debugger,
        if debugger_is_present {
            DebuggerProbe::Present
        } else {
            DebuggerProbe::Absent
        },
    )
}

/// Strict runtime fails closed when a debugger is present or the probe cannot run.
pub fn enforce_runtime_probe(strict_debugger: bool, probe: DebuggerProbe) -> Result<(), String> {
    if !strict_debugger {
        return Ok(());
    }
    match probe {
        DebuggerProbe::Present => Err("runtime integrity check failed: debugger attached".into()),
        DebuggerProbe::Unknown => {
            Err("runtime integrity check failed: debugger probe unavailable".into())
        }
        DebuggerProbe::Absent => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_mode_fails_closed_on_unknown_probe() {
        let err = enforce_runtime_probe(true, DebuggerProbe::Unknown).unwrap_err();
        assert!(err.contains("debugger probe unavailable"));
        enforce_runtime_probe(false, DebuggerProbe::Unknown).unwrap();
        enforce_runtime_probe(true, DebuggerProbe::Absent).unwrap();
    }
}
