use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// After the direct child exits, wait at most this long for pipe-drainer threads before
/// detaching them (a descendant holding stdout/stderr must not hang the caller).
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Maximum bytes captured from each child stream. Extra output is drained and discarded
/// so the child never blocks on a full OS pipe while our memory stays bounded.
const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

/// Locate an executable on PATH without invoking a shell.
pub fn find_tool(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let c = dir.join(format!("{name}.{ext}"));
                if c.is_file() {
                    return Some(c);
                }
            }
        }
    }
    None
}

pub fn tool_version(name: &str) -> Option<String> {
    let exe = find_tool(name)?;
    let (_, stdout, _) =
        run_with_timeout(&exe, &["--version"], Duration::from_secs(5), None).ok()?;
    let line = stdout
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())?
        .to_string();
    if line.is_empty() {
        None
    } else {
        Some(line.chars().take(160).collect())
    }
}

struct Drainer {
    handle: thread::JoinHandle<()>,
    buffer: Arc<Mutex<Vec<u8>>>,
    done: mpsc::Receiver<()>,
}

fn spawn_drainer<R: Read + Send + 'static>(mut reader: R) -> Drainer {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let thread_buffer = Arc::clone(&buffer);
    let (tx, done) = mpsc::sync_channel(1);
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Ok(mut captured) = thread_buffer.lock() {
                        if captured.len() < MAX_CAPTURE_BYTES {
                            let take = (MAX_CAPTURE_BYTES - captured.len()).min(n);
                            captured.extend_from_slice(&buf[..take]);
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let _ = tx.send(());
    });
    Drainer {
        handle,
        buffer,
        done,
    }
}

impl Drainer {
    /// Wait up to `grace` for the reader thread to finish; if a descendant holds the pipe open,
    /// detach the thread and return the bytes captured so far.
    fn finish(self, grace: Duration) -> Vec<u8> {
        match self.done.recv_timeout(grace) {
            Ok(()) => {
                let _ = self.handle.join();
            }
            Err(_) => {
                // Detach the blocked reader thread instead of joining indefinitely.
                drop(self.handle);
            }
        }
        self.buffer.lock().map(|b| b.clone()).unwrap_or_default()
    }
}

/// Run a tool with a timeout and bounded stdout/stderr capture.
///
/// Pipes are drained concurrently on reader threads, so a chatty child cannot deadlock on a
/// full pipe buffer. The timeout kills the child and waits for it before returning.
pub fn run_with_timeout(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    cwd: Option<&Path>,
) -> Result<(i32, String, String), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", program.display()))?;
    let stdout_handle = child.stdout.take().map(spawn_drainer);
    let stderr_handle = child.stderr.take().map(spawn_drainer);
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Detach reader threads instead of joining: a descendant that inherited
                    // stdout/stderr could otherwise keep the pipes open and block the timeout.
                    drop(stdout_handle);
                    drop(stderr_handle);
                    return Err(format!("timeout after {}s", timeout.as_secs()));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(stdout_handle);
                drop(stderr_handle);
                return Err(format!("wait failed: {e}"));
            }
        }
    };
    let drain_deadline = Instant::now() + DRAIN_GRACE;
    let stdout = stdout_handle
        .map(|d| {
            let remaining = drain_deadline.saturating_duration_since(Instant::now());
            d.finish(remaining)
        })
        .unwrap_or_default();
    let stderr = stderr_handle
        .map(|d| {
            let remaining = drain_deadline.saturating_duration_since(Instant::now());
            d.finish(remaining)
        })
        .unwrap_or_default();
    Ok((
        status.code().unwrap_or(-1),
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn python() -> Option<PathBuf> {
        find_tool("python").or_else(|| find_tool("python3"))
    }

    #[test]
    fn timeout_kills_long_process() {
        let py = match python() {
            Some(p) => p,
            None => return,
        };
        let start = Instant::now();
        let res = run_with_timeout(
            &py,
            &["-c", "import time; time.sleep(5)"],
            Duration::from_millis(300),
            None,
        );
        assert!(res.is_err(), "expected timeout error");
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timeout took too long"
        );
    }

    #[test]
    fn short_process_succeeds() {
        let py = match python() {
            Some(p) => p,
            None => return,
        };
        let res = run_with_timeout(
            &py,
            &["-c", "print('nrea-ok')"],
            Duration::from_secs(5),
            None,
        )
        .unwrap();
        assert_eq!(res.0, 0);
        assert!(res.1.contains("nrea-ok"));
    }

    #[test]
    fn descendant_holding_pipes_does_not_hang_normal_exit() {
        let py = match python() {
            Some(p) => p,
            None => return,
        };
        // Parent exits 0 immediately after spawning a child that inherits stdout/stderr and sleeps.
        let code = "import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(5)']); print('parent-done')";
        let start = Instant::now();
        let res = run_with_timeout(&py, &["-c", code], Duration::from_secs(10), None).unwrap();
        assert_eq!(res.0, 0);
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "hung on descendant pipes"
        );
        assert!(res.1.contains("parent-done"));
    }

    #[test]
    fn large_output_does_not_deadlock_pipes() {
        let py = match python() {
            Some(p) => p,
            None => return,
        };
        // 1 MiB of stdout and stderr is well above typical OS pipe buffers (~64 KiB).
        let start = Instant::now();
        let res = run_with_timeout(
            &py,
            &[
                "-c",
                "import sys; sys.stdout.write('x'*1048576); sys.stderr.write('y'*1048576)",
            ],
            Duration::from_secs(10),
            None,
        )
        .unwrap();
        assert_eq!(res.0, 0);
        assert!(res.1.len() <= MAX_CAPTURE_BYTES);
        assert!(res.2.len() <= MAX_CAPTURE_BYTES);
        assert!(res.1.len() >= 1024 * 1024);
        assert!(start.elapsed() < Duration::from_secs(8));
    }
}
