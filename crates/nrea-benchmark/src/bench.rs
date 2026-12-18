use nrea_core::fsutil::{path_label, sha256_bytes, sha256_file, utc_now, walk, WalkOptions};
use nrea_core::model::{
    BenchmarkResult, CompareReport, FunctionalTestResult, SeverityCounts, ToolInfo,
};
use nrea_core::{REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION};
use nrea_scan::scan_directory;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

const MEMORY_SAMPLE_INTERVAL: Duration = Duration::from_millis(5);
const MEMORY_MEASURED_LABEL: &str = "MEASURED (peak working set sampled during functional runs)";

/// Split a command line into tokens, honoring single and double quotes.
pub fn split_command(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut has_token = false;
    for c in input.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                    has_token = true;
                } else if c.is_whitespace() {
                    if has_token || !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                        has_token = false;
                    }
                } else {
                    cur.push(c);
                    has_token = true;
                }
            }
        }
    }
    if has_token || !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn looks_like_path_token(s: &str) -> bool {
    let s = s.trim();
    if s.starts_with('/') || s.starts_with('\\') || s.contains(":\\") || s.contains(":/") {
        return true;
    }
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn basename_any(s: &str) -> String {
    let normalized = s.replace('\\', "/");
    normalized
        .split('/')
        .rfind(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .map(|s| s.to_string())
        .unwrap_or_else(|| "<path>".into())
}

fn sanitize_token(tok: &str) -> String {
    if let Some(eq) = tok.find('=') {
        let (k, v) = tok.split_at(eq);
        let value = &v[1..];
        if looks_like_path_token(value) || Path::new(value).is_absolute() {
            return format!("{k}={}", basename_any(value));
        }
        return tok.to_string();
    }
    if looks_like_path_token(tok) || Path::new(tok).is_absolute() {
        basename_any(tok)
    } else if tok.starts_with('-') {
        // Handle both flag-attached paths (`-I/home/x`) and separator-joined
        // compiler/linker flags (`-Wl,-rpath,/home/x`, `-Xclang,...`).
        if let Some(idx) = tok.find(['/', '\\']) {
            let (prefix, rest) = tok.split_at(idx);
            if prefix.len() > 1
                && (prefix[1..]
                    .chars()
                    .all(|c| c.is_ascii_alphabetic() || c == '-')
                    || prefix.contains(',')
                    || prefix.contains('='))
                && (rest.starts_with('/') || rest.starts_with('\\'))
            {
                let clean = basename_any(rest);
                let sep = prefix
                    .chars()
                    .rev()
                    .find(|c| *c == ',' || *c == '=')
                    .map(|c| c.to_string())
                    .unwrap_or_default();
                return if sep.is_empty() {
                    format!("{prefix}{clean}")
                } else {
                    let head = prefix.trim_end_matches([',', '=']);
                    format!("{head}{sep}{clean}")
                };
            }
        }
        tok.to_string()
    } else {
        tok.to_string()
    }
}

/// Replace absolute path tokens (and values after `=`) with basenames so reports never leak personal paths.
pub fn sanitize_command(cmd: &[String]) -> String {
    cmd.iter()
        .map(|tok| sanitize_token(tok))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn compare_directories(
    left: &Path,
    right: &Path,
    policy: &nrea_core::policy::Policy,
) -> Result<CompareReport, String> {
    let ls = scan_directory(left, policy)?;
    let rs = scan_directory(right, policy)?;
    let walk_opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: true,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let lw = walk(left, &walk_opts)?;
    let rw = walk(right, &walk_opts)?;
    let prefix = &policy.protect.metadata_prefix;
    let mut lmap: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut rmap: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for f in lw.files {
        if !f.rel.contains('/') && f.rel.starts_with(prefix) {
            continue;
        }
        lmap.insert(f.rel, (f.size, f.sha256.unwrap_or_default()));
    }
    for f in rw.files {
        if !f.rel.contains('/') && f.rel.starts_with(prefix) {
            continue;
        }
        rmap.insert(f.rel, (f.size, f.sha256.unwrap_or_default()));
    }
    let left_bytes: u64 = lmap
        .values()
        .fold(0u64, |acc, (s, _)| acc.saturating_add(*s));
    let right_bytes: u64 = rmap
        .values()
        .fold(0u64, |acc, (s, _)| acc.saturating_add(*s));
    let bytes_delta: i64 = if right_bytes >= left_bytes {
        (right_bytes - left_bytes).min(i64::MAX as u64) as i64
    } else {
        -((left_bytes - right_bytes).min(i64::MAX as u64) as i64)
    };
    let mut removed_files = Vec::new();
    let mut added_files = Vec::new();
    let mut changed_files = Vec::new();
    for (p, lv) in &lmap {
        match rmap.get(p) {
            None => removed_files.push(p.clone()),
            Some(rv) if rv != lv => changed_files.push(p.clone()),
            _ => {}
        }
    }
    for p in rmap.keys() {
        if !lmap.contains_key(p) {
            added_files.push(p.clone());
        }
    }
    let findings_resolved = ls
        .findings
        .iter()
        .filter(|f| {
            f.path != "."
                && !rs
                    .findings
                    .iter()
                    .any(|g| g.rule_id == f.rule_id && g.path == f.path)
        })
        .count();
    let mut notes = Vec::new();
    notes.push("Comparison is based on file hashes and policy scan results; it does not prove functional equivalence. Run functional tests separately.".into());
    if rs
        .findings
        .iter()
        .any(|f| f.severity >= nrea_core::model::Severity::Medium)
    {
        notes.push(
            "Protected artifact still has medium-or-higher findings; review the right-side scan."
                .into(),
        );
    }
    Ok(CompareReport {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        tool: ToolInfo {
            name: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
        },
        generated_utc: utc_now(),
        left_label: path_label(left),
        right_label: path_label(right),
        left_files: lmap.len(),
        right_files: rmap.len(),
        left_bytes,
        right_bytes,
        bytes_delta,
        left_findings: SeverityCounts::from_findings(&ls.findings),
        right_findings: SeverityCounts::from_findings(&rs.findings),
        removed_files,
        added_files,
        changed_files,
        findings_resolved,
        findings_remaining: rs.findings.len(),
        notes,
    })
}

struct RunOutcome {
    exit_code: i32,
    elapsed_ms: u64,
    memory_peak_kb: Option<u64>,
}

/// Samples the resident/working-set memory of a running child process by PID.
/// Returns `None` from `peak_kb` if no positive sample was ever observed.
struct MemorySampler {
    system: System,
    pid: Pid,
    max_bytes: u64,
}

impl MemorySampler {
    fn new(pid: u32) -> Option<Self> {
        let system = System::new().ok()?;
        Some(Self {
            system,
            pid: Pid::from_u32(pid),
            max_bytes: 0,
        })
    }

    fn sample(&mut self) {
        let pids = [self.pid];
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&pids),
            true,
            ProcessRefreshKind::nothing().with_memory(),
        );
        if let Some(process) = self.system.process(self.pid) {
            let bytes = process.memory();
            if bytes > self.max_bytes {
                self.max_bytes = bytes;
            }
        }
    }

    fn peak_kb(&self) -> Option<u64> {
        if self.max_bytes == 0 {
            None
        } else {
            Some(self.max_bytes.div_ceil(1024))
        }
    }
}

fn run_timed(command: &[String], timeout: Duration) -> Result<RunOutcome, String> {
    if command.is_empty() {
        return Err("empty command".into());
    }
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to execute {}: {e}", basename_any(&command[0])))?;
    let mut sampler = MemorySampler::new(child.id());
    let deadline = start + timeout;
    loop {
        if let Some(s) = sampler.as_mut() {
            s.sample();
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let elapsed = start.elapsed().as_millis() as u64;
                return Ok(RunOutcome {
                    exit_code: status.code().unwrap_or(-1),
                    elapsed_ms: elapsed,
                    memory_peak_kb: sampler.as_ref().and_then(|s| s.peak_kb()),
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(MEMORY_SAMPLE_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait failed: {e}"));
            }
        }
    }
}

pub fn aggregate_sha256(
    root: &Path,
    policy: &nrea_core::policy::Policy,
) -> Result<(usize, u64, String), String> {
    let opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: true,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let walked = walk(root, &opts)?;
    if walked.is_partial() {
        return Err("benchmark walk truncated by policy limits or hit unreadable entries".into());
    }
    let mut files: Vec<(String, u64, String)> = Vec::new();
    for f in walked.files {
        if !f.rel.contains('/') && f.rel.starts_with(&policy.protect.metadata_prefix) {
            continue;
        }
        let sha = match f.sha256 {
            Some(h) => h,
            None => sha256_file(&f.abs)?.0,
        };
        files.push((f.rel, f.size, sha));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut agg = String::new();
    let mut bytes = 0u64;
    for (p, s, h) in &files {
        agg.push_str(&format!("{p}\0{s}\0{h}\n"));
        bytes = bytes.saturating_add(*s);
    }
    Ok((files.len(), bytes, sha256_bytes(agg.as_bytes())))
}

pub fn benchmark_artifact(
    root: &Path,
    command: Option<&[String]>,
    runs: usize,
    policy: &nrea_core::policy::Policy,
) -> Result<BenchmarkResult, String> {
    benchmark_artifact_with_timeout(root, command, runs, policy, Duration::from_secs(30))
}

/// Measure an artifact with an explicit per-run command timeout (clamped to 1..=3600 seconds).
pub fn benchmark_artifact_with_timeout(
    root: &Path,
    command: Option<&[String]>,
    runs: usize,
    policy: &nrea_core::policy::Policy,
    command_timeout: Duration,
) -> Result<BenchmarkResult, String> {
    let (files, bytes, sha) = aggregate_sha256(root, policy)?;
    let runs = runs.clamp(1, 50);
    let timeout = command_timeout.clamp(Duration::from_secs(1), Duration::from_secs(3600));
    let mut functional: Option<FunctionalTestResult> = None;
    let mut startup_ms: Option<f64> = None;
    let mut startup_measurement = "NOT MEASURED".to_string();
    let mut memory_peak_kb: Option<u64> = None;
    let mut memory_measurement = "NOT MEASURED".to_string();
    let mut notes = Vec::new();
    if let Some(cmd) = command {
        if !cmd.is_empty() {
            let mut exit_codes = Vec::new();
            let mut times = Vec::new();
            let mut memory_peaks = Vec::new();
            let mut errors = Vec::new();
            for _ in 0..runs {
                match run_timed(cmd, timeout) {
                    Ok(outcome) => {
                        exit_codes.push(outcome.exit_code);
                        times.push(outcome.elapsed_ms);
                        if let Some(kb) = outcome.memory_peak_kb {
                            memory_peaks.push(kb);
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
            let passed = exit_codes.iter().filter(|c| **c == 0).count();
            let failed = runs - passed;
            let raw_run_ms = times.clone();
            times.sort_unstable();
            let (min_ms, median_ms, max_ms) = if times.is_empty() {
                (0, 0, 0)
            } else {
                (times[0], times[times.len() / 2], times[times.len() - 1])
            };
            let cmd_label = sanitize_command(cmd);
            functional = Some(FunctionalTestResult {
                command: cmd_label,
                runs,
                passed,
                failed,
                exit_codes,
                raw_run_ms,
                min_ms,
                median_ms,
                max_ms,
                measurement: "MEASURED".into(),
            });
            if !times.is_empty() {
                startup_ms = Some(times[0] as f64);
                startup_measurement = "MEASURED (wall clock of test command, min of runs)".into();
            }
            if let Some(peak) = memory_peaks.into_iter().max() {
                memory_peak_kb = Some(peak);
                memory_measurement = MEMORY_MEASURED_LABEL.into();
            }
            if !errors.is_empty() {
                notes.push(format!(
                    "{} run(s) failed to execute: {}",
                    errors.len(),
                    errors[0]
                ));
            }
        }
    } else {
        notes.push(
            "No --command provided; functional compatibility and runtime were NOT MEASURED.".into(),
        );
    }
    if memory_peak_kb.is_some() {
        notes.push(format!(
            "Peak memory is the maximum working-set/RSS sampled from the test process every {} ms during functional runs; spikes shorter than the sampling interval may be missed.",
            MEMORY_SAMPLE_INTERVAL.as_millis()
        ));
    } else if command.is_some_and(|cmd| !cmd.is_empty()) {
        notes.push(
            "Peak memory was NOT MEASURED: the test process memory could not be sampled during any run."
                .into(),
        );
    } else {
        notes.push("Peak memory is NOT MEASURED (no --command provided).".into());
    }
    notes.push("Wall-clock timings vary by machine load; raw per-run results are kept in benchmarks/results/ when run via scripts/run-benchmarks.".into());
    Ok(BenchmarkResult {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        tool: ToolInfo {
            name: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
        },
        generated_utc: utc_now(),
        artifact_label: path_label(root),
        artifact_files: files,
        artifact_bytes: bytes,
        artifact_sha256: sha,
        functional,
        startup_ms,
        startup_measurement,
        memory_peak_kb,
        memory_measurement,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrea_core::policy::Policy;

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mut dir = std::env::temp_dir();
        dir.push(format!("nrea-bench-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn find_python() -> Option<&'static str> {
        let candidates: &[&str] = if cfg!(windows) {
            &["python", "py"]
        } else {
            &["python3", "python"]
        };
        candidates.iter().copied().find(|candidate| {
            Command::new(candidate)
                .arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        })
    }

    #[test]
    fn splits_quoted_commands() {
        let v = split_command("\"C:\\Program Files\\app.exe\" --self-test");
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], "C:\\Program Files\\app.exe");
        assert_eq!(v[1], "--self-test");
        assert_eq!(split_command("nrea scan ./rel").len(), 3);
    }

    #[test]
    fn sanitize_command_strips_absolute_paths_including_flag_attached() {
        let cmd = vec![
            "tool".to_string(),
            "-I/home/alice/project".to_string(),
            "--config=/home/alice/secret.json".to_string(),
            concat!("C:\\", "Users", "\\alice\\app.exe").to_string(),
            "--self-test".to_string(),
        ];
        let sanitized = sanitize_command(&cmd);
        assert!(!sanitized.contains("alice"), "leaked path: {sanitized}");
        assert!(sanitized.contains("-Iproject"), "unexpected: {sanitized}");
        assert!(
            sanitized.contains("--config=secret.json"),
            "unexpected: {sanitized}"
        );
        assert!(sanitized.contains("app.exe"), "unexpected: {sanitized}");
        assert!(sanitized.contains("--self-test"), "unexpected: {sanitized}");
        let linker = vec![
            "cc".to_string(),
            "-Wl,-rpath,/home/alice/lib".to_string(),
            "-Xclang,/opt/private/inc".to_string(),
        ];
        let sanitized = sanitize_command(&linker);
        assert!(!sanitized.contains("alice"), "leaked path: {sanitized}");
        assert!(!sanitized.contains("private"), "leaked path: {sanitized}");
        assert!(
            sanitized.contains("-Wl,-rpath,lib"),
            "unexpected: {sanitized}"
        );
        assert!(sanitized.contains("-Xclang,inc"), "unexpected: {sanitized}");
    }

    #[test]
    fn measures_peak_memory_of_allocating_command() {
        let Some(python) = find_python() else {
            eprintln!("skipping: no python interpreter available");
            return;
        };
        let dir = unique_temp_dir("measure");
        let cmd = split_command(&format!(
            "{python} -c \"import time; buf = b'x' * (40 * 1024 * 1024); time.sleep(0.5)\""
        ));
        let result = benchmark_artifact(&dir, Some(&cmd), 1, &Policy::default()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let functional = result.functional.expect("functional results");
        assert_eq!(functional.passed, 1);
        let peak = result.memory_peak_kb.expect("memory peak measured");
        assert!(peak > 5000, "expected > 5000 KB peak, got {peak} KB");
        assert_eq!(result.memory_measurement, MEMORY_MEASURED_LABEL);
        assert!(result
            .notes
            .iter()
            .any(|n| n.contains("Peak memory is the maximum working-set/RSS sampled")));
    }

    #[test]
    fn no_command_reports_memory_not_measured() {
        let dir = unique_temp_dir("nocommand");
        let result = benchmark_artifact(&dir, None, 1, &Policy::default()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(result.functional.is_none());
        assert_eq!(result.memory_peak_kb, None);
        assert_eq!(result.memory_measurement, "NOT MEASURED");
        assert!(result
            .notes
            .iter()
            .any(|n| n.contains("Peak memory is NOT MEASURED (no --command provided).")));
    }

    #[test]
    fn timeout_kills_long_running_process() {
        let Some(python) = find_python() else {
            eprintln!("skipping: no python interpreter available");
            return;
        };
        let dir = unique_temp_dir("timeout");
        let marker = dir.join("marker.txt");
        let marker_str = marker.to_string_lossy().replace('\\', "/");
        let cmd = split_command(&format!(
            "{python} -c \"import time; time.sleep(1.2); open('{marker_str}','w').write('x')\""
        ));
        let started = Instant::now();
        let outcome = run_timed(&cmd, Duration::from_millis(150));
        let elapsed = started.elapsed();
        let err = outcome.err().expect("long-running command should time out");
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(
            elapsed < Duration::from_secs(1),
            "timeout took too long: {elapsed:?}"
        );
        std::thread::sleep(Duration::from_millis(1300));
        let marker_exists = marker.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !marker_exists,
            "timed-out process was not killed (marker file was written)"
        );
    }
}
