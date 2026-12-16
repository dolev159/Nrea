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

/// Replace absolute path tokens with their basename so reports never leak personal paths.
pub fn sanitize_command(cmd: &[String]) -> String {
    cmd.iter()
        .map(|tok| {
            let p = Path::new(tok);
            if p.is_absolute() {
                p.file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "<path>".into())
            } else {
                tok.clone()
            }
        })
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
    let left_bytes: u64 = lmap.values().map(|(s, _)| *s).sum();
    let right_bytes: u64 = rmap.values().map(|(s, _)| *s).sum();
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
        bytes_delta: right_bytes as i64 - left_bytes as i64,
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

fn run_timed(command: &[String], timeout: Duration) -> Result<(i32, u64), String> {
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
        .map_err(|e| format!("spawn {}: {e}", command[0]))?;
    let deadline = start + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let elapsed = start.elapsed().as_millis() as u64;
                return Ok((status.code().unwrap_or(-1), elapsed));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("wait failed: {e}")),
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
    if walked.truncated {
        return Err("benchmark walk truncated by policy limits".into());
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
        bytes += s;
    }
    Ok((files.len(), bytes, sha256_bytes(agg.as_bytes())))
}

pub fn benchmark_artifact(
    root: &Path,
    command: Option<&[String]>,
    runs: usize,
    policy: &nrea_core::policy::Policy,
) -> Result<BenchmarkResult, String> {
    let (files, bytes, sha) = aggregate_sha256(root, policy)?;
    let runs = runs.clamp(1, 50);
    let mut functional: Option<FunctionalTestResult> = None;
    let mut startup_ms: Option<f64> = None;
    let mut startup_measurement = "NOT MEASURED".to_string();
    let mut notes = Vec::new();
    if let Some(cmd) = command {
        if !cmd.is_empty() {
            let timeout = Duration::from_secs(30);
            let mut exit_codes = Vec::new();
            let mut times = Vec::new();
            let mut errors = Vec::new();
            for _ in 0..runs {
                match run_timed(cmd, timeout) {
                    Ok((code, ms)) => {
                        exit_codes.push(code);
                        times.push(ms);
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
    notes.push(
        "Peak memory is NOT MEASURED (no portable sampler is built into this version).".into(),
    );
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
        memory_peak_kb: None,
        memory_measurement: "NOT MEASURED".into(),
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quoted_commands() {
        let v = split_command("\"C:\\Program Files\\app.exe\" --self-test");
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], "C:\\Program Files\\app.exe");
        assert_eq!(v[1], "--self-test");
        assert_eq!(split_command("nrea scan ./rel").len(), 3);
    }
}
