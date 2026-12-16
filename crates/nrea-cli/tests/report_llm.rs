use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn nrea_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nrea"))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "nrea-report-llm-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn minimal_scan_json() -> Value {
    json!({
        "schema_version": "1.0",
        "tool": {"name": "nrea", "version": "0.1.0-test"},
        "generated_utc": "2026-12-16T00:00:00Z",
        "root_label": "fixture",
        "profile": "standard",
        "policy_name": "nrea-standard",
        "policy_schema_version": "1.0",
        "files_scanned": 1,
        "directories_scanned": 1,
        "total_bytes": 10,
        "findings": [],
        "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
        "assets": [],
        "capabilities": [],
        "completeness": {"complete": true, "skipped": [], "notes": []},
        "limitations": ["No protection is absolute."]
    })
}

fn baseline_run() -> Value {
    json!({
        "schema_version": "1.0",
        "generated_utc": "2026-12-16T14:16:26Z",
        "provider": "test-provider",
        "model": "test-model-auto",
        "observed_models": ["obs-alpha", "obs-beta"],
        "reported_cost_usd": 0.0025,
        "release": "fixture-release",
        "suite_name": "fixture-suite",
        "budget": {"temperature": 0, "max_output_tokens": 4096},
        "total_tasks": 4,
        "passed": 3,
        "success_rate": 0.75,
        "wall_clock_seconds": 12.5,
        "measurement": "MEASURED",
        "results": [{
            "id": "T1",
            "description": "<img src=x onerror=alert('desc-xss')>",
            "ground_truth_present": true,
            "verdict": "PRESENT",
            "success": true,
            "error": "<img src=x onerror=alert('error-xss')>",
            "answer": "<script>alert('baseline-xss')</script>",
            "measurement": "MEASURED"
        }],
        "notes": ["<script>alert('note-xss')</script>"]
    })
}

fn protected_run() -> Value {
    json!({
        "schema_version": "1.0",
        "generated_utc": "2026-12-16T14:16:56Z",
        "provider": "test-provider",
        "model": "test-model-auto",
        "observed_models": ["obs-beta"],
        "reported_cost_usd": 0.0015,
        "release": "fixture-release",
        "suite_name": "fixture-suite",
        "budget": {"temperature": 0, "max_output_tokens": 4096},
        "total_tasks": 4,
        "passed": 1,
        "success_rate": 0.25,
        "wall_clock_seconds": 10.0,
        "measurement": "MEASURED",
        "results": [{
            "id": "T1",
            "description": "plain task",
            "ground_truth_present": false,
            "verdict": "ABSENT",
            "success": false,
            "error": null,
            "answer": "<img src=x onerror=alert('protected-xss')>",
            "measurement": "MEASURED"
        }],
        "notes": ["protected note"]
    })
}

fn run_report(args: &[&str]) -> Output {
    Command::new(nrea_bin())
        .arg("report")
        .args(args)
        .output()
        .expect("run nrea report")
}

fn assert_common_llm_html(html: &str) {
    assert!(html.contains("LLM reconstruction benchmark (MEASURED)"));
    assert!(html.contains("test-provider"));
    assert!(html.contains("test-model-auto"));
    assert!(html.contains("obs-alpha"));
    assert!(html.contains("obs-beta"));
    assert!(html.contains("temperature 0, max_output_tokens 4096"));
    assert!(html.contains("3/4 (75.0%)"));
    assert!(html.contains("1/4 (25.0%)"));
    assert!(html.contains("$0.004000"));
    assert!(html.contains("22.5 s"));
    assert!(html.contains("fixture-suite"));

    // Malicious answer/error/description/notes payloads must be escaped, never raw.
    for raw in [
        "<script>alert('baseline-xss')",
        "<script>alert('note-xss')",
        "<img src=x onerror=alert('desc-xss')",
        "<img src=x onerror=alert('error-xss')",
        "<img src=x onerror=alert('protected-xss')",
    ] {
        assert!(!html.contains(raw), "raw payload leaked: {raw}");
    }
    assert!(html.contains("&lt;script&gt;alert(&#39;baseline-xss&#39;)&lt;/script&gt;"));
    assert!(html.contains("&lt;img src=x onerror=alert(&#39;error-xss&#39;)&gt;"));
    assert!(html.contains("&lt;img src=x onerror=alert(&#39;protected-xss&#39;)&gt;"));
    assert!(html.contains("&lt;script&gt;alert(&#39;note-xss&#39;)&lt;/script&gt;"));
    assert_eq!(html.matches("<script").count(), 1);
    assert!(!html.contains("<img"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
}

#[test]
fn report_html_with_llm_dir_renders_and_escapes_llm_results() {
    let tmp = TempDir::new("dir");
    let scan_path = tmp.path.join("scan.json");
    write_file(
        &scan_path,
        &serde_json::to_string_pretty(&minimal_scan_json()).unwrap(),
    );
    let llm_dir = tmp.path.join("llm");
    write_file(
        &llm_dir.join("llm-baseline.json"),
        &serde_json::to_string_pretty(&baseline_run()).unwrap(),
    );
    write_file(
        &llm_dir.join("llm-protected.json"),
        &serde_json::to_string_pretty(&protected_run()).unwrap(),
    );
    let out_path = tmp.path.join("out.html");

    let out = run_report(&[
        "--input",
        scan_path.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        out_path.to_str().unwrap(),
        "--llm-dir",
        llm_dir.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let html = fs::read_to_string(&out_path).unwrap();
    assert_common_llm_html(&html);
}

#[test]
fn report_html_with_explicit_llm_paths_renders_and_escapes_llm_results() {
    let tmp = TempDir::new("paths");
    let scan_path = tmp.path.join("scan.json");
    write_file(
        &scan_path,
        &serde_json::to_string_pretty(&minimal_scan_json()).unwrap(),
    );
    let baseline_path = tmp.path.join("custom-baseline.json");
    let protected_path = tmp.path.join("custom-protected.json");
    write_file(
        &baseline_path,
        &serde_json::to_string_pretty(&baseline_run()).unwrap(),
    );
    write_file(
        &protected_path,
        &serde_json::to_string_pretty(&protected_run()).unwrap(),
    );
    let out_path = tmp.path.join("out.html");

    let out = run_report(&[
        "--input",
        scan_path.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        out_path.to_str().unwrap(),
        "--llm-baseline",
        baseline_path.to_str().unwrap(),
        "--llm-protected",
        protected_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let html = fs::read_to_string(&out_path).unwrap();
    assert_common_llm_html(&html);
}

#[test]
fn report_html_without_llm_flags_reports_not_measured() {
    let tmp = TempDir::new("none");
    let scan_path = tmp.path.join("scan.json");
    write_file(
        &scan_path,
        &serde_json::to_string_pretty(&minimal_scan_json()).unwrap(),
    );
    let out_path = tmp.path.join("out.html");

    let out = run_report(&[
        "--input",
        scan_path.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        out_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let html = fs::read_to_string(&out_path).unwrap();
    assert!(html.contains("LLM reconstruction benchmark"));
    assert!(html.contains("not attached to this report (NOT MEASURED)"));
    assert!(!html.contains("LLM reconstruction benchmark (MEASURED)"));
}

#[test]
fn report_html_with_empty_llm_dir_is_not_measured_but_succeeds() {
    let tmp = TempDir::new("emptydir");
    let scan_path = tmp.path.join("scan.json");
    write_file(
        &scan_path,
        &serde_json::to_string_pretty(&minimal_scan_json()).unwrap(),
    );
    let llm_dir = tmp.path.join("llm-empty");
    fs::create_dir_all(&llm_dir).unwrap();
    let out_path = tmp.path.join("out.html");

    let out = run_report(&[
        "--input",
        scan_path.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        out_path.to_str().unwrap(),
        "--llm-dir",
        llm_dir.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let html = fs::read_to_string(&out_path).unwrap();
    assert!(html.contains("not attached to this report (NOT MEASURED)"));
    assert!(!html.contains("LLM reconstruction benchmark (MEASURED)"));
}

#[test]
fn report_missing_llm_files_or_dir_exit_2() {
    let tmp = TempDir::new("missing");
    let scan_path = tmp.path.join("scan.json");
    write_file(
        &scan_path,
        &serde_json::to_string_pretty(&minimal_scan_json()).unwrap(),
    );
    let out_path = tmp.path.join("out.html");

    // Explicit missing baseline file => IO error exit 2.
    let missing_baseline = tmp.path.join("does-not-exist-baseline.json");
    let out = run_report(&[
        "--input",
        scan_path.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        out_path.to_str().unwrap(),
        "--llm-baseline",
        missing_baseline.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("LLM benchmark file not found"),
        "stderr: {stderr}"
    );

    // Explicit missing protected file => IO error exit 2.
    let missing_protected = tmp.path.join("does-not-exist-protected.json");
    let out = run_report(&[
        "--input",
        scan_path.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        out_path.to_str().unwrap(),
        "--llm-protected",
        missing_protected.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("LLM benchmark file not found"),
        "stderr: {stderr}"
    );

    // Missing --llm-dir directory => IO error exit 2.
    let missing_dir = tmp.path.join("does-not-exist-dir");
    let out = run_report(&[
        "--input",
        scan_path.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        out_path.to_str().unwrap(),
        "--llm-dir",
        missing_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("LLM benchmark directory not found"),
        "stderr: {stderr}"
    );

    // Present but invalid JSON => parse error exit 2.
    let bad = tmp.path.join("bad.json");
    write_file(&bad, "{ not valid json");
    let out = run_report(&[
        "--input",
        scan_path.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        out_path.to_str().unwrap(),
        "--llm-baseline",
        bad.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
}
