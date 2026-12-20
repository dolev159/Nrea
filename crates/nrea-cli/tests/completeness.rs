//! Strict completeness: an incomplete scan must never pass as a verified release
//! when the caller asked for strict mode (flag, config file, or policy).

use nrea_core::policy::{Policy, Profile};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 2;
const EXIT_INCOMPLETE: i32 = 3;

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
            "nrea-complete-{tag}-{}-{nanos}",
            std::process::id()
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

fn run_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nrea"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run nrea")
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// A clean release with no findings: two small, harmless text files.
fn make_clean_release(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("readme.txt"), "hello\n").unwrap();
    fs::write(dir.join("notes.txt"), "world\n").unwrap();
}

/// Audit policy with a one-file walk limit, so the scan is always truncated.
fn write_truncating_policy(path: &Path, fail_on_incomplete: bool) {
    let mut p = Policy::for_profile(Profile::Audit);
    p.limits.max_files = 1;
    p.verification.fail_on_incomplete = fail_on_incomplete;
    fs::write(path, format!("{}\n", p.to_pretty_json())).unwrap();
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("exit code")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn incomplete_scan_keeps_legacy_exit_code_without_strict_mode() {
    let t = TempDir::new("legacy");
    let rel = t.path.join("release");
    make_clean_release(&rel);
    let policy = t.path.join("policy.json");
    write_truncating_policy(&policy, false);
    let json = t.path.join("scan.json");
    let out = run_in(
        &t.path,
        &[
            "--no-config",
            "scan",
            s(&rel),
            "--policy",
            s(&policy),
            "--json",
            s(&json),
        ],
    );
    assert_eq!(code(&out), EXIT_OK, "{}", stderr(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("WARNING: scan was incomplete"));
    assert!(stderr(&out).contains("[incomplete]"));
    let report = load_json(&json);
    assert_eq!(report["completeness"]["complete"], false);
}

#[test]
fn fail_on_incomplete_flag_exits_3_and_still_writes_every_report() {
    let t = TempDir::new("flag");
    let rel = t.path.join("release");
    make_clean_release(&rel);
    let policy = t.path.join("policy.json");
    write_truncating_policy(&policy, false);
    let json = t.path.join("scan.json");
    let sarif = t.path.join("scan.sarif");
    let html = t.path.join("scan.html");
    let out = run_in(
        &t.path,
        &[
            "--no-config",
            "scan",
            s(&rel),
            "--policy",
            s(&policy),
            "--json",
            s(&json),
            "--sarif",
            s(&sarif),
            "--html",
            s(&html),
            "--fail-on-incomplete",
        ],
    );
    assert_eq!(code(&out), EXIT_INCOMPLETE, "{}", stderr(&out));
    assert!(stderr(&out).contains("incomplete scan"));
    let report = load_json(&json);
    assert_eq!(report["completeness"]["complete"], false);
    let reasons: Vec<&str> = report["completeness"]["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["reason"].as_str())
        .collect();
    assert!(reasons.iter().any(|r| r.contains("max files 1 exceeded")));
    let sarif = load_json(&sarif);
    assert_eq!(
        sarif["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    let html = fs::read_to_string(&html).unwrap();
    assert!(html.contains("Scan completeness"));
}

#[test]
fn incomplete_takes_precedence_over_the_severity_gate() {
    let t = TempDir::new("precedence");
    let rel = t.path.join("release");
    make_clean_release(&rel);
    // A source map is a high finding; the walk limit still truncates the scan.
    fs::write(
        rel.join("app.js.map"),
        r#"{"version":3,"sources":["a.ts"],"mappings":""}"#,
    )
    .unwrap();
    let policy = t.path.join("policy.json");
    let mut p = Policy::for_profile(Profile::Standard);
    p.limits.max_files = 2;
    fs::write(&policy, p.to_pretty_json()).unwrap();
    let out = run_in(
        &t.path,
        &[
            "--no-config",
            "scan",
            s(&rel),
            "--policy",
            s(&policy),
            "--fail-on",
            "info",
            "--fail-on-incomplete",
        ],
    );
    assert_eq!(code(&out), EXIT_INCOMPLETE, "{}", stderr(&out));
}

#[test]
fn policy_field_enables_strict_completeness() {
    let t = TempDir::new("policy");
    let rel = t.path.join("release");
    make_clean_release(&rel);
    let policy = t.path.join("policy.json");
    write_truncating_policy(&policy, true);
    let out = run_in(
        &t.path,
        &["--no-config", "scan", s(&rel), "--policy", s(&policy)],
    );
    assert_eq!(code(&out), EXIT_INCOMPLETE, "{}", stderr(&out));
}

#[test]
fn config_file_enables_strict_completeness_and_rejects_bad_values() {
    let t = TempDir::new("config");
    let rel = t.path.join("release");
    make_clean_release(&rel);
    let policy = t.path.join("policy.json");
    write_truncating_policy(&policy, false);
    fs::write(
        t.path.join("nrea.config.json"),
        r#"{"schema_version":"1.0","fail_on_incomplete":true}"#,
    )
    .unwrap();
    let out = run_in(&t.path, &["scan", s(&rel), "--policy", s(&policy)]);
    assert_eq!(code(&out), EXIT_INCOMPLETE, "{}", stderr(&out));

    fs::write(
        t.path.join("nrea.config.json"),
        r#"{"schema_version":"1.0","fail_on_incomplete":"yes"}"#,
    )
    .unwrap();
    let out = run_in(&t.path, &["scan", s(&rel), "--policy", s(&policy)]);
    assert_eq!(code(&out), EXIT_ERROR, "{}", stderr(&out));
}

#[test]
fn complete_clean_scan_passes_strict_mode() {
    let t = TempDir::new("clean");
    let rel = t.path.join("release");
    make_clean_release(&rel);
    let json = t.path.join("scan.json");
    let out = run_in(
        &t.path,
        &[
            "--no-config",
            "scan",
            s(&rel),
            "--profile",
            "audit",
            "--json",
            s(&json),
            "--fail-on-incomplete",
        ],
    );
    assert_eq!(code(&out), EXIT_OK, "{}", stderr(&out));
    assert_eq!(load_json(&json)["completeness"]["complete"], true);
}

#[test]
fn hardened_profile_rejects_incomplete_scans() {
    let p = Policy::for_profile(Profile::Hardened);
    assert!(p.verification.fail_on_incomplete);
    assert!(
        !Policy::for_profile(Profile::Standard)
            .verification
            .fail_on_incomplete
    );
}

#[test]
fn oversized_text_content_marks_scan_incomplete() {
    let t = TempDir::new("oversize");
    let rel = t.path.join("release");
    make_clean_release(&rel);
    fs::write(rel.join("bundle.min.js"), "x".repeat(4096)).unwrap();
    let policy = t.path.join("policy.json");
    let mut p = Policy::for_profile(Profile::Audit);
    p.limits.max_file_read_bytes = 1024;
    fs::write(&policy, p.to_pretty_json()).unwrap();
    let json = t.path.join("scan.json");
    let out = run_in(
        &t.path,
        &[
            "--no-config",
            "scan",
            s(&rel),
            "--policy",
            s(&policy),
            "--json",
            s(&json),
            "--fail-on-incomplete",
        ],
    );
    assert_eq!(code(&out), EXIT_INCOMPLETE, "{}", stderr(&out));
    let report = load_json(&json);
    assert!(report["completeness"]["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["path"] == "bundle.min.js"));
}

#[test]
fn protect_honors_policy_strict_completeness() {
    let t = TempDir::new("protect");
    let rel = t.path.join("release");
    make_clean_release(&rel);
    fs::write(rel.join("bundle.min.js"), "x".repeat(4096)).unwrap();
    let policy = t.path.join("policy.json");
    let mut p = Policy::for_profile(Profile::Standard);
    p.limits.max_file_read_bytes = 1024;
    p.verification.fail_on_incomplete = true;
    fs::write(&policy, p.to_pretty_json()).unwrap();
    let before: Vec<u8> = fs::read(rel.join("bundle.min.js")).unwrap();
    let out = run_in(
        &t.path,
        &[
            "--no-config",
            "protect",
            s(&rel),
            "--output",
            s(&t.path.join("out")),
            "--policy",
            s(&policy),
        ],
    );
    assert_eq!(code(&out), EXIT_INCOMPLETE, "{}", stderr(&out));
    // The original release is never modified.
    assert_eq!(fs::read(rel.join("bundle.min.js")).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn unreadable_file_marks_scan_incomplete() {
    use std::os::unix::fs::PermissionsExt;
    let t = TempDir::new("unreadable");
    let rel = t.path.join("release");
    make_clean_release(&rel);
    let locked = rel.join("locked.txt");
    fs::write(&locked, "secret-ish\n").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&locked).is_ok() {
        // Running as root: permissions are not enforced, nothing to check.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
        return;
    }
    let json = t.path.join("scan.json");
    let out = run_in(
        &t.path,
        &[
            "--no-config",
            "scan",
            s(&rel),
            "--profile",
            "audit",
            "--json",
            s(&json),
            "--fail-on-incomplete",
        ],
    );
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(code(&out), EXIT_INCOMPLETE, "{}", stderr(&out));
    let report = load_json(&json);
    assert_eq!(report["completeness"]["complete"], false);
    assert!(report["completeness"]["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["path"] == "locked.txt"
            && s["reason"].as_str().unwrap_or("").contains("unreadable")));
}

#[test]
fn protect_honors_flag_and_config_strict_completeness() {
    let t = TempDir::new("protect-flag");
    let rel = t.path.join("release");
    make_clean_release(&rel);
    fs::write(rel.join("bundle.min.js"), "x".repeat(4096)).unwrap();
    let policy = t.path.join("policy.json");
    let mut p = Policy::for_profile(Profile::Standard);
    p.limits.max_file_read_bytes = 1024;
    fs::write(&policy, p.to_pretty_json()).unwrap();

    let lenient = run_in(
        &t.path,
        &[
            "--no-config",
            "protect",
            s(&rel),
            "--output",
            s(&t.path.join("out-lenient")),
            "--policy",
            s(&policy),
        ],
    );
    assert_eq!(code(&lenient), EXIT_OK, "{}", stderr(&lenient));

    let flagged = run_in(
        &t.path,
        &[
            "--no-config",
            "protect",
            s(&rel),
            "--output",
            s(&t.path.join("out-flag")),
            "--policy",
            s(&policy),
            "--fail-on-incomplete",
        ],
    );
    assert_eq!(code(&flagged), EXIT_INCOMPLETE, "{}", stderr(&flagged));

    fs::write(
        t.path.join("nrea.config.json"),
        r#"{"schema_version":"1.0","fail_on_incomplete":true}"#,
    )
    .unwrap();
    let configured = run_in(
        &t.path,
        &[
            "protect",
            s(&rel),
            "--output",
            s(&t.path.join("out-config")),
            "--policy",
            s(&policy),
        ],
    );
    assert_eq!(
        code(&configured),
        EXIT_INCOMPLETE,
        "{}",
        stderr(&configured)
    );
}
