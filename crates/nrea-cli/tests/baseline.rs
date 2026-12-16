use nrea_core::policy::{Policy, Profile};
use serde_json::Value;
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
            "nrea-baseline-{}-{}-{}",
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

fn run(args: &[&str]) -> Output {
    Command::new(nrea_bin())
        .args(args)
        .output()
        .expect("run nrea")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn make_release(root: &Path) {
    write_file(
        &root.join("src/main.c"),
        "int level_score(int level){ return level * 100; }\n",
    );
    write_file(
        &root.join("docs/dev-notes.md"),
        "# internal notes\nSecret sauce: tier constants.\n",
    );
}

#[test]
fn baseline_suppresses_known_findings_and_gates_only_on_new_ones() {
    let t = TempDir::new("flow");
    let rel = t.path.join("release");
    make_release(&rel);
    let baseline = t.path.join("baseline.json");

    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--json",
        baseline.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let first = load_json(&baseline);
    assert_eq!(first["summary"]["total"], 3);
    assert_eq!(first["summary"]["high"], 1);
    assert_eq!(first["summary"]["medium"], 1);
    assert_eq!(first["summary"]["low"], 1);

    // Re-scanning the unchanged release with the baseline suppresses both
    // known findings and passes the default gate.
    let report = t.path.join("scan-known.json");
    let html = t.path.join("scan-known.html");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--json",
        report.to_str().unwrap(),
        "--html",
        html.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let known = load_json(&report);
    assert_eq!(known["summary"]["total"], 0);
    assert_eq!(known["findings"].as_array().unwrap().len(), 0);
    let notes = known["completeness"]["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        notes.contains("Suppressed 3 finding(s) matching baseline report 'baseline.json'"),
        "{notes}"
    );
    assert!(stdout(&out).contains("suppressed 3 previously reported finding(s)"));
    let capability = known["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "exposure-scan")
        .expect("exposure-scan capability");
    assert!(
        capability["detail"]
            .as_str()
            .unwrap()
            .contains("with 0 findings (3 suppressed by baseline)"),
        "{}",
        capability["detail"]
    );
    let html_text = fs::read_to_string(&html).unwrap();
    assert!(
        !html_text.contains("NREA-SRC-001"),
        "known finding leaked into HTML"
    );
    assert!(
        html_text.contains("with 0 findings (3 suppressed by baseline)"),
        "HTML capability detail did not reflect baseline suppression"
    );

    // A newly introduced exposure is reported and fails the gate.
    write_file(
        &rel.join("src/extra.c"),
        "int unlocked(void){ return 1; }\n",
    );
    let report2 = t.path.join("scan-new.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--json",
        report2.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let fresh = load_json(&report2);
    assert_eq!(fresh["summary"]["total"], 1);
    assert_eq!(fresh["summary"]["high"], 1);
    let findings = fresh["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule_id"], "NREA-SRC-001");
    assert_eq!(findings[0]["path"], "src/extra.c");
}

#[test]
fn baseline_rejects_unsupported_schema_and_missing_file() {
    let t = TempDir::new("errors");
    let rel = t.path.join("release");
    make_release(&rel);
    let bad = t.path.join("bad-baseline.json");
    write_file(
        &bad,
        r#"{"schema_version":"999","tool":{"name":"nrea","version":"test"},"generated_utc":"2026-01-01T00:00:00Z","root_label":"old","profile":"standard","policy_name":"nrea-standard","policy_schema_version":"1.0","files_scanned":0,"directories_scanned":0,"total_bytes":0,"findings":[],"summary":{"critical":0,"high":0,"medium":0,"low":0,"info":0,"total":0},"assets":[],"capabilities":[],"completeness":{"complete":true,"skipped":[],"notes":[]},"limitations":[]}"#,
    );
    let out_json = t.path.join("should-not-exist.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--baseline",
        bad.to_str().unwrap(),
        "--json",
        out_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("schema_version '999'"),
        "{}",
        stderr(&out)
    );
    assert!(!out_json.exists());

    let missing = t.path.join("missing-baseline.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--baseline",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("read"), "{}", stderr(&out));

    let invalid_utf8 = t.path.join("invalid-utf8-baseline.json");
    fs::write(&invalid_utf8, b"{\"schema_version\":\"\xff\"}").unwrap();
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--baseline",
        invalid_utf8.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("not valid UTF-8"), "{}", stderr(&out));
}
#[test]
fn ai_scan_baseline_filters_findings_and_recomputes_summary() {
    let t = TempDir::new("ai-flow");
    let rel = t.path.join("release");
    make_release(&rel);
    let baseline = t.path.join("baseline.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--json",
        baseline.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));

    let tasks = t.path.join("tasks.json");
    write_file(
        &tasks,
        r#"{"schema_version":"1.0","name":"baseline-ai-suite","description":"test","tasks":[{"id":"T1","description":"marker","type":"marker","marker":"level_score"}]}"#,
    );
    let ai_report = t.path.join("ai-current.json");
    let ai_html = t.path.join("ai-current.html");
    let out = run(&[
        "ai",
        "scan",
        rel.to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--tasks",
        tasks.to_str().unwrap(),
        "--json",
        ai_report.to_str().unwrap(),
        "--html",
        ai_html.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("suppressed 3 previously reported finding(s)"));
    let report = load_json(&ai_report);
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    assert_eq!(report["summary"]["findings_total"], 0);
    assert_eq!(report["summary"]["high"], 0);
    assert_eq!(report["summary"]["medium"], 0);
    assert_eq!(report["summary"]["shipped_source_files"], 0);
    assert_eq!(report["summary"]["internal_docs"], 0);
    assert_eq!(report["summary"]["logic_markers_total"], 1);
    assert_eq!(report["summary"]["logic_markers_exposed"], 1);
    let recommendations = report["recommendations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        recommendations.contains("1/1 logic marker(s) remain exposed"),
        "{recommendations}"
    );
    assert!(
        !recommendations.contains("No AI-oriented exposure matched the policy"),
        "{recommendations}"
    );
    let limitations = report["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        limitations.contains(
            "Suppressed 3 finding(s) matching baseline report 'baseline.json' (matched by finding id)."
        ),
        "{limitations}"
    );
    let html_text = fs::read_to_string(&ai_html).unwrap();
    assert!(
        !html_text.contains("NREA-SRC-001"),
        "known finding leaked into AI HTML"
    );
    assert!(
        html_text.contains("with 0 findings (3 suppressed by baseline)"),
        "AI HTML capability detail did not reflect baseline suppression"
    );
    assert!(
        html_text.contains("NREA AI Shield scan \u{2014} release"),
        "AI HTML title missing expected dash"
    );
    assert!(
        !html_text.contains('\u{fffd}'),
        "AI HTML title contains replacement character"
    );

    write_file(
        &rel.join("src/extra.c"),
        "int unlocked(void){ return 1; }\n",
    );
    let ai_report2 = t.path.join("ai-new.json");
    let out = run(&[
        "ai",
        "scan",
        rel.to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--tasks",
        tasks.to_str().unwrap(),
        "--json",
        ai_report2.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let fresh = load_json(&ai_report2);
    assert_eq!(fresh["summary"]["findings_total"], 1);
    assert_eq!(fresh["summary"]["high"], 1);
    assert_eq!(fresh["summary"]["shipped_source_files"], 1);
    assert_eq!(fresh["summary"]["logic_markers_exposed"], 1);
    let findings = fresh["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["path"], "src/extra.c");
}
#[test]
fn baseline_corrects_ignore_glob_filtered_native_capability_counts() {
    let t = TempDir::new("native-ignore-baseline");
    let release = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("native-audit-demo")
        .join("release")
        .join("baseline");
    let policy_path = t.path.join("policy.json");
    let mut policy = Policy::for_profile(Profile::Standard);
    policy.scan.ignore_globs = vec!["linux/native-audit-debug.elf".into()];
    write_file(&policy_path, &policy.to_pretty_json());

    let baseline = t.path.join("base.json");
    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--json",
        baseline.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let base = load_json(&baseline);
    let base_native = base["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "native-binary-metadata")
        .expect("native capability");
    assert!(
        base_native["detail"]
            .as_str()
            .unwrap()
            .contains("with 5 native metadata finding(s)"),
        "{}",
        base_native["detail"]
    );

    let current = t.path.join("current.json");
    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--json",
        current.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let report = load_json(&current);
    assert_eq!(report["summary"]["total"], 0);
    let native = report["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "native-binary-metadata")
        .expect("native capability");
    let detail = native["detail"].as_str().unwrap();
    assert!(
        detail.contains("with 0 native metadata finding(s) (3 suppressed by baseline)"),
        "{detail}"
    );
    assert!(
        !detail.contains("with 5 native metadata finding(s)"),
        "stale pre-ignore count remained: {detail}"
    );
}
