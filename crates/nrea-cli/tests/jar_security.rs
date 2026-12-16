//! Integration checks for hostile/corrupt Java archive handling.
//!
//! A corrupt, empty, truncated, or oversized `.jar`/`.war` must never fail
//! open: the scan must still exit cleanly (no panic, no error exit) and the
//! report must mark completeness false and explain why.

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
            "nrea-jar-sec-{}-{}-{}",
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

fn fixture_jar() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("java-demo")
        .join("release")
        .join("app.jar")
}

fn run(args: &[&str]) -> Output {
    Command::new(nrea_bin())
        .args(args)
        .output()
        .expect("run nrea")
}

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn strings<'a>(report: &'a Value, key: &str) -> Vec<&'a str> {
    report["completeness"][key]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default()
}

fn limitations(report: &Value) -> Vec<&str> {
    report["limitations"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default()
}

fn jar_capability_detail(report: &Value) -> String {
    report["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "jar-auditing")
        .expect("jar-auditing capability missing")["detail"]
        .as_str()
        .unwrap()
        .to_string()
}

fn findings(report: &Value) -> Vec<&Value> {
    report["findings"].as_array().unwrap().iter().collect()
}

#[test]
fn corrupt_jar_marks_scan_incomplete_and_explains_why() {
    let tmp = TempDir::new("corrupt");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    fs::write(release.join("app.jar"), b"this is not a zip archive").unwrap();
    let json_out = tmp.path.join("scan.json");

    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "no high finding exists; corrupt archive should be reported through completeness, not a crash/error. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("WARNING: scan was incomplete"),
        "stdout: {stdout}"
    );

    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], false);

    let notes = strings(&report, "notes");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("app.jar") && n.contains("could not be inspected")),
        "notes: {notes:?}"
    );

    let limits = limitations(&report);
    assert!(
        limits
            .iter()
            .any(|l| l.contains("Java archive") && l.contains("could not be inspected")),
        "limitations: {limits:?}"
    );

    let detail = jar_capability_detail(&report);
    assert!(detail.contains("Audited 0 Java archive(s)"), "{detail}");
    assert!(
        detail.contains("1 archive(s) could not be opened"),
        "{detail}"
    );

    for f in findings(&report) {
        let rule = f["rule_id"].as_str().unwrap();
        assert!(
            !rule.starts_with("NREA-JAR-"),
            "unreadable archive must not invent archive findings: {rule}"
        );
    }
}

#[test]
fn empty_and_truncated_archives_are_reported_not_silently_skipped() {
    let tmp = TempDir::new("emptytrunc");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    fs::write(release.join("empty.jar"), b"").unwrap();
    let original = fs::read(fixture_jar()).unwrap();
    fs::write(
        release.join("truncated.war"),
        &original[..original.len() / 2],
    )
    .unwrap();
    let json_out = tmp.path.join("scan.json");

    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], false);
    let notes = strings(&report, "notes");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("empty.jar") && n.contains("could not be inspected")),
        "notes: {notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("truncated.war") && n.contains("could not be inspected")),
        "notes: {notes:?}"
    );
    let detail = jar_capability_detail(&report);
    assert!(
        detail.contains("2 archive(s) could not be opened"),
        "{detail}"
    );
    assert!(
        findings(&report)
            .iter()
            .all(|f| !f["rule_id"].as_str().unwrap().starts_with("NREA-JAR-")),
        "unreadable archives must not emit archive findings"
    );
}

#[test]
fn valid_fixture_jar_stays_complete_and_findings_compatible() {
    let tmp = TempDir::new("valid");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    fs::write(release.join("app.jar"), fs::read(fixture_jar()).unwrap()).unwrap();
    let json_out = tmp.path.join("scan.json");

    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "high JAR findings should fail the standard gate. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], true);
    let notes = strings(&report, "notes");
    assert!(
        !notes.iter().any(|n| n.contains("could not be inspected")),
        "notes: {notes:?}"
    );
    let limits = limitations(&report);
    assert!(
        !limits.iter().any(|l| l.contains("could not be inspected")),
        "limitations: {limits:?}"
    );

    let rules: Vec<&str> = findings(&report)
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"NREA-JAR-001"), "rules: {rules:?}");
    assert!(rules.contains(&"NREA-JAR-002"), "rules: {rules:?}");
    assert!(rules.contains(&"NREA-JAR-003"), "rules: {rules:?}");
    assert!(rules.contains(&"NREA-JAR-004"), "rules: {rules:?}");
    let detail = jar_capability_detail(&report);
    assert!(detail.contains("Audited 1 Java archive(s)"), "{detail}");
    assert!(
        detail.contains("0 archive(s) could not be opened"),
        "{detail}"
    );
}

#[test]
fn corrupt_jar_next_to_valid_jar_is_incomplete_but_valid_findings_survive() {
    let tmp = TempDir::new("mixed");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    fs::write(release.join("app.jar"), fs::read(fixture_jar()).unwrap()).unwrap();
    fs::write(
        release.join("bad.jar"),
        b"PK\x03\x04 truncated local header",
    )
    .unwrap();
    let json_out = tmp.path.join("scan.json");

    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "valid JAR still has high findings. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], false);
    let notes = strings(&report, "notes");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("bad.jar") && n.contains("could not be inspected")),
        "notes: {notes:?}"
    );
    let detail = jar_capability_detail(&report);
    assert!(detail.contains("Audited 1 Java archive(s)"), "{detail}");
    assert!(
        detail.contains("1 archive(s) could not be opened"),
        "{detail}"
    );

    assert!(findings(&report).iter().any(|f| {
        f["rule_id"] == "NREA-JAR-001" && f["path"] == "app.jar!source/demo/PricingEngine.java"
    }));
    assert!(findings(&report)
        .iter()
        .any(|f| { f["rule_id"] == "NREA-JAR-002" && f["path"] == "app.jar" }));
}
