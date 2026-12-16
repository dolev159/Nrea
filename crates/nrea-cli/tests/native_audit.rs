//! Integration checks for native binary (PE/ELF) metadata auditing.
//!
//! Uses the committed first-party synthetic fixture in `fixtures/native-audit-demo/`
//! (no compiler required) plus temporary corrupt native candidates generated in
//! the system temp directory.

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
            "nrea-native-it-{}-{}-{}",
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

fn fixture_release() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("native-audit-demo")
        .join("release")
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

fn findings(report: &Value) -> Vec<&Value> {
    report["findings"].as_array().unwrap().iter().collect()
}

fn has_finding(report: &Value, rule_id: &str, path: &str) -> bool {
    findings(report)
        .into_iter()
        .any(|f| f["rule_id"] == rule_id && f["path"] == path)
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

fn native_capability_detail(report: &Value) -> String {
    report["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "native-binary-metadata")
        .expect("native-binary-metadata capability missing")["detail"]
        .as_str()
        .unwrap()
        .to_string()
}

fn assert_no_local_paths(report: &Value) {
    let raw = serde_json::to_string(report).unwrap();
    for needle in [
        "Users\\",
        "Users/",
        "AppData",
        "C:\\build",
        "C:/build",
        "C:\\Users",
        "C:/Users",
    ] {
        assert!(
            !raw.contains(needle),
            "local path fragment leaked: {needle}"
        );
    }
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let repo_root = Path::new(manifest_dir)
        .parent()
        .and_then(|p| p.parent())
        .unwrap();
    let repo_text = repo_root.to_string_lossy().to_string();
    assert!(
        !raw.contains(&repo_text),
        "repository path leaked into report"
    );
}

#[test]
fn native_fixture_baseline_reports_debug_exposures_and_stripped_is_clean() {
    let tmp = TempDir::new("scan");
    let release = fixture_release();
    let baseline = release.join("baseline");
    let stripped = release.join("stripped");
    assert!(
        baseline.join("win/native-audit-debug.exe").is_file(),
        "committed baseline PE fixture missing"
    );
    assert!(
        baseline.join("linux/native-audit-debug.elf").is_file(),
        "committed baseline ELF fixture missing"
    );
    assert!(
        stripped.join("win/native-audit-stripped.exe").is_file(),
        "committed stripped PE fixture missing"
    );
    assert!(
        stripped.join("linux/native-audit-stripped.elf").is_file(),
        "committed stripped ELF fixture missing"
    );

    // Baseline (debug / symbols) scan.
    let baseline_json = tmp.path.join("scan-baseline.json");
    let out = run(&[
        "scan",
        baseline.to_str().unwrap(),
        "--json",
        baseline_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "high native findings should fail the standard gate. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report = load_json(&baseline_json);
    assert_eq!(report["root_label"], "baseline");
    assert_eq!(report["completeness"]["complete"], true);

    assert!(has_finding(
        &report,
        "NREA-NATIVE-002",
        "win/native-audit-debug.exe"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-001",
        "linux/native-audit-debug.elf"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-004",
        "linux/native-audit-debug.elf"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-004",
        "linux/native-audit-symbols.elf"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-002",
        "linux/native-audit-debuglink.elf"
    ));
    // Stripped/clean behavior on the baseline tree: symbols-only ELF has no
    // debug sections or debuglink findings.
    assert!(!has_finding(
        &report,
        "NREA-NATIVE-001",
        "linux/native-audit-symbols.elf"
    ));
    assert!(!has_finding(
        &report,
        "NREA-NATIVE-002",
        "linux/native-audit-symbols.elf"
    ));

    let pdb = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-002" && f["path"] == "win/native-audit-debug.exe")
        .unwrap();
    assert_eq!(pdb["severity"], "high");
    assert_eq!(pdb["category"], "debug-symbol-exposure");
    let evidence = pdb["evidence"].as_str().unwrap();
    assert!(evidence.contains("'native-audit-debug.pdb'"), "{evidence}");
    let debuglink = findings(&report)
        .into_iter()
        .find(|f| {
            f["rule_id"] == "NREA-NATIVE-002" && f["path"] == "linux/native-audit-debuglink.elf"
        })
        .unwrap();
    let evidence = debuglink["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("'native-audit-debuglink.debug'"),
        "{evidence}"
    );
    let elf_debug = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-001")
        .unwrap();
    assert_eq!(elf_debug["severity"], "medium");
    let evidence = elf_debug["evidence"].as_str().unwrap();
    assert!(evidence.contains(".debug_info"), "{evidence}");

    // Totals: 5 native findings (2 high, 3 medium) + missing-manifest advisory.
    assert_eq!(
        report["summary"]["total"], 6,
        "summary: {}",
        report["summary"]
    );
    assert_eq!(report["summary"]["high"], 2);
    assert_eq!(report["summary"]["medium"], 3);
    assert_eq!(report["summary"]["low"], 1);

    let detail = native_capability_detail(&report);
    assert!(
        detail.contains("Inspected 4 native binary/binaries (1 PE, 3 ELF; 0 could not be inspected) with 5 native metadata finding(s)"),
        "{detail}"
    );
    let caps = report["capabilities"].as_array().unwrap();
    let native_cap = caps
        .iter()
        .find(|c| c["id"] == "native-binary-metadata")
        .unwrap();
    assert_eq!(native_cap["status"], "supported");
    assert!(
        limitations(&report)
            .iter()
            .any(|l| l.contains("Native binary (PE/ELF) auditing is read-only and bounded")),
        "limitations: {:?}",
        limitations(&report)
    );
    assert!(
        !strings(&report, "notes")
            .iter()
            .any(|n| n.contains("could not be inspected")),
        "notes: {:?}",
        strings(&report, "notes")
    );

    // Asset inventory still includes the native binaries.
    let assets = report["assets"].as_array().unwrap();
    let exe_asset = assets
        .iter()
        .find(|a| a["path"] == "win/native-audit-debug.exe")
        .expect("debug exe missing from asset inventory");
    assert!(exe_asset["size"].as_u64().unwrap() > 0);
    assert_eq!(exe_asset["sha256"].as_str().unwrap().len(), 64);
    assert_no_local_paths(&report);

    // Stripped (release) scan: no native findings, complete.
    let stripped_json = tmp.path.join("scan-stripped.json");
    let out = run(&[
        "scan",
        stripped.to_str().unwrap(),
        "--json",
        stripped_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stripped tree has no high findings. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report = load_json(&stripped_json);
    assert_eq!(report["root_label"], "stripped");
    assert_eq!(report["completeness"]["complete"], true);
    assert!(
        findings(&report)
            .iter()
            .all(|f| !f["rule_id"].as_str().unwrap().starts_with("NREA-NATIVE-")),
        "stripped binaries must not produce native findings: {:?}",
        findings(&report)
    );
    assert_eq!(
        report["summary"]["total"], 1,
        "summary: {}",
        report["summary"]
    );
    assert_eq!(report["summary"]["low"], 1);
    let detail = native_capability_detail(&report);
    assert!(
        detail.contains("Inspected 2 native binary/binaries (1 PE, 1 ELF; 0 could not be inspected) with 0 native metadata finding(s)"),
        "{detail}"
    );
    assert_no_local_paths(&report);
}

#[test]
fn native_synthetic_pe_reports_sections_symbols_and_redacts_absolute_path() {
    let tmp = TempDir::new("synthetic");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    let source = fixture_release().join("synthetic/native-audit-synthetic.exe");
    fs::copy(&source, release.join("native-audit-synthetic.exe")).unwrap();
    let json_out = tmp.path.join("scan.json");
    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], true);
    assert!(has_finding(
        &report,
        "NREA-NATIVE-001",
        "native-audit-synthetic.exe"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-002",
        "native-audit-synthetic.exe"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-003",
        "native-audit-synthetic.exe"
    ));
    let pdb = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-002")
        .unwrap();
    assert_eq!(pdb["severity"], "high");
    let evidence = pdb["evidence"].as_str().unwrap();
    assert!(evidence.contains("'synthetic-app.pdb'"), "{evidence}");
    assert!(
        evidence.contains("directory components redacted"),
        "{evidence}"
    );
    assert!(!evidence.contains("C:\\"), "{evidence}");
    assert!(!evidence.contains("agent"), "{evidence}");
    let syms = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-003")
        .unwrap();
    assert_eq!(syms["severity"], "medium");
    let evidence = syms["evidence"].as_str().unwrap();
    assert!(evidence.contains("2 symbol(s)"), "{evidence}");
    let debug = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-001")
        .unwrap();
    assert!(debug["evidence"].as_str().unwrap().contains(".debug"));
    assert_no_local_paths(&report);
}

#[test]
fn native_protect_keeps_binaries_unchanged_and_reports_native_findings_honestly() {
    let tmp = TempDir::new("protect");
    let release = fixture_release().join("baseline");
    let original_exe = fs::read(release.join("win/native-audit-debug.exe")).unwrap();
    let original_elf = fs::read(release.join("linux/native-audit-debug.elf")).unwrap();
    let output = tmp.path.join("protected");
    let protect_json = tmp.path.join("protect.json");
    let verify_json = tmp.path.join("verify.json");
    let scan_protected = tmp.path.join("scan-protected.json");

    let out = run(&[
        "protect",
        release.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--json",
        protect_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "staged output still has high native findings, so the policy gate stays red. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let protect = load_json(&protect_json);
    assert_eq!(
        fs::read(output.join("win/native-audit-debug.exe")).unwrap(),
        original_exe,
        "protect must not rewrite native PE binaries"
    );
    assert_eq!(
        fs::read(output.join("linux/native-audit-debug.elf")).unwrap(),
        original_elf,
        "protect must not rewrite native ELF binaries"
    );
    assert!(output.join("nrea-manifest.json").is_file());
    let after = &protect["after_findings"];
    assert_eq!(after["total"], 5, "after_findings: {after}");
    assert_eq!(after["high"], 2, "after_findings: {after}");
    assert_eq!(after["medium"], 3, "after_findings: {after}");
    assert_eq!(after["low"], 0, "after_findings: {after}");

    let out = run(&[
        "scan",
        output.to_str().unwrap(),
        "--json",
        scan_protected.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = load_json(&scan_protected);
    assert_eq!(report["completeness"]["complete"], true);
    for f in findings(&report) {
        let rule = f["rule_id"].as_str().unwrap();
        assert!(
            rule.starts_with("NREA-NATIVE-"),
            "unexpected finding after protect: {rule} at {}",
            f["path"]
        );
    }
    assert!(has_finding(
        &report,
        "NREA-NATIVE-002",
        "win/native-audit-debug.exe"
    ));

    let out = run(&[
        "verify",
        output.to_str().unwrap(),
        "--json",
        verify_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let verify = load_json(&verify_json);
    assert_eq!(verify["ok"], true);
    assert!(verify["files_verified"].as_u64().unwrap() >= 4);

    // Original fixture is never modified.
    assert_eq!(
        fs::read(release.join("win/native-audit-debug.exe")).unwrap(),
        original_exe
    );
    assert_eq!(
        fs::read(release.join("linux/native-audit-debug.elf")).unwrap(),
        original_elf
    );
}

#[test]
fn corrupt_native_candidates_mark_scan_incomplete_and_are_not_silently_clean() {
    let tmp = TempDir::new("corrupt");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    fs::write(release.join("corrupt.exe"), b"this is not a PE file").unwrap();
    fs::write(release.join("truncated.dll"), b"MZ\0\0\0\0").unwrap();
    fs::write(release.join("empty.so"), b"").unwrap();
    fs::write(
        release.join("future.dylib"),
        [0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0],
    )
    .unwrap();
    fs::write(release.join("notelf.out"), b"plain text with .out suffix").unwrap();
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
        "no high finding exists; corrupt native candidates are reported via completeness. stdout: {}\nstderr: {}",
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
    for name in [
        "corrupt.exe",
        "truncated.dll",
        "empty.so",
        "future.dylib",
        "notelf.out",
    ] {
        assert!(
            notes
                .iter()
                .any(|n| n.contains(name) && n.contains("could not be inspected")),
            "missing note for {name}: {notes:?}"
        );
    }
    assert!(
        notes
            .iter()
            .any(|n| n.contains("future.dylib") && n.contains("Mach-O")),
        "notes: {notes:?}"
    );
    assert!(
        limitations(&report)
            .iter()
            .any(|l| l.contains("5 native binary/binaries could not be inspected")),
        "limitations: {:?}",
        limitations(&report)
    );
    let detail = native_capability_detail(&report);
    assert!(
        detail
            .contains("Inspected 0 native binary/binaries (0 PE, 0 ELF; 5 could not be inspected)"),
        "{detail}"
    );
    assert!(
        findings(&report)
            .iter()
            .all(|f| !f["rule_id"].as_str().unwrap().starts_with("NREA-NATIVE-")),
        "unreadable native candidates must not invent findings: {:?}",
        findings(&report)
    );
    assert_no_local_paths(&report);
}

#[test]
fn corrupt_native_candidate_next_to_valid_binary_keeps_valid_findings() {
    let tmp = TempDir::new("mixed");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    fs::copy(
        fixture_release().join("synthetic/native-audit-synthetic.exe"),
        release.join("native-audit-synthetic.exe"),
    )
    .unwrap();
    fs::write(release.join("bad.exe"), b"MZ broken").unwrap();
    let json_out = tmp.path.join("scan.json");

    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], false);
    assert!(has_finding(
        &report,
        "NREA-NATIVE-002",
        "native-audit-synthetic.exe"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-003",
        "native-audit-synthetic.exe"
    ));
    let detail = native_capability_detail(&report);
    assert!(
        detail.contains("Inspected 1 native binary/binaries (1 PE, 0 ELF; 1 could not be inspected) with 3 native metadata finding(s)"),
        "{detail}"
    );
    let notes = strings(&report, "notes");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("bad.exe") && n.contains("could not be inspected")),
        "notes: {notes:?}"
    );
    assert!(
        limitations(&report)
            .iter()
            .any(|l| l.contains("1 native binary/binaries could not be inspected")),
        "limitations: {:?}",
        limitations(&report)
    );
}
