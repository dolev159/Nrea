//! Integration checks for native binary (PE/ELF/Mach-O) metadata auditing.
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

fn macho_fixture_release() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("macho-audit-demo")
        .join("release")
}

fn exports_fixture_release() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("native-exports-demo")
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
    fs::write(release.join("a.out"), b"plain text with a.out name").unwrap();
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
        "a.out",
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
fn text_out_and_git_bundle_are_not_treated_as_native_binaries() {
    let tmp = TempDir::new("non-native-suffix");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    fs::write(
        release.join("analyzer.out"),
        b"GDTEST_ANALYZER_ERROR\nexpected output\n",
    )
    .unwrap();
    fs::write(
        release.join("git-repo.bundle"),
        b"# v2 git bundle\n0000000000000000000000000000000000000000 refs/heads/master\n\nPACK",
    )
    .unwrap();
    fs::write(release.join("readme.txt"), b"ok\n").unwrap();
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
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], true);
    let notes = strings(&report, "notes");
    assert!(
        notes
            .iter()
            .all(|n| !n.contains("could not be inspected") || !n.contains("native binary")),
        "notes: {notes:?}"
    );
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

#[test]
fn extensionless_macho_detection_is_scoped_to_app_executable_slots() {
    let tmp = TempDir::new("app-layout");
    let release = tmp.path.join("release");
    let app = release.join("Demo.app");
    let binaries = app.join("Contents/MacOS");
    fs::create_dir_all(&binaries).unwrap();
    let fixtures = macho_fixture_release().join("baseline/macho");
    let thin = fs::read(fixtures.join("native-audit-debug.macho")).unwrap();
    fs::write(binaries.join("Demo"), &thin).unwrap();
    fs::copy(
        fixtures.join("native-audit-fat.macho"),
        binaries.join("Helper"),
    )
    .unwrap();
    fs::write(binaries.join("Launch"), b"#!/bin/sh\nexit 0\n").unwrap();
    fs::write(binaries.join("Empty"), b"").unwrap();
    fs::write(release.join("Dotless"), &thin).unwrap();
    fs::write(app.join("Contents/Other"), &thin).unwrap();
    for (root, prefix) in [(&release, "Demo.app/"), (&app, "")] {
        let json = tmp.path.join("scan.json");
        let scan = run(&[
            "scan",
            root.to_str().unwrap(),
            "--json",
            json.to_str().unwrap(),
        ]);
        assert!(
            scan.status.success(),
            "{}",
            String::from_utf8_lossy(&scan.stderr)
        );
        let report = load_json(&json);
        assert_eq!(report["completeness"]["complete"], true);
        assert!(native_capability_detail(&report).contains("2 Mach-O"));
        for name in ["Demo", "Helper"] {
            let path = format!("{prefix}Contents/MacOS/{name}");
            for rule in ["NREA-NATIVE-001", "NREA-NATIVE-005"] {
                assert!(has_finding(&report, rule, &path), "{rule}: {path}");
            }
        }
        assert_no_local_paths(&report);
    }
    fs::write(binaries.join("Truncated"), &thin[..4]).unwrap();
    let json = tmp.path.join("truncated.json");
    let scan = run(&[
        "scan",
        app.to_str().unwrap(),
        "--json",
        json.to_str().unwrap(),
    ]);
    assert!(scan.status.success());
    let report = load_json(&json);
    assert_eq!(report["completeness"]["complete"], false);
    assert!(strings(&report, "notes")
        .iter()
        .any(|note| note.contains("Contents/MacOS/Truncated")));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_clang_objects_and_extensionless_application_survive_staging() {
    let tmp = TempDir::new("apple-clang");
    let release = tmp.path.join("release");
    let relative = "Demo.app/Contents/MacOS/Demo";
    let executable = release.join(relative);
    fs::create_dir_all(executable.parent().unwrap()).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/native-audit-demo/src/native_audit_demo.c");
    for (flag, name) in [("-g", "debug.o"), ("-g0", "release.o")] {
        let build = Command::new("clang")
            .args(["-O2", flag, "-c"])
            .arg(&source)
            .arg("-o")
            .arg(release.join(name))
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
    }
    let link = Command::new("clang")
        .arg(release.join("release.o"))
        .arg("-o")
        .arg(&executable)
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "{}",
        String::from_utf8_lossy(&link.stderr)
    );
    let json = tmp.path.join("scan.json");
    let scan = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json.to_str().unwrap(),
    ]);
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let report = load_json(&json);
    assert_eq!(
        report["completeness"]["complete"], true,
        "{:?}",
        report["completeness"]
    );
    assert!(has_finding(&report, "NREA-NATIVE-001", "debug.o"));
    assert!(!has_finding(&report, "NREA-NATIVE-001", "release.o"));
    for path in ["debug.o", "release.o", relative] {
        assert!(has_finding(&report, "NREA-NATIVE-005", path), "{path}");
    }
    assert_no_local_paths(&report);
    let output = tmp.path.join("staged");
    let protect = run(&[
        "protect",
        release.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ]);
    assert!(
        protect.status.success(),
        "{}",
        String::from_utf8_lossy(&protect.stderr)
    );
    assert!(run(&["verify", output.to_str().unwrap()]).status.success());
    let staged = output.join(relative);
    assert_eq!(fs::read(&executable).unwrap(), fs::read(&staged).unwrap());
    for program in [executable, staged] {
        let result = Command::new(program).arg("--self-test").output().unwrap();
        assert!(result.status.success());
        assert_eq!(
            String::from_utf8_lossy(&result.stdout).trim(),
            "PASS 5/5 checks"
        );
    }
}

#[test]
fn macho_fixture_baseline_reports_debug_and_symbols_and_stripped_is_clean() {
    let tmp = TempDir::new("macho-scan");
    let release = macho_fixture_release();
    let baseline = release.join("baseline");
    let stripped = release.join("stripped");
    for rel in [
        "baseline/macho/native-audit-debug.macho",
        "baseline/macho/native-audit-symbols.macho",
        "baseline/macho/native-audit-debug.dylib",
        "baseline/macho/native-audit-fat.macho",
        "stripped/macho/native-audit-stripped.macho",
        "stripped/macho/native-audit-stripped.dylib",
    ] {
        assert!(
            release.join(rel).is_file(),
            "committed Mach-O fixture missing: {rel}"
        );
    }

    let baseline_json = tmp.path.join("scan-baseline.json");
    let out = run(&[
        "scan",
        baseline.to_str().unwrap(),
        "--json",
        baseline_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "Mach-O findings are Medium and the default gate fails on High. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report = load_json(&baseline_json);
    assert_eq!(report["root_label"], "baseline");
    assert_eq!(report["completeness"]["complete"], true);

    for (rule, path) in [
        ("NREA-NATIVE-001", "macho/native-audit-debug.macho"),
        ("NREA-NATIVE-005", "macho/native-audit-debug.macho"),
        ("NREA-NATIVE-005", "macho/native-audit-symbols.macho"),
        ("NREA-NATIVE-001", "macho/native-audit-debug.dylib"),
        ("NREA-NATIVE-005", "macho/native-audit-debug.dylib"),
        ("NREA-NATIVE-001", "macho/native-audit-fat.macho"),
        ("NREA-NATIVE-005", "macho/native-audit-fat.macho"),
    ] {
        assert!(
            has_finding(&report, rule, path),
            "missing {rule} for {path}; findings: {:?}",
            findings(&report)
        );
    }
    assert!(!has_finding(
        &report,
        "NREA-NATIVE-001",
        "macho/native-audit-symbols.macho"
    ));

    let native: Vec<&Value> = findings(&report)
        .into_iter()
        .filter(|f| f["rule_id"].as_str().unwrap().starts_with("NREA-NATIVE-"))
        .collect();
    assert_eq!(native.len(), 7, "native findings: {native:?}");
    for f in &native {
        assert_eq!(f["severity"], "medium");
        assert_eq!(f["category"], "debug-symbol-exposure");
    }
    let debug = native
        .iter()
        .find(|f| {
            f["rule_id"] == "NREA-NATIVE-001" && f["path"] == "macho/native-audit-debug.macho"
        })
        .unwrap();
    let evidence = debug["evidence"].as_str().unwrap();
    assert!(evidence.contains("__debug_info"), "{evidence}");
    assert!(evidence.contains("__debug_line"), "{evidence}");
    assert!(evidence.contains("__debug_abbrev"), "{evidence}");
    assert!(evidence.contains("3 debug section(s)"), "{evidence}");
    assert!(evidence.contains("224 bytes total"), "{evidence}");
    let syms = native
        .iter()
        .find(|f| {
            f["rule_id"] == "NREA-NATIVE-005" && f["path"] == "macho/native-audit-debug.macho"
        })
        .unwrap();
    let evidence = syms["evidence"].as_str().unwrap();
    assert!(evidence.contains("3 symbol(s)"), "{evidence}");
    assert!(evidence.contains("16 bytes per entry"), "{evidence}");
    assert!(evidence.contains("symbol names are not read"), "{evidence}");
    let fat_debug = native
        .iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-001" && f["path"] == "macho/native-audit-fat.macho")
        .unwrap();
    assert!(
        fat_debug["evidence"]
            .as_str()
            .unwrap()
            .contains("universal binary (2 slice(s))"),
        "{}",
        fat_debug["evidence"]
    );

    assert_eq!(
        report["summary"]["total"], 8,
        "summary: {}",
        report["summary"]
    );
    assert_eq!(report["summary"]["high"], 0);
    assert_eq!(report["summary"]["medium"], 7);
    assert_eq!(report["summary"]["low"], 1);
    let detail = native_capability_detail(&report);
    assert!(
        detail.contains("Inspected 4 native binary/binaries (0 PE, 0 ELF, 4 Mach-O; 0 could not be inspected) with 7 native metadata finding(s)"),
        "{detail}"
    );
    assert!(
        limitations(&report)
            .iter()
            .any(|l| l.contains("Native binary (PE/ELF) auditing is read-only and bounded")),
        "limitations: {:?}",
        limitations(&report)
    );
    assert!(
        limitations(&report)
            .iter()
            .any(|l| l.contains("Mach-O metadata auditing is read-only and bounded")),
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
    let assets = report["assets"].as_array().unwrap();
    assert!(assets
        .iter()
        .any(|a| a["path"] == "macho/native-audit-debug.macho" && a["size"].as_u64().unwrap() > 0));
    assert_no_local_paths(&report);

    let stripped_json = tmp.path.join("scan-stripped.json");
    let out = run(&[
        "scan",
        stripped.to_str().unwrap(),
        "--json",
        stripped_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let report = load_json(&stripped_json);
    assert_eq!(report["root_label"], "stripped");
    assert_eq!(report["completeness"]["complete"], true);
    assert!(
        findings(&report)
            .iter()
            .all(|f| !f["rule_id"].as_str().unwrap().starts_with("NREA-NATIVE-")),
        "stripped Mach-O binaries must not produce native findings: {:?}",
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
        detail.contains("Inspected 2 native binary/binaries (0 PE, 0 ELF, 2 Mach-O; 0 could not be inspected) with 0 native metadata finding(s)"),
        "{detail}"
    );
    assert_no_local_paths(&report);
}

#[test]
fn macho_synthetic_fixtures_cover_32bit_big_endian_object_and_bundle() {
    let tmp = TempDir::new("macho-synthetic");
    let synthetic = macho_fixture_release().join("synthetic");
    assert!(synthetic.join("native-audit-object.o").is_file());
    assert!(synthetic.join("native-audit-bundle.bundle").is_file());
    let json_out = tmp.path.join("scan.json");
    let out = run(&[
        "scan",
        synthetic.to_str().unwrap(),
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
    assert_eq!(report["completeness"]["complete"], true);
    assert!(has_finding(
        &report,
        "NREA-NATIVE-001",
        "native-audit-object.o"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-005",
        "native-audit-object.o"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-001",
        "native-audit-bundle.bundle"
    ));
    assert!(!has_finding(
        &report,
        "NREA-NATIVE-005",
        "native-audit-bundle.bundle"
    ));
    let obj_debug = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-001" && f["path"] == "native-audit-object.o")
        .unwrap();
    let evidence = obj_debug["evidence"].as_str().unwrap();
    assert!(evidence.contains("__debug_info"), "{evidence}");
    assert!(evidence.contains("__debug_line"), "{evidence}");
    assert!(evidence.contains("60 bytes total"), "{evidence}");
    let obj_syms = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-005" && f["path"] == "native-audit-object.o")
        .unwrap();
    let evidence = obj_syms["evidence"].as_str().unwrap();
    assert!(evidence.contains("4 symbol(s)"), "{evidence}");
    assert!(evidence.contains("12 bytes per entry"), "{evidence}");
    let bundle_debug = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-001" && f["path"] == "native-audit-bundle.bundle")
        .unwrap();
    assert!(bundle_debug["evidence"]
        .as_str()
        .unwrap()
        .contains("__debug_line"));
    assert_eq!(
        report["summary"]["total"], 4,
        "summary: {}",
        report["summary"]
    );
    assert_eq!(report["summary"]["medium"], 3);
    let detail = native_capability_detail(&report);
    assert!(
        detail.contains("Inspected 2 native binary/binaries (0 PE, 0 ELF, 2 Mach-O; 0 could not be inspected) with 3 native metadata finding(s)"),
        "{detail}"
    );
    assert_no_local_paths(&report);
}

#[test]
fn macho_corrupt_and_truncated_candidates_mark_scan_incomplete() {
    let tmp = TempDir::new("macho-corrupt");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    let clean =
        fs::read(macho_fixture_release().join("stripped/macho/native-audit-stripped.macho"))
            .unwrap();
    fs::write(release.join("valid.macho"), &clean).unwrap();
    fs::write(
        release.join("truncated.macho"),
        [0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0],
    )
    .unwrap();
    let mut bad_cmd = clean.clone();
    assert!(bad_cmd.len() > 40);
    bad_cmd[36..40].copy_from_slice(&6u32.to_le_bytes());
    fs::write(release.join("badcmd.dylib"), &bad_cmd).unwrap();
    let mut bad_fat = vec![0u8; 64];
    bad_fat[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    bad_fat[4..8].copy_from_slice(&1u32.to_be_bytes());
    bad_fat[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    bad_fat[12..16].copy_from_slice(&3u32.to_be_bytes());
    bad_fat[16..20].copy_from_slice(&0x1000u32.to_be_bytes());
    bad_fat[20..24].copy_from_slice(&0x100u32.to_be_bytes());
    bad_fat[24..28].copy_from_slice(&12u32.to_be_bytes());
    fs::write(release.join("badfat.macho"), &bad_fat).unwrap();
    fs::write(
        release.join("plain.dylib"),
        b"plain text with .dylib suffix",
    )
    .unwrap();
    fs::write(release.join("notmacho.o"), b"plain text with .o suffix").unwrap();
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
        "no high finding exists; corrupt Mach-O candidates are reported via completeness. stdout: {}\nstderr: {}",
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
    for name in ["truncated.macho", "plain.dylib", "notmacho.o"] {
        assert!(
            notes
                .iter()
                .any(|n| n.contains(name) && n.contains("could not be inspected")),
            "missing failure note for {name}: {notes:?}"
        );
    }
    assert!(
        notes
            .iter()
            .any(|n| n.contains("truncated.macho") && n.contains("Mach-O")),
        "notes: {notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("badcmd.dylib") && n.contains("invalid size 6")),
        "notes: {notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("badfat.macho") && n.contains("lies outside file length")),
        "notes: {notes:?}"
    );
    assert!(
        findings(&report)
            .iter()
            .all(|f| !f["rule_id"].as_str().unwrap().starts_with("NREA-NATIVE-")),
        "unreadable/corrupt Mach-O candidates must not invent findings: {:?}",
        findings(&report)
    );
    let detail = native_capability_detail(&report);
    assert!(
        detail.contains("Inspected 3 native binary/binaries (0 PE, 0 ELF, 3 Mach-O; 3 could not be inspected) with 0 native metadata finding(s)"),
        "{detail}"
    );
    assert!(
        limitations(&report)
            .iter()
            .any(|l| l.contains("3 native binary/binaries could not be inspected")),
        "limitations: {:?}",
        limitations(&report)
    );
    assert_no_local_paths(&report);
}

#[test]
fn macho_protect_preserves_bytes_and_reports_findings_honestly() {
    let tmp = TempDir::new("macho-protect");
    let release = macho_fixture_release().join("baseline");
    let rels = [
        "macho/native-audit-debug.macho",
        "macho/native-audit-symbols.macho",
        "macho/native-audit-debug.dylib",
        "macho/native-audit-fat.macho",
    ];
    let originals: Vec<Vec<u8>> = rels
        .iter()
        .map(|rel| fs::read(release.join(rel)).unwrap())
        .collect();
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
        Some(0),
        "Mach-O findings are Medium; protect still preserves binaries. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let protect = load_json(&protect_json);
    for (rel, original) in rels.iter().zip(originals.iter()) {
        assert_eq!(
            &fs::read(output.join(rel)).unwrap(),
            original,
            "protect must not rewrite Mach-O binary {rel}"
        );
    }
    assert!(output.join("nrea-manifest.json").is_file());
    let after = &protect["after_findings"];
    assert_eq!(after["total"], 7, "after_findings: {after}");
    assert_eq!(after["high"], 0, "after_findings: {after}");
    assert_eq!(after["medium"], 7, "after_findings: {after}");
    assert_eq!(after["low"], 0, "after_findings: {after}");

    let out = run(&[
        "scan",
        output.to_str().unwrap(),
        "--json",
        scan_protected.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let report = load_json(&scan_protected);
    assert_eq!(report["completeness"]["complete"], true);
    let native: Vec<&Value> = findings(&report)
        .into_iter()
        .filter(|f| f["rule_id"].as_str().unwrap().starts_with("NREA-NATIVE-"))
        .collect();
    assert_eq!(native.len(), 7, "protected Mach-O findings: {native:?}");
    assert!(has_finding(
        &report,
        "NREA-NATIVE-001",
        "macho/native-audit-debug.macho"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-005",
        "macho/native-audit-fat.macho"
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

    for (rel, original) in rels.iter().zip(originals.iter()) {
        assert_eq!(
            &fs::read(release.join(rel)).unwrap(),
            original,
            "original Mach-O fixture {rel} must never be modified"
        );
    }
    assert_no_local_paths(&report);
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
fn rust_cdylib_stripping_preserves_exports_until_the_public_abi_is_narrowed() {
    let tmp = TempDir::new("rust-abi");
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/rust-abi-demo/quote.rs");
    let release = tmp.path.join("release");
    fs::create_dir(&release).unwrap();
    for (name, wide) in [("wide.so.1", true), ("public.so.1", false)] {
        let mut compiler = Command::new("rustc");
        compiler.args([
            "--edition=2021",
            "--crate-type=cdylib",
            "-Clinker=rust-lld",
            "-Cpanic=abort",
            "-Copt-level=2",
            "-Cstrip=symbols",
        ]);
        if wide {
            compiler.args(["--cfg", "wide"]);
        }
        let build = compiler
            .arg(&source)
            .arg("-o")
            .arg(release.join(name))
            .output()
            .expect("compile first-party Rust shared library");
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
    }
    let json = tmp.path.join("scan.json");
    let scan = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json.to_str().unwrap(),
    ]);
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let report = load_json(&json);
    assert_eq!(report["completeness"]["complete"], true);
    assert_no_local_paths(&report);
    for (name, count) in [("wide.so.1", 3), ("public.so.1", 1)] {
        let native: Vec<_> = findings(&report)
            .into_iter()
            .filter(|finding| {
                finding["path"] == name
                    && finding["rule_id"]
                        .as_str()
                        .unwrap()
                        .starts_with("NREA-NATIVE-")
            })
            .collect();
        assert_eq!(native.len(), 1, "{name}: {native:?}");
        assert_eq!(native[0]["rule_id"], "NREA-NATIVE-007");
        let evidence = native[0]["evidence"].as_str().unwrap();
        assert!(
            evidence.contains(&format!("of which {count} defined exported symbol(s)")),
            "{evidence}"
        );
        assert!(evidence.contains("'quote_cents'"));
        for helper in ["'seat_rate_cents'", "'seat_ceiling'"] {
            assert_eq!(evidence.contains(helper), count == 3, "{evidence}");
        }
    }
}

#[test]
fn native_exports_fixtures_report_pe_and_elf_low_advisories_and_controls_are_clean() {
    let tmp = TempDir::new("exports-scan");
    let release = exports_fixture_release();
    let baseline = release.join("baseline");
    let stripped = release.join("stripped");
    for rel in [
        "baseline/win/native-exports-pe.dll",
        "baseline/linux/native-exports-elf.so",
        "stripped/win/native-exports-clean.dll",
        "stripped/linux/native-exports-clean.so",
    ] {
        assert!(
            release.join(rel).is_file(),
            "committed exports fixture missing: {rel}"
        );
    }

    let baseline_json = tmp.path.join("scan-baseline.json");
    let out = run(&[
        "scan",
        baseline.to_str().unwrap(),
        "--json",
        baseline_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "Low exported-symbol advisories must not trip the default High gate. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report = load_json(&baseline_json);
    assert_eq!(report["root_label"], "baseline");
    assert_eq!(report["completeness"]["complete"], true);
    assert!(has_finding(
        &report,
        "NREA-NATIVE-006",
        "win/native-exports-pe.dll"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-007",
        "linux/native-exports-elf.so"
    ));
    assert!(!has_finding(
        &report,
        "NREA-NATIVE-001",
        "win/native-exports-pe.dll"
    ));
    assert!(!has_finding(
        &report,
        "NREA-NATIVE-001",
        "linux/native-exports-elf.so"
    ));
    let native: Vec<&Value> = findings(&report)
        .into_iter()
        .filter(|f| f["rule_id"].as_str().unwrap().starts_with("NREA-NATIVE-"))
        .collect();
    assert_eq!(native.len(), 2, "native findings: {native:?}");
    for f in &native {
        assert_eq!(f["severity"], "low");
        assert_eq!(f["category"], "debug-symbol-exposure");
        assert_eq!(f["origin"], "builtin-scanner");
    }
    let pe = native
        .iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-006")
        .unwrap();
    let evidence = pe["evidence"].as_str().unwrap();
    assert!(evidence.contains("'demo-pricing.dll'"), "{evidence}");
    assert!(evidence.contains("'DemoPricingEngine'"), "{evidence}");
    assert!(evidence.contains("'ComputeQuote'"), "{evidence}");
    assert!(evidence.contains("'InternalSeatRate'"), "{evidence}");
    assert!(
        evidence.contains("declares 3 exported name(s)"),
        "{evidence}"
    );
    let elf = native
        .iter()
        .find(|f| f["rule_id"] == "NREA-NATIVE-007")
        .unwrap();
    let evidence = elf["evidence"].as_str().unwrap();
    assert!(
        evidence.contains("declares 4 dynamic symbol(s)"),
        "{evidence}"
    );
    assert!(
        evidence.contains("3 defined exported symbol(s)"),
        "{evidence}"
    );
    assert!(evidence.contains("'DemoPricingEngine'"), "{evidence}");
    assert!(evidence.contains("'ComputeQuote'"), "{evidence}");
    assert!(evidence.contains("'SeatRateLookup'"), "{evidence}");
    assert!(!evidence.contains("__libc_start_main"), "{evidence}");

    assert_eq!(
        report["summary"]["total"], 3,
        "summary: {}",
        report["summary"]
    );
    assert_eq!(report["summary"]["high"], 0);
    assert_eq!(report["summary"]["medium"], 0);
    assert_eq!(report["summary"]["low"], 3);
    let detail = native_capability_detail(&report);
    assert!(
        detail.contains("Inspected 2 native binary/binaries (1 PE, 1 ELF; 0 could not be inspected) with 2 native metadata finding(s)"),
        "{detail}"
    );
    assert!(
        limitations(&report)
            .iter()
            .any(|l| l.contains("PE export-directory") && l.contains(".dynsym")),
        "limitations: {:?}",
        limitations(&report)
    );
    assert_no_local_paths(&report);

    let stripped_json = tmp.path.join("scan-stripped.json");
    let out = run(&[
        "scan",
        stripped.to_str().unwrap(),
        "--json",
        stripped_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let report = load_json(&stripped_json);
    assert_eq!(report["root_label"], "stripped");
    assert_eq!(report["completeness"]["complete"], true);
    assert!(
        findings(&report)
            .iter()
            .all(|f| !f["rule_id"].as_str().unwrap().starts_with("NREA-NATIVE-")),
        "clean exports controls must not produce native findings: {:?}",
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
fn native_exports_protect_and_verify_preserve_bytes() {
    let tmp = TempDir::new("exports-protect");
    let release = exports_fixture_release().join("baseline");
    let rels = ["win/native-exports-pe.dll", "linux/native-exports-elf.so"];
    let originals: Vec<Vec<u8>> = rels
        .iter()
        .map(|rel| fs::read(release.join(rel)).unwrap())
        .collect();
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
        Some(0),
        "Low exported-symbol advisories do not trip the default gate. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let protect = load_json(&protect_json);
    for (rel, original) in rels.iter().zip(originals.iter()) {
        assert_eq!(
            &fs::read(output.join(rel)).unwrap(),
            original,
            "protect must not rewrite native binary {rel}"
        );
    }
    assert!(output.join("nrea-manifest.json").is_file());
    let after = &protect["after_findings"];
    assert_eq!(after["total"], 2, "after_findings: {after}");
    assert_eq!(after["high"], 0, "after_findings: {after}");
    assert_eq!(after["low"], 2, "after_findings: {after}");

    let out = run(&[
        "scan",
        output.to_str().unwrap(),
        "--json",
        scan_protected.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let report = load_json(&scan_protected);
    assert_eq!(report["completeness"]["complete"], true);
    assert!(has_finding(
        &report,
        "NREA-NATIVE-006",
        "win/native-exports-pe.dll"
    ));
    assert!(has_finding(
        &report,
        "NREA-NATIVE-007",
        "linux/native-exports-elf.so"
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
    assert!(verify["files_verified"].as_u64().unwrap() >= 2);

    for (rel, original) in rels.iter().zip(originals.iter()) {
        assert_eq!(
            &fs::read(release.join(rel)).unwrap(),
            original,
            "original exports fixture {rel} must never be modified"
        );
    }
    assert_no_local_paths(&report);
}

#[test]
fn native_exports_corrupt_and_truncated_candidates_mark_scan_incomplete() {
    let tmp = TempDir::new("exports-corrupt");
    let corrupt = exports_fixture_release().join("corrupt");
    let json_out = tmp.path.join("scan-corrupt.json");
    let out = run(&[
        "scan",
        corrupt.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "corrupt native candidates are reported via completeness. stdout: {}\nstderr: {}",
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
            .any(|n| n.contains("native-exports-bad-export.dll")
                && n.contains("export directory could not be mapped")),
        "notes: {notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("native-exports-bad-dynsym.so")
                && n.contains("links to invalid string table section index")),
        "notes: {notes:?}"
    );
    assert!(
        findings(&report)
            .iter()
            .all(|f| !f["rule_id"].as_str().unwrap().starts_with("NREA-NATIVE-")),
        "corrupt exports fixtures must not invent findings: {:?}",
        findings(&report)
    );
    let detail = native_capability_detail(&report);
    assert!(
        detail.contains("Inspected 2 native binary/binaries (1 PE, 1 ELF; 0 could not be inspected) with 0 native metadata finding(s); parser bounds or inconsistent metadata made native results incomplete."),
        "{detail}"
    );

    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    let pe =
        fs::read(exports_fixture_release().join("baseline/win/native-exports-pe.dll")).unwrap();
    fs::write(release.join("truncated.dll"), &pe[..0x220]).unwrap();
    fs::write(release.join("notpe.dll"), b"plain text with .dll suffix").unwrap();
    let json_out = tmp.path.join("scan-truncated.json");
    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], false);
    let notes = strings(&report, "notes");
    assert!(
        notes.iter().any(
            |n| n.contains("truncated.dll") && n.contains("export directory could not be read")
        ),
        "notes: {notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("notpe.dll") && n.contains("could not be inspected")),
        "notes: {notes:?}"
    );
    assert!(
        findings(&report)
            .iter()
            .all(|f| !f["rule_id"].as_str().unwrap().starts_with("NREA-NATIVE-")),
        "truncated/corrupt exports must not invent findings: {:?}",
        findings(&report)
    );
    assert_no_local_paths(&report);
}
