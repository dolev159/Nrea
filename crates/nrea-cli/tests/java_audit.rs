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
            "nrea-java-it-{}-{}-{}",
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
        .join("java-demo")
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

#[test]
fn java_fixture_scan_reports_jar_and_loose_exposures() {
    let tmp = TempDir::new("scan");
    let release = fixture_release();
    assert!(
        release.join("app.jar").is_file(),
        "committed fixture release/app.jar is missing: {}",
        release.display()
    );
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
        "high findings should fail the standard gate"
    );
    let report = load_json(&json_out);

    // Loose release-tree exposures.
    assert!(has_finding(
        &report,
        "NREA-SRC-001",
        "src/demo/PricingEngine.java"
    ));
    assert!(has_finding(
        &report,
        "NREA-CFG-001",
        "config/dev.properties"
    ));
    assert!(has_finding(&report, "NREA-DOC-001", "docs/design-notes.md"));

    // Archive-internal exposures.
    assert!(has_finding(
        &report,
        "NREA-JAR-001",
        "app.jar!source/demo/PricingEngine.java"
    ));
    assert!(has_finding(&report, "NREA-JAR-002", "app.jar"));
    assert!(has_finding(
        &report,
        "NREA-JAR-003",
        "app.jar!config/application-dev.properties"
    ));
    assert!(has_finding(
        &report,
        "NREA-JAR-004",
        "app.jar!docs/design-notes.md"
    ));

    let jar_debug = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-JAR-002")
        .unwrap();
    assert_eq!(jar_debug["severity"], "medium");
    assert_eq!(jar_debug["category"], "debug-symbol-exposure");
    let evidence = jar_debug["evidence"].as_str().unwrap();
    assert!(evidence.contains("3 of 3 .class entries"), "{evidence}");
    assert!(evidence.contains("SourceFile"), "{evidence}");
    assert!(evidence.contains("LineNumberTable"), "{evidence}");
    assert!(evidence.contains("LocalVariableTable"), "{evidence}");

    // The binary JAR itself must not be misclassified as a shipped source file,
    // and finding paths must stay relative/sanitized.
    for f in findings(&report) {
        let path = f["path"].as_str().unwrap();
        assert!(
            !(f["rule_id"] == "NREA-SRC-001" && path == "app.jar"),
            "JAR must not be flagged as NREA-SRC-001"
        );
        assert!(!path.starts_with('/'), "absolute finding path: {path}");
        assert!(!path.contains('\\'), "backslash finding path: {path}");
        assert!(!path.contains("Users/"), "personal-looking path: {path}");
    }

    // Asset inventory still includes the JAR.
    let assets = report["assets"].as_array().unwrap();
    let jar_asset = assets
        .iter()
        .find(|a| a["path"] == "app.jar")
        .expect("app.jar missing from asset inventory");
    assert!(jar_asset["size"].as_u64().unwrap() > 0);
    assert_eq!(
        jar_asset["sha256"].as_str().unwrap().len(),
        64,
        "JAR sha256 should be present"
    );

    // Capability is reported honestly.
    let caps = report["capabilities"].as_array().unwrap();
    let jar_cap = caps
        .iter()
        .find(|c| c["id"] == "jar-auditing")
        .expect("jar-auditing capability missing");
    assert_eq!(jar_cap["status"], "supported");
    let detail = jar_cap["detail"].as_str().unwrap();
    assert!(detail.contains("Audited 1 Java archive(s)"), "{detail}");
    assert!(detail.contains("3 class files"), "{detail}");

    assert_eq!(report["completeness"]["complete"], true);
}

#[test]
fn java_fixture_protect_removes_loose_exposures_but_reports_jar_findings_honestly() {
    let tmp = TempDir::new("protect");
    let release = fixture_release();
    let original_jar = fs::read(release.join("app.jar")).unwrap();
    let output = tmp.path.join("protected");
    let protect_json = tmp.path.join("protect.json");
    let scan_protected = tmp.path.join("scan-protected.json");
    let verify_json = tmp.path.join("verify.json");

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
        "staged output still has high JAR findings, so the policy gate should stay red"
    );
    let protect = load_json(&protect_json);

    // Loose exposures removed; runtime JAR copied byte-for-byte.
    assert!(!output.join("src/demo/PricingEngine.java").exists());
    assert!(!output.join("config/dev.properties").exists());
    assert!(!output.join("docs/design-notes.md").exists());
    assert_eq_bytes(&fs::read(output.join("app.jar")).unwrap(), &original_jar);
    assert!(output.join("nrea-manifest.json").is_file());
    assert!(output.join("nrea-actions.json").is_file());

    let actions = protect["actions"].as_array().unwrap();
    for removed in [
        "src/demo/PricingEngine.java",
        "config/dev.properties",
        "docs/design-notes.md",
    ] {
        assert!(
            actions
                .iter()
                .any(|a| a["kind"] == "remove" && a["path"] == removed && a["status"] == "applied"),
            "expected applied remove action for {removed}"
        );
    }

    let after = &protect["after_findings"];
    assert_eq!(after["total"], 4, "after_findings: {after}");
    assert_eq!(after["high"], 2, "after_findings: {after}");
    assert_eq!(after["medium"], 2, "after_findings: {after}");
    assert_eq!(after["low"], 0, "after_findings: {after}");

    // Protected output scan: only archive-internal findings remain, honestly.
    let out = run(&[
        "scan",
        output.to_str().unwrap(),
        "--json",
        scan_protected.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = load_json(&scan_protected);
    for f in findings(&report) {
        let rule = f["rule_id"].as_str().unwrap();
        assert!(
            rule.starts_with("NREA-JAR-"),
            "unexpected finding after protect: {rule} at {}",
            f["path"]
        );
    }
    assert!(has_finding(
        &report,
        "NREA-JAR-001",
        "app.jar!source/demo/PricingEngine.java"
    ));
    assert!(has_finding(&report, "NREA-JAR-002", "app.jar"));
    assert!(!has_finding(
        &report,
        "NREA-SRC-001",
        "src/demo/PricingEngine.java"
    ));
    assert!(!has_finding(
        &report,
        "NREA-CFG-001",
        "config/dev.properties"
    ));
    assert!(!has_finding(
        &report,
        "NREA-DOC-001",
        "docs/design-notes.md"
    ));

    // Integrity manifest verifies.
    let out = run(&[
        "verify",
        output.to_str().unwrap(),
        "--json",
        verify_json.to_str().unwrap(),
    ]);
    assert_eq_code(&out, 0);
    let verify = load_json(&verify_json);
    assert_eq!(verify["ok"], true);
    assert!(verify["files_verified"].as_u64().unwrap() >= 1);

    // Original fixture is never modified.
    assert_eq!(
        fs::read(release.join("app.jar")).unwrap(),
        original_jar,
        "protect must not modify the original fixture JAR"
    );
}

fn assert_eq_code(out: &Output, expected: i32) {
    assert_eq!(
        out.status.code(),
        Some(expected),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_eq_bytes(actual: &[u8], expected: &[u8]) {
    assert_eq!(actual.len(), expected.len(), "byte length mismatch");
    assert_eq!(actual, expected, "byte content mismatch");
}

#[cfg(target_os = "linux")]
#[test]
fn java_verifies_rust_signed_release() {
    let compiler = Command::new("javac").arg("-version").output();
    let available = compiler.as_ref().is_ok_and(|output| {
        String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .nth(1)
            .and_then(|version| version.split('.').next())
            .and_then(|major| major.parse::<u32>().ok())
            .is_some_and(|major| major >= 17)
    });
    if !available {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "Linux Actions requires javac for Java verifier coverage"
        );
        eprintln!("No compatible javac; Java interoperability not measured");
        return;
    }
    let temp = TempDir::new("sdk");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/java");
    let build = Command::new("javac")
        .current_dir(&source)
        .args(["-proc:none", "-encoding", "UTF-8", "-d"])
        .arg(&temp.path)
        .args(["NreaManifestVerifier.java", "NreaVerifierSelfTest.java"])
        .output()
        .expect("compile Java SDK and self-test");
    assert_eq_code(&build, 0);
    let check = Command::new("java")
        .current_dir(source)
        .args(["-Dnrea.verifier.source=NreaManifestVerifier.java", "-cp"])
        .arg(&temp.path)
        .arg("NreaVerifierSelfTest")
        .arg(nrea_bin())
        .output()
        .expect("run Java verifier against Rust CLI");
    assert_eq_code(&check, 0);
    let stdout = String::from_utf8_lossy(&check.stdout);
    assert!(stdout.contains("PASS: mandatory signature requires a trusted publisher"));
    assert!(stdout.contains("SUMMARY:") && stdout.contains("0 failed"));
}
