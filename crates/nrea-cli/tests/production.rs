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
            "nrea-prod-{}-{}-{}",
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

fn run_env(args: &[&str], key: &str, value: &str) -> Output {
    Command::new(nrea_bin())
        .args(args)
        .env(key, value)
        .output()
        .expect("run nrea")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn make_release(root: &Path) {
    write_file(
        &root.join("src/main.c"),
        "int level_score(int level){ return level * 100; }\n",
    );
    write_file(&root.join("debug/app.pdb"), "synthetic pdb placeholder");
    write_file(&root.join("assets/level.dat"), "level-bytes");
}

#[test]
fn scan_format_sarif_and_html_match_legacy_flags() {
    let t = TempDir::new("format");
    let rel = t.path.join("release");
    make_release(&rel);
    let sarif = t.path.join("out.sarif");
    let html = t.path.join("out.html");
    let json = t.path.join("out.json");

    let out = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--format",
        "sarif",
        "--output",
        sarif.to_str().unwrap(),
        "--json",
        json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let sarif_doc = load_json(&sarif);
    assert_eq!(sarif_doc["version"], "2.1.0");
    assert!(sarif_doc["runs"].as_array().unwrap()[0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["ruleId"].as_str().unwrap().starts_with("NREA-")));
    let report = load_json(&json);
    assert_eq!(report["schema_version"], "1.0");

    let out = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        html.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let html_text = fs::read_to_string(&html).unwrap();
    assert!(html_text.contains("<html") || html_text.contains("<!DOCTYPE"));
    assert!(html_text.contains("NREA"));

    let missing = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    assert_eq!(missing.status.code(), Some(2), "{}", stderr(&missing));
    assert!(stderr(&missing).contains("--format sarif requires"));
}

#[test]
fn protect_format_sarif_html_and_dry_run_uses_predicted_findings() {
    let t = TempDir::new("protect-format");
    let rel = t.path.join("release");
    make_release(&rel);
    let staged = t.path.join("staged");
    let sarif = t.path.join("protect.sarif");
    let html = t.path.join("protect.html");
    let json = t.path.join("protect.json");

    let out = run(&[
        "--no-config",
        "protect",
        rel.to_str().unwrap(),
        "--output",
        staged.to_str().unwrap(),
        "--dry-run",
        "--json",
        json.to_str().unwrap(),
        "--format",
        "sarif",
        "--format-output",
        sarif.to_str().unwrap(),
    ]);
    assert!(
        matches!(out.status.code(), Some(0) | Some(1)),
        "{}",
        stderr(&out)
    );
    let report = load_json(&json);
    let sarif_doc = load_json(&sarif);
    let remaining = report["after_findings"]["total"].as_u64().unwrap();
    let sarif_results = sarif_doc["runs"][0]["results"].as_array().unwrap().len() as u64;
    assert_eq!(
        sarif_results, remaining,
        "dry-run SARIF must use predicted remaining findings, not the before-scan"
    );

    let out = run(&[
        "--no-config",
        "protect",
        rel.to_str().unwrap(),
        "--output",
        t.path.join("staged-html").to_str().unwrap(),
        "--dry-run",
        "--format",
        "html",
        "--format-output",
        html.to_str().unwrap(),
    ]);
    assert!(
        matches!(out.status.code(), Some(0) | Some(1)),
        "{}",
        stderr(&out)
    );
    let html_text = fs::read_to_string(&html).unwrap();
    assert!(html_text.contains("NREA"));
}

#[test]
fn sbom_is_deterministic_with_source_date_epoch() {
    let t = TempDir::new("sbom");
    let rel = t.path.join("release");
    make_release(&rel);
    let a = t.path.join("a.json");
    let b = t.path.join("b.json");
    let first = run_env(
        &[
            "--no-config",
            "sbom",
            rel.to_str().unwrap(),
            "--output",
            a.to_str().unwrap(),
        ],
        "SOURCE_DATE_EPOCH",
        "1700000000",
    );
    let second = run_env(
        &[
            "--no-config",
            "sbom",
            rel.to_str().unwrap(),
            "--output",
            b.to_str().unwrap(),
        ],
        "SOURCE_DATE_EPOCH",
        "1700000000",
    );
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    assert_eq!(fs::read(&a).unwrap(), fs::read(&b).unwrap());
    let sbom = load_json(&a);
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    assert_eq!(sbom["specVersion"], "1.5");
    assert_eq!(sbom["metadata"]["timestamp"], "2023-11-14T22:13:20Z");
    assert!(!sbom["components"].as_array().unwrap().is_empty());

    let undated = t.path.join("undated.json");
    let out = run(&[
        "--no-config",
        "sbom",
        rel.to_str().unwrap(),
        "--output",
        undated.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let undated_doc = load_json(&undated);
    assert!(undated_doc["metadata"].get("timestamp").is_none());
}

#[test]
fn report_rejects_unsupported_schema_version() {
    let t = TempDir::new("schema");
    let input = t.path.join("scan.json");
    write_file(
        &input,
        r#"{"schema_version":"9.9","tool":{"name":"nrea","version":"test"},"generated_utc":"2026-01-01T00:00:00Z","root_label":"old","profile":"standard","policy_name":"nrea-standard","policy_schema_version":"1.0","files_scanned":0,"directories_scanned":0,"total_bytes":0,"findings":[],"summary":{"critical":0,"high":0,"medium":0,"low":0,"info":0,"total":0},"assets":[],"capabilities":[],"completeness":{"complete":true,"skipped":[],"notes":[]},"limitations":[]}"#,
    );
    let out = run(&[
        "--no-config",
        "report",
        "--input",
        input.to_str().unwrap(),
        "--format",
        "json",
        "--output",
        t.path.join("out.json").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("schema_version"), "{}", stderr(&out));
}

#[test]
fn vm_inspect_rejects_malformed_and_oversized_modules() {
    let t = TempDir::new("vm-bounds");
    let truncated = t.path.join("truncated.nreavm");
    fs::write(&truncated, b"NREAVM1\nshort").unwrap();
    let out = run(&["--no-config", "vm", "inspect", truncated.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("truncated") || stderr(&out).contains("invalid"),
        "{}",
        stderr(&out)
    );

    let junk = t.path.join("junk.nreavm");
    fs::write(&junk, vec![0xFFu8; 256]).unwrap();
    let out = run(&["--no-config", "vm", "run", junk.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    let huge = t.path.join("huge.nreavm");
    let file = fs::File::create(&huge).unwrap();
    file.set_len(64 * 1024 * 1024 + 1).unwrap();
    drop(file);
    let out = run(&["--no-config", "vm", "inspect", huge.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("size limit"), "{}", stderr(&out));
}

#[test]
fn vm_compile_run_round_trip_and_malformed_source() {
    let t = TempDir::new("vm-round");
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/sample-game/logic/license.nrea");
    let key = t.path.join("private.json");
    let public = t.path.join("public.json");
    let module = t.path.join("license.nreavm");
    let keygen = run(&[
        "--no-config",
        "keygen",
        "--out",
        key.to_str().unwrap(),
        "--public-out",
        public.to_str().unwrap(),
    ]);
    assert_eq!(keygen.status.code(), Some(0), "{}", stderr(&keygen));
    let compiled = run(&[
        "--no-config",
        "vm",
        "compile",
        source.to_str().unwrap(),
        "--output",
        module.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(compiled.status.code(), Some(0), "{}", stderr(&compiled));
    let ran = run(&[
        "--no-config",
        "vm",
        "run",
        module.to_str().unwrap(),
        "--func",
        "check_license",
        "--arg",
        "424242",
        "--public-key",
        public.to_str().unwrap(),
    ]);
    assert_eq!(ran.status.code(), Some(0), "{}", stderr(&ran));
    assert_eq!(stdout(&ran).trim(), "1");

    let bad = t.path.join("bad.nrea");
    write_file(&bad, "this is not a valid nrea program {{{");
    let failed = run(&[
        "--no-config",
        "vm",
        "compile",
        bad.to_str().unwrap(),
        "--output",
        t.path.join("bad.nreavm").to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(failed.status.code(), Some(2), "{}", stderr(&failed));
}

#[test]
fn assets_verify_honors_policy_excludes() {
    let t = TempDir::new("assets-policy");
    let rel = t.path.join("release");
    write_file(&rel.join("README.txt"), "public\n");
    write_file(&rel.join("vendor/lib.dat"), "vendored\n");
    let policy = t.path.join("policy.json");
    write_file(
        &policy,
        r#"{"schema_version":"1.0","name":"exclude-vendor","profile":"standard","scan":{"excluded_dirs":[".git","vendor"]}}"#,
    );
    let manifest = run(&[
        "--no-config",
        "assets",
        "manifest",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(manifest.status.code(), Some(0), "{}", stderr(&manifest));
    let verify = run(&[
        "--no-config",
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(verify.status.code(), Some(0), "{}", stderr(&verify));
    let mismatched = run(&["--no-config", "assets", "verify", rel.to_str().unwrap()]);
    assert_eq!(
        mismatched.status.code(),
        Some(1),
        "verify without the build policy must not ignore vendor/: {}",
        stderr(&mismatched)
    );
}

#[test]
fn benchmark_runs_are_bounded() {
    let t = TempDir::new("bench-runs");
    let rel = t.path.join("release");
    make_release(&rel);
    let out = run(&[
        "--no-config",
        "benchmark",
        rel.to_str().unwrap(),
        "--runs",
        "0",
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let out = run(&[
        "--no-config",
        "benchmark",
        rel.to_str().unwrap(),
        "--runs",
        "51",
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

#[test]
fn scan_json_is_deterministic_except_timestamp() {
    let t = TempDir::new("scan-det");
    let rel = t.path.join("release");
    make_release(&rel);
    let a = t.path.join("a.json");
    let b = t.path.join("b.json");
    let first = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--json",
        a.to_str().unwrap(),
    ]);
    let second = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--json",
        b.to_str().unwrap(),
    ]);
    assert_eq!(first.status.code(), second.status.code());
    let mut left = load_json(&a);
    let mut right = load_json(&b);
    left["generated_utc"] = Value::Null;
    right["generated_utc"] = Value::Null;
    assert_eq!(left, right);
}
