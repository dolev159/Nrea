//! Complete expected-inventory verification: missing, modified, unexpected,
//! unsafe paths, Unicode names, and deterministic issue ordering.

use nrea_core::fsutil::WalkOptions;
use nrea_core::METADATA_PREFIX;
use nrea_integrity::{build_manifest, verify_directory, write_manifest};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct Temp(PathBuf);

impl Temp {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "nrea-inventory-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Temp(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn opts() -> WalkOptions {
    WalkOptions {
        compute_hashes: true,
        exclude_dirs: vec![".git".into()],
        ..WalkOptions::default()
    }
}

fn seal(root: &std::path::Path) {
    let manifest = build_manifest(root, METADATA_PREFIX, &opts()).unwrap();
    write_manifest(root, &manifest).unwrap();
}

#[test]
fn verify_detects_missing_modified_and_unexpected_files() {
    let t = Temp::new("delta");
    fs::write(t.0.join("keep.txt"), b"keep\n").unwrap();
    fs::write(t.0.join("gone.txt"), b"gone\n").unwrap();
    fs::write(t.0.join("change.txt"), b"before\n").unwrap();
    seal(&t.0);

    fs::remove_file(t.0.join("gone.txt")).unwrap();
    fs::write(t.0.join("change.txt"), b"after\n").unwrap();
    fs::write(t.0.join("extra.txt"), b"extra\n").unwrap();

    let report = verify_directory(&t.0, METADATA_PREFIX, None, false, &opts()).unwrap();
    assert!(!report.ok);
    assert_eq!(report.files_missing, 1);
    assert_eq!(report.files_modified, 1);
    assert_eq!(report.files_unexpected, 1);
    let kinds: Vec<_> = report.issues.iter().map(|i| i.kind.as_str()).collect();
    assert!(kinds.contains(&"missing"));
    assert!(kinds.contains(&"modified"));
    assert!(kinds.contains(&"unexpected"));
}

#[test]
fn verify_report_issues_are_deterministically_sorted() {
    let t = Temp::new("order");
    fs::write(t.0.join("b.txt"), b"b\n").unwrap();
    fs::write(t.0.join("a.txt"), b"a\n").unwrap();
    seal(&t.0);
    fs::write(t.0.join("z-extra.txt"), b"z\n").unwrap();
    fs::remove_file(t.0.join("a.txt")).unwrap();
    fs::write(t.0.join("b.txt"), b"changed\n").unwrap();

    let first = verify_directory(&t.0, METADATA_PREFIX, None, false, &opts()).unwrap();
    let second = verify_directory(&t.0, METADATA_PREFIX, None, false, &opts()).unwrap();
    let key = |r: &nrea_core::model::VerificationReport| {
        r.issues
            .iter()
            .map(|i| format!("{}:{}:{}", i.kind, i.path, i.detail))
            .collect::<Vec<_>>()
    };
    assert_eq!(key(&first), key(&second));
    let mut sorted = key(&first);
    sorted.sort();
    assert_eq!(key(&first), sorted);
}

#[test]
fn verify_accepts_unicode_artifact_names() {
    let t = Temp::new("unicode");
    fs::write(t.0.join("файл-名.txt"), b"unicode\n").unwrap();
    seal(&t.0);
    let report = verify_directory(&t.0, METADATA_PREFIX, None, false, &opts()).unwrap();
    assert!(report.ok, "{:?}", report.issues);
    assert_eq!(report.files_verified, 1);
}

#[test]
fn verify_rejects_unsupported_manifest_schema_fail_closed() {
    let t = Temp::new("schema");
    fs::write(t.0.join("app.txt"), b"ok\n").unwrap();
    seal(&t.0);
    let path = t.0.join("nrea-manifest.json");
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    value["schema_version"] = serde_json::json!("0.9");
    fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    let report = verify_directory(&t.0, METADATA_PREFIX, None, false, &opts()).unwrap();
    assert!(!report.ok);
    assert!(!report.manifest_ok);
    assert!(report
        .issues
        .iter()
        .any(|i| i.detail.contains("schema_version") && i.detail.contains("1.0")));
}

#[test]
fn verify_rejects_unsafe_manifest_paths() {
    let t = Temp::new("unsafe");
    fs::write(t.0.join("app.txt"), b"ok\n").unwrap();
    seal(&t.0);
    let path = t.0.join("nrea-manifest.json");
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    value["files"][0]["path"] = serde_json::json!("../escape.txt");
    fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
    let report = verify_directory(&t.0, METADATA_PREFIX, None, false, &opts()).unwrap();
    assert!(!report.ok);
    assert!(report
        .issues
        .iter()
        .any(|i| i.kind == "manifest_invalid" && i.detail.contains("unsafe path")));
}

#[test]
fn empty_release_with_manifest_verifies() {
    let t = Temp::new("empty");
    seal(&t.0);
    let report = verify_directory(&t.0, METADATA_PREFIX, None, false, &opts()).unwrap();
    assert!(report.ok, "{:?}", report.issues);
    assert_eq!(report.files_expected, 0);
}
