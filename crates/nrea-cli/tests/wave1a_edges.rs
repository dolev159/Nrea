//! Wave 1A edge cases: empty projects, Unicode paths, resource limits,
//! dry-run modifying ops, color flags, packed archives, and templates.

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
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("nrea-wave1a-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A working Python 3 interpreter. On Windows, `python3` may be the Microsoft
/// Store stub that prints a message and fails, so fall back to `python`.
fn python() -> Command {
    for name in ["python3", "python"] {
        let ok = Command::new(name)
            .args(["-c", "import sys; assert sys.version_info[0] == 3"])
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            return Command::new(name);
        }
    }
    Command::new("python3")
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

#[test]
fn empty_project_scan_is_complete_and_deterministic() {
    let t = TempDir::new("empty");
    let rel = t.path.join("release");
    fs::create_dir_all(&rel).unwrap();
    let a = t.path.join("a.json");
    let b = t.path.join("b.json");
    let out_a = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--profile",
        "audit",
        "--json",
        a.to_str().unwrap(),
    ]);
    let out_b = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--profile",
        "audit",
        "--json",
        b.to_str().unwrap(),
    ]);
    assert_eq!(
        out_a.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert_eq!(out_b.status.code(), Some(0));
    let ja = load_json(&a);
    let jb = load_json(&b);
    assert_eq!(ja["completeness"]["complete"], true);
    assert_eq!(ja["findings"], jb["findings"]);
    assert_eq!(ja["files_scanned"], 0);
}

#[test]
fn unicode_and_duplicate_basenames_are_reported() {
    let t = TempDir::new("unicode");
    let rel = t.path.join("release");
    fs::create_dir_all(rel.join("a")).unwrap();
    fs::create_dir_all(rel.join("b")).unwrap();
    fs::write(rel.join("a").join("файл.txt"), b"one\n").unwrap();
    fs::write(rel.join("b").join("файл.txt"), b"two\n").unwrap();
    fs::write(rel.join("名前.json"), b"{}\n").unwrap();
    let json = t.path.join("scan.json");
    let out = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--profile",
        "audit",
        "--json",
        json.to_str().unwrap(),
    ]);
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = load_json(&json);
    let paths: Vec<String> = report["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["path"].as_str().unwrap().to_string())
        .collect();
    assert!(paths.iter().any(|p| p.contains("файл.txt")), "{paths:?}");
    assert!(paths.iter().any(|p| p.contains("名前.json")), "{paths:?}");
}

#[test]
fn packed_apk_marks_scan_incomplete() {
    let t = TempDir::new("apk");
    let rel = t.path.join("release");
    fs::create_dir_all(&rel).unwrap();
    fs::write(rel.join("app.apk"), b"PK\x03\x04not-a-real-apk").unwrap();
    let json = t.path.join("scan.json");
    let out = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--profile",
        "audit",
        "--json",
        json.to_str().unwrap(),
        "--fail-on-incomplete",
    ]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = load_json(&json);
    assert_eq!(report["completeness"]["complete"], false);
    let skipped = report["completeness"]["skipped"].as_array().unwrap();
    assert!(skipped.iter().any(|s| s["path"] == "app.apk"));
}

#[test]
fn many_entry_jar_is_rejected_before_full_inspection() {
    let t = TempDir::new("jar-many");
    let rel = t.path.join("release");
    fs::create_dir_all(&rel).unwrap();
    let jar = rel.join("many.jar");
    let status = python()
        .args([
            "-c",
            &format!(
                "import zipfile; z=zipfile.ZipFile(r'{}','w');
[z.writestr(f'f{{i}}.txt','x') for i in range(10001)]; z.close()",
                jar.display()
            ),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let json = t.path.join("scan.json");
    let _ = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--profile",
        "audit",
        "--json",
        json.to_str().unwrap(),
    ]);
    let report = load_json(&json);
    assert_eq!(report["completeness"]["complete"], false);
}

#[test]
fn policy_archive_byte_limit_marks_jar_uninspected() {
    let t = TempDir::new("jar-limit");
    let rel = t.path.join("release");
    fs::create_dir_all(&rel).unwrap();
    let jar = rel.join("tiny.jar");
    let status = python()
        .args([
            "-c",
            &format!(
                "import zipfile; z=zipfile.ZipFile(r'{}','w'); z.writestr('a.txt','hello'); z.close()",
                jar.display()
            ),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let policy = t.path.join("policy.json");
    fs::write(
        &policy,
        r#"{
          "schema_version": "1.0",
          "name": "archive-limit",
          "profile": "audit",
          "limits": { "max_archive_bytes": 16 }
        }"#,
    )
    .unwrap();
    let json = t.path.join("scan.json");
    let _ = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--json",
        json.to_str().unwrap(),
    ]);
    let report = load_json(&json);
    assert_eq!(report["completeness"]["complete"], false);
}

#[test]
fn init_and_keygen_dry_run_write_nothing() {
    let t = TempDir::new("dry");
    let init_dir = t.path.join("init");
    let out = run(&[
        "--no-config",
        "init",
        "--dir",
        init_dir.to_str().unwrap(),
        "--generate-keys",
        "--dry-run",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!init_dir.join("nrea.policy.json").exists());
    let key = t.path.join("k.json");
    let out = run(&[
        "--no-config",
        "keygen",
        "--out",
        key.to_str().unwrap(),
        "--dry-run",
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!key.exists());
}

#[test]
fn color_never_and_help_are_stable() {
    let help = run(&["--color", "never", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("scan"));
    assert!(text.contains("--color"));
    assert!(!text.contains('\u{1b}'));
    let doctor = run(&["--color", "never", "doctor"]);
    assert_eq!(doctor.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&doctor.stdout).contains('\u{1b}'));
    let always = run(&[
        "--color",
        "always",
        "scan",
        "/nrea-missing-release-dir-for-color-test",
    ]);
    assert_eq!(always.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&always.stderr).contains('\u{1b}'),
        "{}",
        String::from_utf8_lossy(&always.stderr)
    );
}

#[test]
fn templates_are_valid_cli_configs() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../templates");
    let names = [
        "indie-games.nrea.config.json",
        "web-apps.nrea.config.json",
        "desktop-apps.nrea.config.json",
        "android-apps.nrea.config.json",
        "oss-release.nrea.config.json",
        "ci-cd.nrea.config.json",
    ];
    for name in names {
        let path = root.join(name);
        let value: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(value["schema_version"], "1.0", "{name}");
        let t = TempDir::new(name);
        let rel = t.path.join("release");
        fs::create_dir_all(&rel).unwrap();
        fs::write(rel.join("app.dat"), b"ok\n").unwrap();
        let json = t.path.join("scan.json");
        let out = run(&[
            "--config",
            path.to_str().unwrap(),
            "scan",
            rel.to_str().unwrap(),
            "--json",
            json.to_str().unwrap(),
        ]);
        assert!(
            out.status.code() == Some(0) || out.status.code() == Some(1),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[cfg(unix)]
#[test]
fn readonly_release_tree_can_still_be_scanned() {
    use std::os::unix::fs::PermissionsExt;
    let t = TempDir::new("ro");
    let rel = t.path.join("release");
    fs::create_dir_all(&rel).unwrap();
    fs::write(rel.join("app.dat"), b"ok\n").unwrap();
    let mut perms = fs::metadata(&rel).unwrap().permissions();
    perms.set_mode(0o555);
    fs::set_permissions(&rel, perms).unwrap();
    let json = t.path.join("scan.json");
    let out = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--profile",
        "audit",
        "--json",
        json.to_str().unwrap(),
    ]);
    let mut restore = fs::metadata(&rel).unwrap().permissions();
    restore.set_mode(0o755);
    fs::set_permissions(&rel, restore).unwrap();
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(load_json(&json)["files_scanned"], 1);
}

#[test]
fn long_relative_path_is_scanned() {
    let t = TempDir::new("long");
    let mut dir = t.path.join("release");
    for i in 0..12 {
        dir = dir.join(format!("segment-{i:02}-abcdefgh"));
    }
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("leaf.txt"), b"ok\n").unwrap();
    let json = t.path.join("scan.json");
    let out = run(&[
        "--no-config",
        "scan",
        t.path.join("release").to_str().unwrap(),
        "--profile",
        "audit",
        "--json",
        json.to_str().unwrap(),
    ]);
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(load_json(&json)["files_scanned"].as_u64().unwrap() >= 1);
}
