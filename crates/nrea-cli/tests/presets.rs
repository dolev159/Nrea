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
            "nrea-presets-{}-{}-{}",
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

fn run(args: &[&str]) -> Output {
    Command::new(nrea_bin())
        .args(args)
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

fn has_str(value: &Value, pointer: &str, needle: &str) -> bool {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map(|items| items.iter().any(|item| item.as_str() == Some(needle)))
        .unwrap_or(false)
}

#[test]
fn init_without_preset_keeps_existing_profile_behavior() {
    let t = TempDir::new("default");
    let dir = t.path.join("default-policy");
    let out = run(&["init", "--dir", dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let path = dir.join("nrea.policy.json");
    let v = load_json(&path);
    assert_eq!(v["schema_version"], "1.0");
    assert_eq!(v["name"], "nrea-standard");
    assert_eq!(v["profile"], "standard");
    assert_eq!(v["verification"]["fail_on"], "high");
    assert_eq!(v["verification"]["require_signature"], false);
    assert_eq!(v["protect"]["write_manifest"], true);
    assert_eq!(v["protect"]["sign_manifest"], false);
    let loaded = Policy::load(&path).unwrap();
    assert_eq!(loaded.profile, Profile::Standard);
    assert!(loaded.scan.ignore_globs.is_empty());

    let hardened_dir = t.path.join("hardened-policy");
    let out = run(&[
        "init",
        "--dir",
        hardened_dir.to_str().unwrap(),
        "--profile",
        "hardened",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let path = hardened_dir.join("nrea.policy.json");
    let v = load_json(&path);
    assert_eq!(v["name"], "nrea-hardened");
    assert_eq!(v["profile"], "hardened");
    assert_eq!(v["protect"]["sign_manifest"], true);
    assert_eq!(v["verification"]["require_signature"], true);
    Policy::load(&path).unwrap();
}

#[test]
fn presets_write_valid_starter_policies_with_documented_defaults() {
    let t = TempDir::new("all");
    let clean = t.path.join("clean-release");
    fs::create_dir_all(&clean).unwrap();

    for preset in ["game", "app", "agent", "strict"] {
        let dir = t.path.join(format!("policy-{preset}"));
        let out = run(&["init", "--dir", dir.to_str().unwrap(), "--preset", preset]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "preset {preset}: {}",
            stderr(&out)
        );
        assert!(stdout(&out).contains(&format!("preset: {preset}")));
        let path = dir.join("nrea.policy.json");
        assert!(path.is_file(), "missing policy for {preset}");
        let v = load_json(&path);
        assert_eq!(v["schema_version"], "1.0");
        assert_eq!(v["name"], format!("nrea-{preset}"));
        let loaded = Policy::load(&path).unwrap_or_else(|e| panic!("{preset}: {e}"));

        // Every generated policy must be accepted by the CLI's own loader too.
        let scan = run(&[
            "scan",
            clean.to_str().unwrap(),
            "--policy",
            path.to_str().unwrap(),
        ]);
        assert_eq!(
            scan.status.code(),
            Some(0),
            "scan with {preset} policy failed: {}",
            stderr(&scan)
        );

        match preset {
            "game" => {
                assert_eq!(v["profile"], "standard");
                assert_eq!(v["verification"]["fail_on"], "high");
                assert_eq!(v["verification"]["require_signature"], false);
                assert_eq!(v["protect"]["sign_manifest"], false);
                assert!(has_str(&v, "/assets/internal_globs", "**/*.pck"));
                assert!(has_str(&v, "/assets/internal_globs", "**/*.utoc"));
                assert!(has_str(&v, "/assets/internal_globs", "**/*.ucas"));
                assert!(has_str(&v, "/scan/ignore_globs", "**/MonoBleedingEdge/**"));
            }
            "app" => {
                assert_eq!(v["profile"], "standard");
                assert_eq!(v["verification"]["fail_on"], "high");
                assert_eq!(v["verification"]["require_signature"], false);
                assert_eq!(v["protect"]["sign_manifest"], false);
                assert!(loaded.scan.ignore_globs.is_empty());
                assert!(!loaded.assets.internal_globs.iter().any(|g| g == "**/*.pck"));
            }
            "agent" => {
                assert_eq!(v["profile"], "standard");
                assert_eq!(v["verification"]["fail_on"], "medium");
                assert_eq!(v["verification"]["require_signature"], false);
                assert_eq!(v["protect"]["sign_manifest"], false);
            }
            "strict" => {
                assert_eq!(v["profile"], "hardened");
                assert_eq!(v["verification"]["fail_on"], "medium");
                assert_eq!(v["verification"]["require_signature"], true);
                assert_eq!(v["protect"]["sign_manifest"], true);
                assert!(has_str(&v, "/protect/remove_prohibited_globs", "**/*.pdb"));
                assert!(has_str(&v, "/protect/remove_prohibited_globs", "**/*.map"));
                assert!(has_str(&v, "/protect/remove_prohibited_globs", "**/src/**"));
            }
            other => panic!("unexpected preset {other}"),
        }
    }
}

#[test]
fn preset_and_profile_conflict_exits_2_without_writing() {
    let t = TempDir::new("conflict");
    let dir = t.path.join("conflict-dir");
    let out = run(&[
        "init",
        "--dir",
        dir.to_str().unwrap(),
        "--preset",
        "game",
        "--profile",
        "standard",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("cannot be combined"));
    assert!(!dir.join("nrea.policy.json").exists());
}

#[test]
fn unknown_preset_exits_2_without_writing() {
    let t = TempDir::new("unknown");
    let dir = t.path.join("unknown-dir");
    let out = run(&["init", "--dir", dir.to_str().unwrap(), "--preset", "nope"]);
    assert_eq!(out.status.code(), Some(2));
    let err = stderr(&out);
    assert!(err.contains("unknown preset 'nope'"), "{err}");
    for name in ["game", "app", "agent", "strict"] {
        assert!(err.contains(name), "error should list '{name}': {err}");
    }
    assert!(!dir.join("nrea.policy.json").exists());
}

#[test]
fn list_presets_prints_all_and_writes_nothing() {
    let t = TempDir::new("list");
    let dir = t.path.join("should-not-exist");
    let out = run(&["init", "--dir", dir.to_str().unwrap(), "--list-presets"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    for preset in ["game", "app", "agent", "strict"] {
        assert!(text.contains(preset), "list missing {preset}: {text}");
    }
    assert!(text.contains("MonoBleedingEdge"));
    assert!(text.contains("hardened"));
    assert!(!dir.exists(), "--list-presets must not create files");
}

#[test]
fn preset_respects_force_overwrite_guard() {
    let t = TempDir::new("force");
    let dir = t.path.join("force-dir");
    let out = run(&["init", "--dir", dir.to_str().unwrap(), "--preset", "app"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(&["init", "--dir", dir.to_str().unwrap(), "--preset", "game"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("--force"));
    let out = run(&[
        "init",
        "--dir",
        dir.to_str().unwrap(),
        "--preset",
        "game",
        "--force",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = load_json(&dir.join("nrea.policy.json"));
    assert_eq!(v["name"], "nrea-game");
}
