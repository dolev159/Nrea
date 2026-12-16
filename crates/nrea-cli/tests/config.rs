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
            "nrea-config-{}-{}-{}",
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

fn run_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(nrea_bin())
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run nrea")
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

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn make_release(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("app.ts"),
        "export function price(x:number){return x*2;}\n",
    )
    .unwrap();
}

fn write_policy(path: &Path, name: &str) {
    let mut p = Policy::for_profile(Profile::Standard);
    p.name = name.to_string();
    fs::write(path, format!("{}\n", p.to_pretty_json())).unwrap();
}

#[test]
fn config_profile_fail_on_and_cli_precedence() {
    let t = TempDir::new("profile");
    let rel = t.path.join("release");
    make_release(&rel);
    let cfg = t.path.join("nrea.config.json");
    fs::write(
        &cfg,
        r#"{"schema_version":"1.0","profile":"audit","fail_on":"critical"}"#,
    )
    .unwrap();

    let report = t.path.join("scan-config.json");
    let out = run_in(
        &t.path,
        &[
            "scan",
            rel.to_str().unwrap(),
            "--json",
            report.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = load_json(&report);
    assert_eq!(v["profile"], "audit");
    assert_eq!(v["policy_name"], "nrea-audit");

    // Explicit CLI flags override config values.
    let report2 = t.path.join("scan-cli.json");
    let out = run_in(
        &t.path,
        &[
            "scan",
            rel.to_str().unwrap(),
            "--profile",
            "hardened",
            "--fail-on",
            "high",
            "--json",
            report2.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let v2 = load_json(&report2);
    assert_eq!(v2["profile"], "hardened");
    assert_eq!(v2["policy_name"], "nrea-hardened");

    // Explicit --config before the subcommand works too.
    let cfg_explicit = t.path.join("explicit.json");
    fs::write(
        &cfg_explicit,
        r#"{"schema_version":"1.0","profile":"standard","fail_on":"critical"}"#,
    )
    .unwrap();
    let report3 = t.path.join("scan-explicit.json");
    let out = run(&[
        "--config",
        cfg_explicit.to_str().unwrap(),
        "scan",
        rel.to_str().unwrap(),
        "--json",
        report3.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(load_json(&report3)["profile"], "standard");
}

#[test]
fn config_policy_path_is_relative_to_config_directory_and_overridable() {
    let t = TempDir::new("policy");
    let rel = t.path.join("release");
    make_release(&rel);
    let cfg_dir = t.path.join("configs");
    fs::create_dir_all(&cfg_dir).unwrap();
    let cfg = cfg_dir.join("nrea.config.json");
    fs::write(
        &cfg,
        r#"{"schema_version":"1.0","profile":"audit","policy":"custom-policy.json","fail_on":"critical"}"#,
    )
    .unwrap();
    write_policy(&cfg_dir.join("custom-policy.json"), "nrea-config-policy");

    let report = t.path.join("scan-policy.json");
    let out = run_in(
        &t.path,
        &[
            "scan",
            rel.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
            "--json",
            report.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v = load_json(&report);
    assert_eq!(v["policy_name"], "nrea-config-policy");
    assert_eq!(v["profile"], "standard");

    // Explicit --policy overrides the config policy file.
    let other = t.path.join("other-policy.json");
    write_policy(&other, "nrea-other-policy");
    let report2 = t.path.join("scan-other.json");
    let out = run_in(
        &t.path,
        &[
            "scan",
            rel.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
            "--policy",
            other.to_str().unwrap(),
            "--json",
            report2.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(load_json(&report2)["policy_name"], "nrea-other-policy");

    // A missing config policy path fails closed for verify too (shared resolver).
    let bad_cfg = t.path.join("bad-policy-config.json");
    fs::write(
        &bad_cfg,
        r#"{"schema_version":"1.0","policy":"does-not-exist.json"}"#,
    )
    .unwrap();
    let out = run_in(
        &t.path,
        &[
            "verify",
            rel.to_str().unwrap(),
            "--config",
            bad_cfg.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("read policy"), "{}", stderr(&out));
}

#[test]
fn config_profile_applies_to_plan_with_cli_override() {
    let t = TempDir::new("plan");
    let rel = t.path.join("release");
    make_release(&rel);
    let scan = t.path.join("scan.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--fail-on",
        "critical",
        "--json",
        scan.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let cfg = t.path.join("nrea.config.json");
    fs::write(&cfg, r#"{"schema_version":"1.0","profile":"hardened"}"#).unwrap();
    let plan = t.path.join("plan.json");
    let out = run_in(
        &t.path,
        &[
            "plan",
            scan.to_str().unwrap(),
            "--json",
            plan.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(load_json(&plan)["policy"]["profile"], "hardened");

    let plan2 = t.path.join("plan-cli.json");
    let out = run_in(
        &t.path,
        &[
            "plan",
            scan.to_str().unwrap(),
            "--policy",
            "audit",
            "--json",
            plan2.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(load_json(&plan2)["policy"]["profile"], "audit");
}

#[test]
fn no_config_flag_ignores_auto_discovery_and_conflicts_with_explicit_config() {
    let t = TempDir::new("no-config");
    let rel = t.path.join("release");
    make_release(&rel);
    let cfg = t.path.join("nrea.config.json");
    fs::write(
        &cfg,
        r#"{"schema_version":"1.0","profile":"audit","fail_on":"critical"}"#,
    )
    .unwrap();

    // Auto-discovery would make this scan pass (critical gate, audit profile).
    let out = run_in(&t.path, &["scan", rel.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // --no-config restores built-in defaults (standard profile, high gate -> exit 1).
    let report = t.path.join("no-config-scan.json");
    let out = run_in(
        &t.path,
        &[
            "--no-config",
            "scan",
            rel.to_str().unwrap(),
            "--json",
            report.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let v = load_json(&report);
    assert_eq!(v["profile"], "standard");
    assert_eq!(v["policy_name"], "nrea-standard");

    // Explicit --config and --no-config conflict as a usage error (same-level and split placement).
    let out = run_in(
        &t.path,
        &[
            "--no-config",
            "--config",
            cfg.to_str().unwrap(),
            "scan",
            rel.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    for args in [
        vec![
            "--config",
            cfg.to_str().unwrap(),
            "scan",
            rel.to_str().unwrap(),
            "--no-config",
        ],
        vec![
            "--no-config",
            "scan",
            rel.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
        ],
        vec![
            "--config",
            cfg.to_str().unwrap(),
            "ai",
            "scan",
            rel.to_str().unwrap(),
            "--no-config",
        ],
    ] {
        let out = run_in(&t.path, &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args {args:?}: {}",
            stderr(&out)
        );
        assert!(stderr(&out).contains("--no-config"), "{}", stderr(&out));
    }
}

#[test]
fn config_profile_does_not_change_policy_file_only_commands() {
    let t = TempDir::new("policy-only");
    let rel = t.path.join("release");
    fs::create_dir_all(&rel).unwrap();
    fs::write(rel.join("data.txt"), "plain data\n").unwrap();
    let protected = t.path.join("protected");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        protected.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let cfg = t.path.join("nrea.config.json");
    fs::write(&cfg, r#"{"schema_version":"1.0","profile":"hardened"}"#).unwrap();
    let out = run_in(&t.path, &["verify", protected.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // A config policy file still applies to verify.
    let hardened = t.path.join("hardened.policy.json");
    fs::write(
        &hardened,
        format!(
            "{}\n",
            Policy::for_profile(Profile::Hardened).to_pretty_json()
        ),
    )
    .unwrap();
    fs::write(
        &cfg,
        r#"{"schema_version":"1.0","policy":"hardened.policy.json"}"#,
    )
    .unwrap();
    let out = run_in(&t.path, &["verify", protected.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
}

#[test]
fn invalid_or_oversized_config_fails_closed() {
    let t = TempDir::new("invalid");
    let rel = t.path.join("release");
    make_release(&rel);
    let cfg = t.path.join("bad.config.json");
    for body in [
        r#"{"schema_version":"2.0"}"#,
        r#"{"schema_version":"1.0","unknown":1}"#,
        r#"{"schema_version":"1.0","profile":"nope"}"#,
        r#"{"schema_version":"1.0","profile":"custom"}"#,
        r#"{"schema_version":"1.0","fail_on":"severe"}"#,
        r#"{"schema_version":"1.0","policy":""}"#,
        r#"{"schema_version":"1.0","profile":null}"#,
        r#"{"schema_version":"1.0","profile":" Hardened "}"#,
        r#"{"schema_version":"1.0","fail_on":"HIGH"}"#,
        r#"not json"#,
    ] {
        fs::write(&cfg, body).unwrap();
        let out = run_in(
            &t.path,
            &[
                "scan",
                rel.to_str().unwrap(),
                "--config",
                cfg.to_str().unwrap(),
            ],
        );
        assert_eq!(out.status.code(), Some(2), "body {body}: {}", stderr(&out));
    }

    fs::write(&cfg, vec![b' '; 64 * 1024 + 1]).unwrap();
    let out = run_in(
        &t.path,
        &[
            "scan",
            rel.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("exceeds size limit"),
        "{}",
        stderr(&out)
    );

    let out = run_in(
        &t.path,
        &[
            "scan",
            rel.to_str().unwrap(),
            "--config",
            t.path.join("missing.json").to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("read config"), "{}", stderr(&out));

    // Invalid auto-discovered config also fails closed for config-using commands.
    fs::write(t.path.join("nrea.config.json"), r#"{"schema_version":"9"}"#).unwrap();
    let out = run_in(&t.path, &["scan", rel.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("schema_version"), "{}", stderr(&out));

    // Commands that do not use config remain usable with an invalid local config file.
    let out = run_in(&t.path, &["completions", "bash"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(!out.stdout.is_empty());
    let init_dir = t.path.join("init-out");
    let out = run_in(&t.path, &["init", "--dir", init_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(init_dir.join("nrea.policy.json").is_file());

    // An explicit --config path is validated for every command (even non-config ones).
    let missing = t.path.join("missing.json");
    let out = run_in(
        &t.path,
        &[
            "--config",
            missing.to_str().unwrap(),
            "init",
            "--dir",
            t.path.join("never-created").to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("read config"), "{}", stderr(&out));
    let out = run_in(
        &t.path,
        &["--config", missing.to_str().unwrap(), "completions", "bash"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("read config"), "{}", stderr(&out));
}
#[test]
fn policy_with_unknown_field_fails_closed() {
    let t = TempDir::new("unknown-policy");
    let rel = t.path.join("release");
    make_release(&rel);
    let policy = t.path.join("bad-policy.json");
    let p = Policy::for_profile(Profile::Standard);
    let mut v = serde_json::to_value(&p).unwrap();
    v["scan"]["typo_field"] = serde_json::json!(true);
    fs::write(&policy, serde_json::to_string(&v).unwrap()).unwrap();
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("unknown field"), "{}", stderr(&out));
}
#[test]
fn policy_with_invalid_utf8_fails_closed() {
    let t = TempDir::new("invalid-utf8-policy");
    let rel = t.path.join("release");
    make_release(&rel);
    let policy = t.path.join("bad-utf8-policy.json");
    fs::write(
        &policy,
        b"{\"schema_version\":\"1.0\",\"name\":\"\xff\",\"profile\":\"standard\"}",
    )
    .unwrap();
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("not valid UTF-8"), "{}", stderr(&out));
}
#[test]
fn minimal_policy_uses_declared_profile_defaults() {
    let t = TempDir::new("minimal-profile");
    let rel = t.path.join("release");
    fs::create_dir_all(rel.join("docs")).unwrap();
    fs::write(rel.join("docs/dev-notes.md"), "# internal notes\n").unwrap();
    let standard = t.path.join("standard.json");
    fs::write(
        &standard,
        r#"{"schema_version":"1.0","name":"minimal-standard","profile":"standard"}"#,
    )
    .unwrap();
    let hardened = t.path.join("hardened.json");
    fs::write(
        &hardened,
        r#"{"schema_version":"1.0","name":"minimal-hardened","profile":"hardened"}"#,
    )
    .unwrap();
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        standard.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        hardened.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("at or above 'medium'"),
        "{}",
        stderr(&out)
    );
}
#[test]
fn partial_hardened_policy_keeps_signature_requirement() {
    let t = TempDir::new("partial-hardened");
    let rel = t.path.join("release");
    make_release(&rel);
    let protected = t.path.join("protected");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        protected.to_str().unwrap(),
        "--profile",
        "standard",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let policy = t.path.join("partial-hard.json");
    fs::write(
        &policy,
        r#"{"schema_version":"1.0","name":"partial-h","profile":"hardened","verification":{"fail_on":"high"}}"#,
    )
    .unwrap();
    let out = run(&[
        "verify",
        protected.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("requires a signed manifest"),
        "{}",
        stderr(&out)
    );
}
#[test]
fn symlink_config_and_policy_are_rejected_when_supported() {
    let t = TempDir::new("symlink-config");
    let rel = t.path.join("release");
    make_release(&rel);
    let real_config = t.path.join("real-config.json");
    fs::write(
        &real_config,
        r#"{"schema_version":"1.0","profile":"audit"}"#,
    )
    .unwrap();
    let link_config = t.path.join("nrea.config.json");
    #[cfg(unix)]
    let config_link_created = std::os::unix::fs::symlink(&real_config, &link_config).is_ok();
    #[cfg(windows)]
    let config_link_created =
        std::os::windows::fs::symlink_file(&real_config, &link_config).is_ok();
    if config_link_created {
        let out = run_in(&t.path, &["scan", rel.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("symlink or reparse point"),
            "{}",
            stderr(&out)
        );
        fs::remove_file(&link_config).unwrap();
    }

    let real_policy = t.path.join("real-policy.json");
    fs::write(
        &real_policy,
        Policy::for_profile(Profile::Standard).to_pretty_json(),
    )
    .unwrap();
    let link_policy = t.path.join("link-policy.json");
    #[cfg(unix)]
    let policy_link_created = std::os::unix::fs::symlink(&real_policy, &link_policy).is_ok();
    #[cfg(windows)]
    let policy_link_created =
        std::os::windows::fs::symlink_file(&real_policy, &link_policy).is_ok();
    if policy_link_created {
        let out = run(&[
            "scan",
            rel.to_str().unwrap(),
            "--policy",
            link_policy.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("symlink or reparse point"),
            "{}",
            stderr(&out)
        );
    }

    let real_dir = t.path.join("real-cfg-dir");
    fs::create_dir_all(&real_dir).unwrap();
    fs::write(
        real_dir.join("policy.json"),
        Policy::for_profile(Profile::Standard).to_pretty_json(),
    )
    .unwrap();
    fs::write(
        real_dir.join("cfg.json"),
        r#"{"schema_version":"1.0","profile":"audit"}"#,
    )
    .unwrap();
    let dir_link = t.path.join("linked-cfg-dir");
    #[cfg(unix)]
    let dir_link_created = std::os::unix::fs::symlink(&real_dir, &dir_link).is_ok();
    #[cfg(windows)]
    let dir_link_created = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            dir_link.to_str().unwrap(),
            real_dir.to_str().unwrap(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if dir_link_created {
        let out = run(&[
            "scan",
            rel.to_str().unwrap(),
            "--policy",
            dir_link.join("policy.json").to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("symlink or reparse point"),
            "{}",
            stderr(&out)
        );
        let out = run(&[
            "--config",
            dir_link.join("cfg.json").to_str().unwrap(),
            "scan",
            rel.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("symlink or reparse point"),
            "{}",
            stderr(&out)
        );
        let _ = fs::remove_dir(&dir_link);
    }
}
#[test]
fn duplicate_json_keys_fail_closed_for_policy_and_config() {
    let t = TempDir::new("dup-keys");
    let rel = t.path.join("release");
    make_release(&rel);
    let policy = t.path.join("dup-policy.json");
    fs::write(
        &policy,
        r#"{"schema_version":"1.0","name":"dup","profile":"standard","verification":{"fail_on":"high","fail_on":"medium"}}"#,
    )
    .unwrap();
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate JSON object key"),
        "{}",
        stderr(&out)
    );
    fs::write(
        t.path.join("nrea.config.json"),
        r#"{"schema_version":"1.0","profile":"standard","profile":"audit"}"#,
    )
    .unwrap();
    let out = run_in(&t.path, &["scan", rel.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate JSON object key"),
        "{}",
        stderr(&out)
    );
}
