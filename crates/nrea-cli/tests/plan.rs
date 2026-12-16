use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn nrea_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nrea"))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(".."))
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
            "nrea-plan-it-{}-{}-{}",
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

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    fn walk(dir: &Path, root: &Path, map: &mut BTreeMap<String, String>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let meta = fs::symlink_metadata(&p).unwrap();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if meta.is_dir() {
                walk(&p, root, map);
            } else {
                let bytes = fs::read(&p).unwrap();
                map.insert(
                    rel,
                    format!(
                        "{}:{}",
                        bytes.len(),
                        nrea_core::fsutil::sha256_bytes(&bytes)
                    ),
                );
            }
        }
    }
    walk(root, root, &mut map);
    map
}

fn schema_required_keys() -> Vec<String> {
    let schema_path = repo_root().join("schemas").join("plan.schema.json");
    let schema = load_json(&schema_path);
    schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

fn assert_plan_shape(plan: &Value) {
    for key in schema_required_keys() {
        assert!(plan.get(&key).is_some(), "plan missing required key {key}");
    }
    assert_eq!(plan["schema_version"], "1.0");
    let id = plan["plan_id"].as_str().unwrap();
    assert_eq!(id.len(), 64, "plan_id must be full SHA-256 hex");
    assert!(id
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert_eq!(plan["planner"]["name"], "nrea-plan");
    assert!(plan["actions"].is_array());
    assert!(plan["capabilities"].is_array());
    assert!(plan["limitations"].is_array());
    assert!(plan["next_commands"].is_array());
    let summary = &plan["summary"];
    assert!(summary["findings_total"].as_u64().is_some());
    assert_eq!(
        summary["findings_by_severity"]["total"].as_u64().unwrap(),
        summary["findings_total"].as_u64().unwrap()
    );
    assert_eq!(
        summary["actions_total"].as_u64().unwrap() as usize,
        plan["actions"].as_array().unwrap().len()
    );
    let allowed = [
        "remove",
        "archive",
        "strip-debug",
        "harden",
        "build-config",
        "server-isolation",
        "verify",
        "benchmark",
        "manual-review",
    ];
    for a in plan["actions"].as_array().unwrap() {
        let cat = a["category"].as_str().unwrap();
        assert!(allowed.contains(&cat), "unexpected category {cat}");
        let pri = a["priority"].as_str().unwrap();
        assert!(["P0", "P1", "P2", "P3"].contains(&pri));
        assert!(a["reversible"].is_boolean());
        assert!(a["automated_by_nrea"].is_boolean());
        assert!(a["targets"].is_array());
        assert!(a["rule_ids"].is_array());
        let aid = a["id"].as_str().unwrap();
        assert!(aid.starts_with("ACT-"), "unexpected action id {aid}");
    }
}

fn assert_no_absolute_paths(text: &str, forbidden: &[String]) {
    for f in forbidden {
        if !f.is_empty() {
            assert!(!text.contains(f), "output leaked absolute path '{f}'");
        }
    }
    assert!(
        !text.contains("C:\\\\Users"),
        "output leaked Windows user path"
    );
    assert!(
        !text.contains("C:/Users"),
        "output leaked Windows user path"
    );
    assert!(!text.contains("/home/"), "output leaked POSIX home path");
    assert!(!text.contains("/Users/"), "output leaked macOS user path");
}

fn plan_report_deterministic(
    t: &TempDir,
    root: &Path,
    name: &str,
    report_json: &str,
    policy: &str,
) -> (Value, String) {
    let scan = t.path.join(format!("{name}-scan.json"));
    write_file(&scan, report_json);
    let out_a = t.path.join(format!("{name}-plan-a.json"));
    let out_b = t.path.join(format!("{name}-plan-b.json"));
    let md = t.path.join(format!("{name}-plan.md"));
    let out = run(&[
        "plan",
        scan.to_str().unwrap(),
        "--policy",
        policy,
        "--platform",
        "auto",
        "--json",
        out_a.to_str().unwrap(),
        "--markdown",
        md.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "plan failed for {name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out_b_run = run(&[
        "plan",
        scan.to_str().unwrap(),
        "--policy",
        policy,
        "--platform",
        "auto",
        "--json",
        out_b.to_str().unwrap(),
    ]);
    assert_eq!(out_b_run.status.code(), Some(0));
    let bytes_a = fs::read(&out_a).unwrap();
    let bytes_b = fs::read(&out_b).unwrap();
    assert_eq!(bytes_a, bytes_b, "plan output must be byte-identical");
    let plan = load_json(&out_a);
    assert_plan_shape(&plan);
    let text = String::from_utf8(bytes_a).unwrap();
    let md_text = fs::read_to_string(&md).unwrap();
    let forbidden = vec![
        t.path.to_string_lossy().to_string(),
        root.to_string_lossy().to_string(),
        root.to_string_lossy().replace('\\', "/"),
    ];
    assert_no_absolute_paths(&text, &forbidden);
    assert_no_absolute_paths(&md_text, &forbidden);
    (plan, md_text)
}

#[test]
fn plan_from_real_fixture_scans_is_deterministic_and_read_only() {
    let root = repo_root();
    let js_fixture = root.join("fixtures").join("javascript-demo");
    let before = snapshot_tree(&js_fixture);
    let t = TempDir::new("fixtures");
    let cases: Vec<(&str, PathBuf, &str)> = vec![
        ("javascript", js_fixture.clone(), "js"),
        (
            "native",
            root.join("fixtures")
                .join("native-audit-demo")
                .join("release")
                .join("baseline"),
            "native",
        ),
        (
            "generic",
            root.join("fixtures").join("generic-release"),
            "generic",
        ),
    ];
    for (name, fixture, expected_platform) in cases {
        assert!(fixture.is_dir(), "missing fixture {}", fixture.display());
        let scan_out = t.path.join(format!("scan-{name}.json"));
        let scan = run(&[
            "scan",
            fixture.to_str().unwrap(),
            "--json",
            scan_out.to_str().unwrap(),
        ]);
        // Scan exits 1 when high findings trip the standard policy gate; that is expected.
        assert!(
            scan.status.code() == Some(0) || scan.status.code() == Some(1),
            "scan failed for {name}: {}",
            String::from_utf8_lossy(&scan.stderr)
        );
        assert!(scan_out.is_file());

        let plan_a = t.path.join(format!("plan-{name}-a.json"));
        let plan_b = t.path.join(format!("plan-{name}-b.json"));
        let md = t.path.join(format!("plan-{name}.md"));
        let out_a = run(&[
            "plan",
            scan_out.to_str().unwrap(),
            "--policy",
            "standard",
            "--platform",
            "auto",
            "--json",
            plan_a.to_str().unwrap(),
            "--markdown",
            md.to_str().unwrap(),
        ]);
        assert_eq!(
            out_a.status.code(),
            Some(0),
            "plan failed for {name}: {}",
            String::from_utf8_lossy(&out_a.stderr)
        );
        let out_b = run(&[
            "plan",
            scan_out.to_str().unwrap(),
            "--policy",
            "standard",
            "--platform",
            "auto",
            "--json",
            plan_b.to_str().unwrap(),
        ]);
        assert_eq!(out_b.status.code(), Some(0));
        let bytes_a = fs::read(&plan_a).unwrap();
        let bytes_b = fs::read(&plan_b).unwrap();
        assert_eq!(
            bytes_a, bytes_b,
            "plan output must be byte-identical across runs"
        );

        let plan = load_json(&plan_a);
        assert_plan_shape(&plan);
        assert_eq!(
            plan["platform"]["selected"], expected_platform,
            "fixture {name}"
        );
        assert_eq!(plan["platform"]["source"], "auto");
        let text = String::from_utf8(bytes_a).unwrap();
        let md_text = fs::read_to_string(&md).unwrap();
        for needle in [
            "# NREA protection plan",
            "## Actions",
            "## Limitations",
            "## Next commands",
        ] {
            assert!(
                md_text.contains(needle),
                "markdown missing {needle} for {name}"
            );
        }
        let forbidden = vec![
            t.path.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
            root.to_string_lossy().replace('\\', "/"),
        ];
        assert_no_absolute_paths(&text, &forbidden);
        assert_no_absolute_paths(&md_text, &forbidden);

        // Stdout summary is concise and includes the plan id prefix and risk.
        let stdout = String::from_utf8_lossy(&out_a.stdout);
        assert!(stdout.contains("plan "), "stdout missing summary: {stdout}");
        assert!(stdout.contains("risk "), "stdout missing risk: {stdout}");
    }
    assert_eq!(before, snapshot_tree(&js_fixture), "fixture was modified");
}

#[test]
fn plan_adapter_report_and_policy_platform_flags() {
    let t = TempDir::new("adapter");
    let scan = t.path.join("apk-scan.json");
    write_file(
        &scan,
        r#"{
  "schema_version": "1.0",
  "tool": { "name": "nrea-android-apk-adapter", "version": "test" },
  "generated_utc": "2026-12-16T00:00:00Z",
  "root_label": "release",
  "findings": [
    {
      "id": "NREA-APK-008:app.apk!AndroidManifest.xml",
      "rule_id": "NREA-APK-008",
      "title": "AndroidManifest declares android:debuggable=\"true\"",
      "severity": "high",
      "category": "debug-configuration",
      "path": "app.apk!AndroidManifest.xml",
      "origin": "nrea-android-apk-adapter",
      "evidence": "Synthetic",
      "remediation": "Disable debuggable"
    },
    {
      "id": "NREA-APK-007:app.apk!assets/config/local.env",
      "rule_id": "NREA-APK-007",
      "title": "Possible private key or credential pattern",
      "severity": "high",
      "category": "secret-exposure",
      "path": "app.apk!assets/config/local.env",
      "origin": "nrea-android-apk-adapter",
      "evidence": "Synthetic placeholder",
      "remediation": "Rotate"
    }
  ],
  "summary": { "critical": 0, "high": 2, "medium": 0, "low": 0, "info": 0, "total": 2 }
}"#,
    );
    let out_json = t.path.join("plan.json");
    let out = run(&[
        "plan",
        scan.to_str().unwrap(),
        "--policy",
        "hardened",
        "--platform",
        "auto",
        "--json",
        out_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan = load_json(&out_json);
    assert_plan_shape(&plan);
    assert_eq!(plan["platform"]["selected"], "android");
    assert_eq!(plan["platform"]["detected"], "android");
    assert_eq!(plan["policy"]["profile"], "hardened");
    let actions = plan["actions"].as_array().unwrap();
    assert!(actions.iter().any(|a| a["category"] == "manual-review"
        && a["rule_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "NREA-APK-007")));
    assert!(actions.iter().any(|a| a["category"] == "build-config"
        && a["snippet"]
            .as_str()
            .unwrap_or("")
            .contains("android:debuggable")));
    assert!(plan["next_commands"].as_array().unwrap().iter().any(|c| c
        .as_str()
        .unwrap_or("")
        .contains("nrea verify <staged-dir> --require-signature --public-key <public-key>")));

    // Explicit platform override is recorded separately from detection.
    let override_json = t.path.join("plan-override.json");
    let out = run(&[
        "plan",
        scan.to_str().unwrap(),
        "--policy",
        "audit",
        "--platform",
        "native",
        "--json",
        override_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let plan = load_json(&override_json);
    assert_eq!(plan["platform"]["selected"], "native");
    assert_eq!(plan["platform"]["detected"], "android");
    assert_eq!(plan["platform"]["source"], "explicit");
    assert_eq!(plan["policy"]["profile"], "audit");
}

#[test]
fn plan_empty_findings_report_succeeds() {
    let t = TempDir::new("empty");
    let scan = t.path.join("scan-empty.json");
    write_file(
        &scan,
        r#"{
  "schema_version": "1.0",
  "root_label": "clean-release",
  "profile": "standard",
  "findings": [],
  "summary": { "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0 }
}"#,
    );
    let out_json = t.path.join("plan.json");
    let out_md = t.path.join("plan.md");
    let out = run(&[
        "plan",
        scan.to_str().unwrap(),
        "--json",
        out_json.to_str().unwrap(),
        "--markdown",
        out_md.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan = load_json(&out_json);
    assert_plan_shape(&plan);
    assert_eq!(plan["summary"]["risk_level"], "none");
    assert_eq!(plan["summary"]["findings_total"], 0);
    let actions = plan["actions"].as_array().unwrap();
    assert!(actions
        .iter()
        .all(|a| a["category"] == "verify" || a["category"] == "benchmark"));
    let md = fs::read_to_string(&out_md).unwrap();
    assert!(md.contains("## Next commands"));
    assert!(md.contains("nrea verify <staged-dir>"));
}

#[test]
fn plan_malformed_inputs_exit_2() {
    let t = TempDir::new("malformed");
    let bad_json = t.path.join("bad.json");
    write_file(&bad_json, "{ not json");
    let out = run(&["plan", bad_json.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid scan report JSON"));

    let missing = t.path.join("does-not-exist.json");
    let out = run(&["plan", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("read scan report"));

    let no_findings = t.path.join("no-findings.json");
    write_file(&no_findings, r#"{"schema_version":"1.0","root_label":"x"}"#);
    let out = run(&["plan", no_findings.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("findings"));

    let wrong_schema = t.path.join("wrong-schema.json");
    write_file(
        &wrong_schema,
        r#"{"schema_version":"2.0","root_label":"x","findings":[]}"#,
    );
    let out = run(&["plan", wrong_schema.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("schema_version"));

    let valid = t.path.join("valid.json");
    write_file(
        &valid,
        r#"{"schema_version":"1.0","root_label":"x","findings":[]}"#,
    );
    let out = run(&["plan", valid.to_str().unwrap(), "--policy", "loose"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown plan policy profile"));
    let out = run(&["plan", valid.to_str().unwrap(), "--platform", "amiga"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown platform hint"));

    // Oversized input is rejected before parsing.
    let huge = t.path.join("huge.json");
    fs::write(&huge, vec![b' '; 16 * 1024 * 1024 + 1]).unwrap();
    let out = run(&["plan", huge.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("size limit"));
}

#[test]
fn plan_output_does_not_echo_evidence_or_paths() {
    let t = TempDir::new("sanitize");
    let scan = t.path.join("scan.json");
    write_file(
        &scan,
        r#"{
  "schema_version": "1.0",
  "root_label": "C:/example/Users/demo/release",
  "profile": "standard",
  "findings": [
    {
      "id": "NREA-SRC-001:src/app.js",
      "rule_id": "NREA-SRC-001",
      "title": "DO_NOT_ECHO_TITLE",
      "severity": "high",
      "category": "source-exposure",
      "path": "/home/demo/release/src/app.js",
      "origin": "builtin-scanner",
      "evidence": "DO_NOT_ECHO_EVIDENCE",
      "remediation": "DO_NOT_ECHO_REMEDIATION"
    }
  ],
  "summary": { "critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "total": 1 }
}"#,
    );
    let out_json = t.path.join("plan.json");
    let out_md = t.path.join("plan.md");
    let out = run(&[
        "plan",
        scan.to_str().unwrap(),
        "--platform",
        "js",
        "--json",
        out_json.to_str().unwrap(),
        "--markdown",
        out_md.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json_text = fs::read_to_string(&out_json).unwrap();
    let md_text = fs::read_to_string(&out_md).unwrap();
    for text in [&json_text, &md_text] {
        assert!(!text.contains("DO_NOT_ECHO"), "input title/evidence echoed");
        assert!(
            !text.contains("C:/example"),
            "absolute Windows-like path leaked"
        );
        assert!(!text.contains("/home/demo"), "absolute POSIX path leaked");
    }
    let plan = load_json(&out_json);
    assert_eq!(plan["source"]["root_label"], "release");
    let src_action = plan["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| {
            a["rule_ids"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "NREA-SRC-001")
        })
        .unwrap();
    assert_eq!(src_action["targets"][0], "app.js");
}

#[test]
fn plan_cycle8_adapter_reports_map_new_rules_and_platforms() {
    let t = TempDir::new("cycle8");
    let root = repo_root();

    let electron = r#"{
  "schema_version": "1.0",
  "tool": { "name": "nrea-electron-fuse-adapter", "version": "test" },
  "generated_utc": "2026-12-16T00:00:00Z",
  "root_label": "electron-release",
  "findings": [
    { "id": "NREA-EFUSE-001:resources/electron.exe", "rule_id": "NREA-EFUSE-001", "title": "Synthetic", "severity": "high", "category": "electron-fuse", "path": "resources/electron.exe", "origin": "nrea-electron-fuse-adapter", "evidence": "Synthetic", "remediation": "Disable at package time" },
    { "id": "NREA-EFUSE-005:resources/electron.exe", "rule_id": "NREA-EFUSE-005", "title": "Synthetic", "severity": "medium", "category": "electron-fuse", "path": "resources/electron.exe", "origin": "nrea-electron-fuse-adapter", "evidence": "Synthetic", "remediation": "Enable at package time" },
    { "id": "NREA-EFUSE-010:resources/electron.exe", "rule_id": "NREA-EFUSE-010", "title": "Synthetic", "severity": "high", "category": "electron-fuse", "path": "resources/electron.exe", "origin": "nrea-electron-fuse-adapter", "evidence": "Synthetic", "remediation": "Repackage" },
    { "id": "NREA-EFUSE-013:resources/electron.exe", "rule_id": "NREA-EFUSE-013", "title": "Synthetic", "severity": "high", "category": "electron-fuse", "path": "resources/electron.exe", "origin": "nrea-electron-fuse-adapter", "evidence": "Synthetic", "remediation": "Inspect" }
  ],
  "summary": { "critical": 0, "high": 3, "medium": 1, "low": 0, "info": 0, "total": 4 }
}"#;
    let (electron_plan, electron_md) =
        plan_report_deterministic(&t, &root, "electron", electron, "standard");
    assert_eq!(electron_plan["platform"]["selected"], "electron");
    assert_eq!(electron_plan["platform"]["detected"], "electron");
    let actions = electron_plan["actions"].as_array().unwrap();
    let has_action = |plan: &Value, rule: &str, category: &str, automated: bool| {
        plan["actions"].as_array().unwrap().iter().any(|a| {
            a["category"] == category
                && a["automated_by_nrea"] == automated
                && a["rule_ids"].as_array().unwrap().iter().any(|r| r == rule)
        })
    };
    assert!(has_action(
        &electron_plan,
        "NREA-EFUSE-001",
        "build-config",
        false
    ));
    assert!(has_action(
        &electron_plan,
        "NREA-EFUSE-010",
        "build-config",
        false
    ));
    assert!(has_action(
        &electron_plan,
        "NREA-EFUSE-013",
        "manual-review",
        false
    ));
    let fuse_action = actions
        .iter()
        .find(|a| {
            a["category"] == "build-config"
                && a["rule_ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == "NREA-EFUSE-001")
        })
        .unwrap();
    assert!(fuse_action["snippet"]
        .as_str()
        .unwrap_or("")
        .contains("FuseV1Options"));
    assert!(fuse_action["rationale"]
        .as_str()
        .unwrap_or("")
        .contains("code signing"));
    assert!(electron_plan["next_commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c
            .as_str()
            .unwrap_or("")
            .contains("integrations/electron/scan-fuses.mjs")));
    assert!(electron_plan["next_commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c
            .as_str()
            .unwrap_or("")
            .contains("integrations/electron/scan-asar.mjs")));
    assert!(actions.iter().all(|a| {
        if a["rule_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap_or("").starts_with("NREA-EFUSE-"))
        {
            a["automated_by_nrea"] == false
        } else {
            true
        }
    }));
    assert!(electron_md.contains("Electron fuses"));

    let android = r#"{
  "schema_version": "1.0",
  "tool": { "name": "nrea-android-apk-adapter", "version": "test" },
  "generated_utc": "2026-12-16T00:00:00Z",
  "root_label": "android-release",
  "findings": [
    { "id": "NREA-DEX-001:app.apk!classes.dex", "rule_id": "NREA-DEX-001", "title": "Synthetic", "severity": "high", "category": "debug-metadata-exposure", "path": "app.apk!classes.dex", "origin": "nrea-android-apk-adapter", "evidence": "Synthetic", "remediation": "Strip debug info" },
    { "id": "NREA-DEX-002:app.apk!classes.dex", "rule_id": "NREA-DEX-002", "title": "Synthetic", "severity": "medium", "category": "source-metadata-exposure", "path": "app.apk!classes.dex", "origin": "nrea-android-apk-adapter", "evidence": "Synthetic", "remediation": "Strip source metadata" },
    { "id": "NREA-DEX-003:app.apk!classes.dex", "rule_id": "NREA-DEX-003", "title": "Synthetic", "severity": "high", "category": "build-path-exposure", "path": "app.apk!classes.dex", "origin": "nrea-android-apk-adapter", "evidence": "Synthetic", "remediation": "Remove build paths" },
    { "id": "NREA-DEX-004:app.apk!classes.dex", "rule_id": "NREA-DEX-004", "title": "Synthetic", "severity": "high", "category": "audit-coverage", "path": "app.apk!classes.dex", "origin": "nrea-android-apk-adapter", "evidence": "Synthetic", "remediation": "Re-inspect" }
  ],
  "summary": { "critical": 0, "high": 3, "medium": 1, "low": 0, "info": 0, "total": 4 }
}"#;
    let (android_plan, _) =
        plan_report_deterministic(&t, &root, "android-dex", android, "standard");
    assert_eq!(android_plan["platform"]["selected"], "android");
    assert_eq!(android_plan["platform"]["detected"], "android");
    assert!(has_action(
        &android_plan,
        "NREA-DEX-001",
        "strip-debug",
        false
    ));
    assert!(has_action(
        &android_plan,
        "NREA-DEX-003",
        "build-config",
        false
    ));
    assert!(has_action(
        &android_plan,
        "NREA-DEX-004",
        "manual-review",
        false
    ));
    assert!(has_action(
        &android_plan,
        "NREA-DEX-001",
        "server-isolation",
        false
    ));
    let dex_action = android_plan["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| {
            a["category"] == "strip-debug"
                && a["rule_ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == "NREA-DEX-001")
        })
        .unwrap();
    assert!(dex_action["snippet"]
        .as_str()
        .unwrap_or("")
        .contains("minifyEnabled true"));
    assert!(dex_action["snippet"]
        .as_str()
        .unwrap_or("")
        .contains("-g:none"));
    assert!(android_plan["next_commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c
            .as_str()
            .unwrap_or("")
            .contains("integrations/android/scan-apk.mjs")));

    let unreal = r#"{
  "schema_version": "1.0",
  "tool": { "name": "nrea-unreal-pak-adapter", "version": "test" },
  "generated_utc": "2026-12-16T00:00:00Z",
  "root_label": "unreal-release",
  "findings": [
    { "id": "NREA-IOSTORE-001:Game/Content/Paks/Game-Windows.utoc", "rule_id": "NREA-IOSTORE-001", "title": "Synthetic", "severity": "medium", "category": "container-exposure", "path": "Game/Content/Paks/Game-Windows.utoc", "origin": "nrea-unreal-pak-adapter", "evidence": "Synthetic", "remediation": "Review encryption" },
    { "id": "NREA-IOSTORE-002:Game/Content/Paks/Game-Windows.utoc", "rule_id": "NREA-IOSTORE-002", "title": "Synthetic", "severity": "info", "category": "container-encryption", "path": "Game/Content/Paks/Game-Windows.utoc", "origin": "nrea-unreal-pak-adapter", "evidence": "Synthetic", "remediation": "Verify key handling" },
    { "id": "NREA-IOSTORE-003:Game/Content/Paks/Game-Windows.utoc", "rule_id": "NREA-IOSTORE-003", "title": "Synthetic", "severity": "high", "category": "audit-coverage", "path": "Game/Content/Paks/Game-Windows.utoc", "origin": "nrea-unreal-pak-adapter", "evidence": "Synthetic", "remediation": "Rebuild or validate" }
  ],
  "summary": { "critical": 0, "high": 1, "medium": 1, "low": 0, "info": 1, "total": 3 }
}"#;
    let (unreal_plan, _) =
        plan_report_deterministic(&t, &root, "unreal-iostore", unreal, "standard");
    assert_eq!(unreal_plan["platform"]["selected"], "unreal");
    assert_eq!(unreal_plan["platform"]["detected"], "unreal");
    assert!(has_action(
        &unreal_plan,
        "NREA-IOSTORE-001",
        "build-config",
        false
    ));
    assert!(has_action(
        &unreal_plan,
        "NREA-IOSTORE-002",
        "manual-review",
        false
    ));
    assert!(has_action(
        &unreal_plan,
        "NREA-IOSTORE-003",
        "manual-review",
        false
    ));
    let io_action = unreal_plan["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| {
            a["category"] == "build-config"
                && a["rule_ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == "NREA-IOSTORE-001")
        })
        .unwrap();
    assert!(io_action["rationale"]
        .as_str()
        .unwrap_or("")
        .contains("encryption"));
    assert!(io_action["rationale"]
        .as_str()
        .unwrap_or("")
        .contains("server"));
    assert!(unreal_plan["next_commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c
            .as_str()
            .unwrap_or("")
            .contains("integrations/unreal/scan-unreal.mjs")));

    let architecture = r#"{
  "schema_version": "1.0",
  "tool": { "name": "nrea-architecture-adapter", "version": "test" },
  "generated_utc": "2026-12-16T00:00:00Z",
  "root_label": "architecture-release",
  "assets": [
    { "path": "client/pricing.js" },
    { "path": "assets/private-design.dat" },
    { "path": "package.json" }
  ],
  "findings": [
    { "id": "NREA-ARCHA-001:client/pricing.js", "rule_id": "NREA-ARCHA-001", "title": "Synthetic", "severity": "high", "category": "client-side-business-logic", "path": "client/pricing.js", "origin": "nrea-architecture-adapter", "evidence": "Synthetic", "remediation": "Move server-side" },
    { "id": "NREA-ARCHA-002:client/licensing.js", "rule_id": "NREA-ARCHA-002", "title": "Synthetic", "severity": "high", "category": "client-side-licensing-authority", "path": "client/licensing.js", "origin": "nrea-architecture-adapter", "evidence": "Synthetic", "remediation": "Move server-side" },
    { "id": "NREA-ARCHA-003:client/config.js", "rule_id": "NREA-ARCHA-003", "title": "Synthetic", "severity": "high", "category": "embedded-secret-material", "path": "client/config.js", "origin": "nrea-architecture-adapter", "evidence": "Synthetic", "remediation": "Rotate" },
    { "id": "NREA-ARCHA-004:client/feature-gate.js", "rule_id": "NREA-ARCHA-004", "title": "Synthetic", "severity": "high", "category": "client-side-feature-gating", "path": "client/feature-gate.js", "origin": "nrea-architecture-adapter", "evidence": "Synthetic", "remediation": "Enforce server-side" },
    { "id": "NREA-ARCHA-005:client/min.js", "rule_id": "NREA-ARCHA-005", "title": "Synthetic", "severity": "low", "category": "client-side-obfuscation-note", "path": "client/min.js", "origin": "nrea-architecture-adapter", "evidence": "Synthetic", "remediation": "Do not rely on obfuscation" },
    { "id": "NREA-ARCHA-006:server/quote-server.js", "rule_id": "NREA-ARCHA-006", "title": "Synthetic", "severity": "info", "category": "server-authority-evidence", "path": "server/quote-server.js", "origin": "nrea-architecture-adapter", "evidence": "Synthetic", "remediation": "Verify enforcement" },
    { "id": "NREA-ASSET-001:assets/private-design.dat", "rule_id": "NREA-ASSET-001", "title": "Synthetic", "severity": "medium", "category": "asset-exposure", "path": "assets/private-design.dat", "origin": "builtin-scanner", "evidence": "Synthetic", "remediation": "Archive or encrypt" }
  ],
  "summary": { "critical": 0, "high": 4, "medium": 1, "low": 1, "info": 1, "total": 7 }
}"#;
    let (arch_plan, _) =
        plan_report_deterministic(&t, &root, "architecture-asset", architecture, "standard");
    assert!(has_action(
        &arch_plan,
        "NREA-ARCHA-001",
        "server-isolation",
        false
    ));
    assert!(has_action(
        &arch_plan,
        "NREA-ARCHA-002",
        "server-isolation",
        false
    ));
    assert!(has_action(
        &arch_plan,
        "NREA-ARCHA-003",
        "manual-review",
        false
    ));
    assert!(has_action(
        &arch_plan,
        "NREA-ARCHA-004",
        "server-isolation",
        false
    ));
    assert!(has_action(
        &arch_plan,
        "NREA-ARCHA-005",
        "manual-review",
        false
    ));
    assert!(has_action(
        &arch_plan,
        "NREA-ARCHA-006",
        "manual-review",
        false
    ));
    let secret_action = arch_plan["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| {
            a["category"] == "manual-review"
                && a["rule_ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == "NREA-ARCHA-003")
        })
        .unwrap();
    assert_eq!(secret_action["priority"], "P0");
    let keyring_action = arch_plan["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| {
            a["category"] == "build-config"
                && a["title"].as_str().unwrap_or("").contains("key rotation")
        })
        .unwrap();
    assert_eq!(keyring_action["automated_by_nrea"], false);
    let snippet = keyring_action["snippet"].as_str().unwrap_or("");
    for needle in [
        "nrea assets keygen",
        "nrea assets encrypt",
        "nrea assets rotate",
        "--keyring",
        "nrea assets manifest",
        "nrea assets verify",
    ] {
        assert!(snippet.contains(needle), "snippet missing {needle}");
    }
    assert!(arch_plan["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap_or("").contains("copy-then-swap")));
}

#[test]
fn plan_real_native_exports_scan_maps_advisory_actions() {
    let root = repo_root();
    let fixture = root
        .join("fixtures")
        .join("native-exports-demo")
        .join("release")
        .join("baseline");
    assert!(fixture.is_dir(), "missing fixture {}", fixture.display());
    let t = TempDir::new("native-exports");
    let scan_out = t.path.join("scan.json");
    let scan = run(&[
        "scan",
        fixture.to_str().unwrap(),
        "--json",
        scan_out.to_str().unwrap(),
    ]);
    assert!(
        scan.status.code() == Some(0) || scan.status.code() == Some(1),
        "scan failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    assert!(scan_out.is_file());
    let plan_out = t.path.join("plan.json");
    let plan_md = t.path.join("plan.md");
    let out = run(&[
        "plan",
        scan_out.to_str().unwrap(),
        "--policy",
        "standard",
        "--platform",
        "auto",
        "--json",
        plan_out.to_str().unwrap(),
        "--markdown",
        plan_md.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "plan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan = load_json(&plan_out);
    assert_plan_shape(&plan);
    assert_eq!(plan["platform"]["selected"], "native");
    assert_eq!(plan["platform"]["detected"], "native");
    for rule in ["NREA-NATIVE-006", "NREA-NATIVE-007"] {
        let action = plan["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| {
                a["category"] == "build-config"
                    && a["title"].as_str().unwrap_or("").contains("exported")
                    && a["rule_ids"].as_array().unwrap().iter().any(|r| r == rule)
            })
            .unwrap_or_else(|| panic!("missing exported-symbol action for {rule}"));
        assert_eq!(action["automated_by_nrea"], false);
        assert_eq!(action["priority"], "P2");
        assert!(action["snippet"]
            .as_str()
            .unwrap_or("")
            .contains("-fvisibility=hidden"));
        assert!(action["command"].is_null());
    }
    let text = fs::read_to_string(&plan_out).unwrap();
    let forbidden = vec![
        t.path.to_string_lossy().to_string(),
        root.to_string_lossy().to_string(),
        root.to_string_lossy().replace('\\', "/"),
    ];
    assert_no_absolute_paths(&text, &forbidden);
}

#[test]
fn plan_unityfs_adapter_report_maps_all_rules() {
    let t = TempDir::new("unityfs");
    let root = repo_root();
    let unityfs = r#"{
  "schema_version": "1.0",
  "tool": { "name": "nrea-unity-assetbundle-adapter", "version": "test" },
  "generated_utc": "2026-12-16T00:00:00Z",
  "root_label": "unity-release",
  "findings": [
    { "id": "NREA-UNITYFS-001:bundles/a.bundle", "rule_id": "NREA-UNITYFS-001", "title": "Synthetic", "severity": "medium", "category": "bundle-exposure", "path": "bundles/a.bundle", "origin": "nrea-unity-assetbundle-adapter", "evidence": "Synthetic", "remediation": "Review packaging" },
    { "id": "NREA-UNITYFS-002:bundles/b.bundle", "rule_id": "NREA-UNITYFS-002", "title": "Synthetic", "severity": "info", "category": "bundle-encryption", "path": "bundles/b.bundle", "origin": "nrea-unity-assetbundle-adapter", "evidence": "Synthetic", "remediation": "Verify key handling" },
    { "id": "NREA-UNITYFS-003:bundles/c.bundle", "rule_id": "NREA-UNITYFS-003", "title": "Synthetic", "severity": "high", "category": "audit-coverage", "path": "bundles/c.bundle", "origin": "nrea-unity-assetbundle-adapter", "evidence": "Synthetic", "remediation": "Re-audit bundle" },
    { "id": "NREA-UNITYFS-004:bundles/d.bundle", "rule_id": "NREA-UNITYFS-004", "title": "Synthetic", "severity": "medium", "category": "compression-bomb-suspicion", "path": "bundles/d.bundle", "origin": "nrea-unity-assetbundle-adapter", "evidence": "Synthetic", "remediation": "Inspect build pipeline" },
    { "id": "NREA-UNITYFS-005:bundles/e.bundle", "rule_id": "NREA-UNITYFS-005", "title": "Synthetic", "severity": "medium", "category": "unsafe-path", "path": "bundles/e.bundle", "origin": "nrea-unity-assetbundle-adapter", "evidence": "Synthetic", "remediation": "Rebuild bundle" }
  ],
  "summary": { "critical": 0, "high": 1, "medium": 3, "low": 0, "info": 1, "total": 5 }
}"#;
    let (plan, _) = plan_report_deterministic(&t, &root, "unityfs", unityfs, "standard");
    assert_eq!(plan["platform"]["selected"], "unity");
    assert_eq!(plan["platform"]["detected"], "unity");
    let expected = [
        ("NREA-UNITYFS-001", "build-config"),
        ("NREA-UNITYFS-002", "manual-review"),
        ("NREA-UNITYFS-003", "manual-review"),
        ("NREA-UNITYFS-004", "manual-review"),
        ("NREA-UNITYFS-005", "build-config"),
    ];
    for (rule, category) in expected {
        let action = plan["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| {
                a["category"] == category
                    && a["rule_ids"].as_array().unwrap().iter().any(|r| r == rule)
                    && a["command"]
                        .as_str()
                        .unwrap_or("")
                        .contains("integrations/unity/scan-unityfs.mjs")
            })
            .unwrap_or_else(|| panic!("missing {category} UnityFS action for {rule}"));
        assert_eq!(action["automated_by_nrea"], false);
        assert!(!action["rationale"]
            .as_str()
            .unwrap_or("")
            .contains("No automated"));
    }
    assert!(plan["next_commands"].as_array().unwrap().iter().any(|c| c
        .as_str()
        .unwrap_or("")
        .contains("integrations/unity/scan-unityfs.mjs")));
}

#[test]
fn plan_cycle10_tauri_and_il2cpp_reports_map_advisory_actions() {
    let t = TempDir::new("cycle10");
    let root = repo_root();

    let tauri = r#"{
  "schema_version": "1.0",
  "tool": { "name": "nrea-tauri-adapter", "version": "test" },
  "generated_utc": "2026-12-16T00:00:00Z",
  "root_label": "tauri-release",
  "findings": [
    { "id": "NREA-TAURI-001:src-tauri/tauri.conf.json", "rule_id": "NREA-TAURI-001", "title": "Synthetic", "severity": "high", "category": "configuration", "path": "src-tauri/tauri.conf.json", "origin": "nrea-tauri-adapter", "evidence": "Synthetic", "remediation": "Disable withGlobalTauri" },
    { "id": "NREA-TAURI-030:src-tauri/capabilities/default.json", "rule_id": "NREA-TAURI-030", "title": "Synthetic", "severity": "high", "category": "capability", "path": "src-tauri/capabilities/default.json", "origin": "nrea-tauri-adapter", "evidence": "Synthetic", "remediation": "Remove shell permissions" },
    { "id": "NREA-TAURI-041:frontend/assets/app.ts", "rule_id": "NREA-TAURI-041", "title": "Synthetic", "severity": "high", "category": "exposure", "path": "frontend/assets/app.ts", "origin": "nrea-tauri-adapter", "evidence": "Synthetic", "remediation": "Exclude frontend sources" },
    { "id": "NREA-TAURI-047:src-tauri/local.env", "rule_id": "NREA-TAURI-047", "title": "Synthetic", "severity": "critical", "category": "secret", "path": "src-tauri/local.env", "origin": "nrea-tauri-adapter", "evidence": "Synthetic placeholder (value redacted)", "remediation": "Remove and rotate" }
  ],
  "summary": { "critical": 1, "high": 3, "medium": 0, "low": 0, "info": 0, "total": 4 }
}"#;
    let (tauri_plan, tauri_md) = plan_report_deterministic(&t, &root, "tauri", tauri, "standard");
    assert_eq!(tauri_plan["platform"]["selected"], "tauri");
    assert_eq!(tauri_plan["platform"]["detected"], "tauri");
    assert_eq!(tauri_plan["platform"]["source"], "auto");
    let tauri_actions = tauri_plan["actions"].as_array().unwrap();
    let has_action = |plan: &Value, rule: &str, category: &str, automated: bool| {
        plan["actions"].as_array().unwrap().iter().any(|a| {
            a["category"] == category
                && a["automated_by_nrea"] == automated
                && a["rule_ids"].as_array().unwrap().iter().any(|r| r == rule)
        })
    };
    assert!(has_action(
        &tauri_plan,
        "NREA-TAURI-001",
        "build-config",
        false
    ));
    assert!(has_action(
        &tauri_plan,
        "NREA-TAURI-030",
        "build-config",
        false
    ));
    assert!(has_action(&tauri_plan, "NREA-TAURI-041", "remove", false));
    assert!(has_action(
        &tauri_plan,
        "NREA-TAURI-047",
        "manual-review",
        false
    ));
    assert!(tauri_actions.iter().all(|a| {
        if a["rule_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap_or("").starts_with("NREA-TAURI-"))
        {
            a["automated_by_nrea"] == false
        } else {
            true
        }
    }));
    let tauri_cfg = tauri_actions
        .iter()
        .find(|a| {
            a["category"] == "build-config"
                && a["title"]
                    .as_str()
                    .unwrap_or("")
                    .contains("withGlobalTauri")
        })
        .unwrap();
    assert!(tauri_cfg["command"]
        .as_str()
        .unwrap_or("")
        .contains("integrations/tauri/scan-tauri.mjs"));
    let tauri_secret = tauri_actions
        .iter()
        .find(|a| {
            a["category"] == "manual-review"
                && a["priority"] == "P0"
                && a["rule_ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == "NREA-TAURI-047")
        })
        .unwrap();
    assert_eq!(tauri_secret["automated_by_nrea"], false);
    assert!(tauri_plan["next_commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c
            .as_str()
            .unwrap_or_default()
            .contains("integrations/tauri/scan-tauri.mjs")));
    assert!(tauri_plan["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap_or("").contains("Tauri v2 auditing")));
    assert!(tauri_md.contains("Tauri"));

    let il2cpp = r#"{
  "schema_version": "1.0",
  "tool": { "name": "nrea-unity-il2cpp-adapter", "version": "test" },
  "generated_utc": "2026-12-16T00:00:00Z",
  "root_label": "il2cpp-release",
  "findings": [
    { "id": "NREA-IL2CPP-001:Player_Data/il2cpp_data/Metadata/global-metadata.dat", "rule_id": "NREA-IL2CPP-001", "title": "Synthetic", "severity": "info", "category": "metadata-exposure", "path": "Player_Data/il2cpp_data/Metadata/global-metadata.dat", "origin": "nrea-unity-il2cpp-adapter", "evidence": "Synthetic", "remediation": "Keep authority server-side" },
    { "id": "NREA-IL2CPP-004:Player_Data/il2cpp_data/Metadata/global-metadata.dat", "rule_id": "NREA-IL2CPP-004", "title": "Synthetic", "severity": "high", "category": "audit-coverage", "path": "Player_Data/il2cpp_data/Metadata/global-metadata.dat", "origin": "nrea-unity-il2cpp-adapter", "evidence": "Synthetic", "remediation": "Re-audit intact metadata" },
    { "id": "NREA-IL2CPP-005:Player_BackUpThisFolder_ButDontShipItWithYourGame", "rule_id": "NREA-IL2CPP-005", "title": "Synthetic", "severity": "high", "category": "debug-source-exposure", "path": "Player_BackUpThisFolder_ButDontShipItWithYourGame", "origin": "nrea-unity-il2cpp-adapter", "evidence": "Synthetic", "remediation": "Remove backup folder" },
    { "id": "NREA-IL2CPP-006:Player_Data/Managed", "rule_id": "NREA-IL2CPP-006", "title": "Synthetic", "severity": "medium", "category": "mixed-scripting-layout", "path": "Player_Data/Managed", "origin": "nrea-unity-il2cpp-adapter", "evidence": "Synthetic", "remediation": "Remove leftover managed assemblies" }
  ],
  "summary": { "critical": 0, "high": 2, "medium": 1, "low": 0, "info": 1, "total": 4 }
}"#;
    let (il2cpp_plan, _) = plan_report_deterministic(&t, &root, "il2cpp", il2cpp, "standard");
    assert_eq!(il2cpp_plan["platform"]["selected"], "unity");
    assert_eq!(il2cpp_plan["platform"]["detected"], "unity");
    assert_eq!(il2cpp_plan["platform"]["source"], "auto");
    assert!(has_action(
        &il2cpp_plan,
        "NREA-IL2CPP-001",
        "server-isolation",
        false
    ));
    assert!(has_action(
        &il2cpp_plan,
        "NREA-IL2CPP-004",
        "manual-review",
        false
    ));
    assert!(has_action(
        &il2cpp_plan,
        "NREA-IL2CPP-005",
        "strip-debug",
        false
    ));
    assert!(has_action(&il2cpp_plan, "NREA-IL2CPP-006", "remove", false));
    let il2cpp_actions = il2cpp_plan["actions"].as_array().unwrap();
    assert!(il2cpp_actions.iter().all(|a| {
        if a["rule_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap_or("").starts_with("NREA-IL2CPP-"))
        {
            a["automated_by_nrea"] == false
        } else {
            true
        }
    }));
    assert!(il2cpp_actions.iter().any(|a| {
        a["category"] == "manual-review"
            && a["rule_ids"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "NREA-IL2CPP-004")
            && a["command"]
                .as_str()
                .unwrap_or("")
                .contains("integrations/unity/scan-il2cpp.mjs")
    }));
    assert!(il2cpp_actions.iter().any(|a| {
        a["category"] == "manual-review"
            && a["title"].as_str().unwrap_or("").contains("IL2CPP")
            && a["command"]
                .as_str()
                .unwrap_or("")
                .contains("integrations/unity/scan-il2cpp.mjs")
    }));
    assert!(il2cpp_plan["next_commands"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c
            .as_str()
            .unwrap_or("")
            .contains("integrations/unity/scan-il2cpp.mjs")));
    assert!(il2cpp_plan["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["detail"]
            .as_str()
            .unwrap_or("")
            .contains("scan-il2cpp.mjs")));

    // Explicit --platform tauri is accepted by the CLI.
    let scan = t.path.join("tauri-scan.json");
    write_file(&scan, tauri);
    let out_json = t.path.join("tauri-explicit.json");
    let out = run(&[
        "plan",
        scan.to_str().unwrap(),
        "--platform",
        "tauri",
        "--json",
        out_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let explicit = load_json(&out_json);
    assert_eq!(explicit["platform"]["selected"], "tauri");
    assert_eq!(explicit["platform"]["source"], "explicit");
}
