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
