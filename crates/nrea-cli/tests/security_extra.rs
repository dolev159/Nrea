use serde_json::{json, Value};
use std::collections::BTreeMap;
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
            "nrea-extra-{}-{}-{}",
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

fn write_json(path: &Path, value: &Value) {
    write_file(path, &serde_json::to_string_pretty(value).unwrap());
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

fn make_fixture(root: &Path) {
    write_file(&root.join("runtime.bin"), "runtime-binary-data");
    write_file(&root.join("bin/app.dat"), "internal asset data");
    write_file(
        &root.join("src/main.c"),
        "int level_score(int level){ return level * 100; }\n",
    );
    write_file(&root.join("debug/app.pdb"), "synthetic pdb placeholder");
    write_file(
        &root.join("app.js.map"),
        r#"{"version":3,"sources":["src/app.js"],"sourcesContent":["const RATE = 0.15; function calc(x){return x*RATE;}"],"mappings":""}"#,
    );
    write_file(
        &root.join("config/dev.json"),
        r#"{"environment":"development","demoMarker":"DEMO_ONLY_NOT_A_REAL_SECRET_0000"}"#,
    );
    write_file(
        &root.join("docs/dev-notes.md"),
        "# internal notes\nSecret sauce: tier constants.\n",
    );
    write_file(
        &root.join("assets/private-design.dat"),
        "NREA-PRIVATE-DESIGN-PLACEHOLDER",
    );
}

fn make_tasks(path: &Path) {
    write_file(
        path,
        r#"{
          "schema_version": "1.0",
          "name": "extra-suite",
          "description": "security extra tasks",
          "tasks": [
            {"id":"T1","description":"source present","type":"source_extension","extensions":[".c"]},
            {"id":"T2","description":"pdb present","type":"file_glob","globs":["**/*.pdb"]},
            {"id":"T3","description":"design notes marker","type":"marker","marker":"Secret sauce"},
            {"id":"T4","description":"private asset","type":"file_glob","globs":["**/*private-design*"]},
            {"id":"T5","description":"runtime present","type":"file_glob","globs":["**/runtime.bin"]}
          ]
        }"#,
    );
}

fn non_metadata_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            if p.is_dir() {
                walk(&p, root, out);
            } else {
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if !rel.contains('/') && rel.starts_with("nrea-") {
                    continue;
                }
                out.push(rel);
            }
        }
    }
    walk(root, root, &mut out);
    out.sort();
    out
}

#[cfg(windows)]
fn make_dir_link(link: &Path, target: &Path) -> bool {
    Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            link.to_str().unwrap(),
            target.to_str().unwrap(),
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn make_dir_link(link: &Path, target: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn remove_dir_link(link: &Path) {
    let _ = fs::remove_dir(link);
}

#[cfg(not(windows))]
fn remove_dir_link(link: &Path) {
    let _ = fs::remove_file(link);
}

#[test]
fn bounded_content_read_ignores_marker_beyond_limit() {
    let t = TempDir::new("bounded-read");
    let rel = t.path.join("release");
    // The secret and architecture markers sit well beyond the 16-byte read limit.
    // The secret-like value is assembled at runtime so the public repository never contains a literal.
    let secret_value = ["ABCDEFGHIJKLMNOP", "1234"].concat();
    let content = format!(
        "padding-padding-padding-padding api_key = \"{secret_value}\"\nlet isPremium = true;\n"
    );
    assert!(content.len() > 16);
    write_file(&rel.join("runtime.txt"), &content);

    let policy_path = t.path.join("policy-small-read.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Standard);
    p.limits.max_file_read_bytes = 16;
    write_file(&policy_path, &p.to_pretty_json());

    let scan_json = t.path.join("scan.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--json",
        scan_json.to_str().unwrap(),
    ]);
    // External gitleaks (when installed) may report its own finding beyond the builtin
    // read limit, so exit code 1 is acceptable; the built-in scanner must stay bounded.
    assert!(
        matches!(out.status.code(), Some(0) | Some(1)),
        "unexpected scan exit code: {:?}",
        out.status.code()
    );
    let report = load_json(&scan_json);
    // The content past the read limit was never inspected, so the scan must not
    // claim to be complete (it used to, which hid uninspected content).
    assert_eq!(report["completeness"]["complete"], false);
    let skipped = report["completeness"]["skipped"].as_array().unwrap();
    assert!(skipped.iter().any(|s| s["path"] == "runtime.txt"
        && s["reason"]
            .as_str()
            .unwrap_or("")
            .contains("exceeds max_file_read_bytes")));
    assert_eq!(report["files_scanned"], 1);
    let findings = report["findings"].as_array().unwrap();
    assert!(
        !findings.iter().any(|f| {
            let path = f["path"].as_str().unwrap_or("");
            let rule = f["rule_id"].as_str().unwrap_or("");
            path == "runtime.txt" && (rule.starts_with("NREA-SEC") || rule.starts_with("NREA-ARCH"))
        }),
        "unread marker content produced builtin secret/architecture findings: {findings:?}"
    );
    assert!(report["assets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["path"] == "runtime.txt"));

    // Control: with a larger read limit the same markers are detected, proving
    // the bounded read (not a missing pattern) is what suppressed them.
    let policy_big = t.path.join("policy-big-read.json");
    let mut p2 = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Standard);
    p2.limits.max_file_read_bytes = 4096;
    write_file(&policy_big, &p2.to_pretty_json());
    let scan_big = t.path.join("scan-big.json");
    let _ = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy_big.to_str().unwrap(),
        "--json",
        scan_big.to_str().unwrap(),
    ]);
    let big = load_json(&scan_big);
    let big_rules: Vec<String> = big["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["path"] == "runtime.txt")
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        big_rules.iter().any(|r| r == "NREA-SEC-004"),
        "expected secret finding with larger read limit, got {big_rules:?}"
    );
    assert!(
        big_rules.iter().any(|r| r == "NREA-ARCH-001"),
        "expected architecture finding with larger read limit, got {big_rules:?}"
    );
}

#[test]
fn max_total_bytes_truncates_scan_and_protect_refuses_partial_release() {
    let t = TempDir::new("total-bytes");
    let rel = t.path.join("release");
    make_fixture(&rel);

    let policy_path = t.path.join("policy.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Standard);
    p.limits.max_total_bytes = 8;
    write_file(&policy_path, &p.to_pretty_json());

    let scan_json = t.path.join("scan.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--json",
        scan_json.to_str().unwrap(),
    ]);
    let _ = out;
    let report = load_json(&scan_json);
    assert_eq!(report["completeness"]["complete"], false);
    let skipped = report["completeness"]["skipped"].as_array().unwrap();
    assert!(
        !skipped.is_empty(),
        "truncated scan must list skipped items"
    );
    assert!(skipped.iter().any(|s| s["reason"]
        .as_str()
        .unwrap_or("")
        .contains("max total bytes")));
    assert!(report["completeness"]["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n.as_str().unwrap_or("").contains("limits")));
    assert!(
        report["files_scanned"].as_u64().unwrap() < 8,
        "truncated scan should not have walked the whole fixture"
    );

    let out_dir = t.path.join("out");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "protect must refuse a truncated walk"
    );
    // No partial release may be produced.
    if out_dir.exists() {
        let entries: Vec<_> = fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(
            entries.is_empty(),
            "protect left partial release files after refusing: {entries:?}"
        );
    }
    assert!(!t.path.join("out-private").exists());
}

#[test]
fn custom_policy_actions_and_audit_sign_key_refusal() {
    let t = TempDir::new("custom-policy");
    let rel = t.path.join("release");
    make_fixture(&rel);
    write_file(
        &rel.join("runtime.bak"),
        "backup data that should be removed",
    );

    let policy_path = t.path.join("custom-policy.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Custom);
    p.protect.remove_prohibited_globs = vec!["**/*.bak".into()];
    p.protect.archive_sensitive_assets = false;
    write_file(&policy_path, &p.to_pretty_json());

    let out_dir = t.path.join("out");
    let protect_json = t.path.join("protect.json");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--json",
        protect_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));

    // .bak removed by policy glob even though no builtin finding matched it.
    assert!(!out_dir.join("runtime.bak").exists());
    // Sensitive asset kept because archive_sensitive_assets is false.
    assert!(out_dir.join("assets/private-design.dat").is_file());
    assert!(!t
        .path
        .join("out-private/assets/private-design.dat")
        .exists());
    assert!(out_dir.join("runtime.bin").is_file());
    assert!(!out_dir.join("src/main.c").exists());

    let pr = load_json(&protect_json);
    assert!(pr["actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["kind"] == "remove" && a["path"] == "runtime.bak" && a["status"] == "applied"));

    // Manifest lists exactly the copied non-metadata files.
    let manifest = load_json(&out_dir.join("nrea-manifest.json"));
    let manifest_paths: Vec<String> = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(manifest_paths, non_metadata_files(&out_dir));
    assert_eq!(
        manifest["file_count"].as_u64().unwrap(),
        manifest_paths.len() as u64
    );

    let verify_json = t.path.join("verify.json");
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        verify_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let v = load_json(&verify_json);
    assert_eq!(v["ok"], true);
    assert_eq!(
        v["files_expected"].as_u64().unwrap(),
        manifest_paths.len() as u64
    );
    assert_eq!(v["files_verified"], v["files_expected"]);
    assert_eq!(v["files_missing"], 0);
    assert_eq!(v["files_modified"], 0);
    assert_eq!(v["files_unexpected"], 0);

    // Audit profile has write_manifest=false, so --sign-key must be refused.
    let key = t.path.join("key.json");
    assert_eq!(
        run(&["keygen", "--out", key.to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );
    let audit_out = t.path.join("audit-signed-out");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        audit_out.to_str().unwrap(),
        "--profile",
        "audit",
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!audit_out.exists());
}

#[test]
fn manifest_and_signature_edge_cases() {
    let t = TempDir::new("manifest-edges");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let key = t.path.join("key.json");
    let pub_json = t.path.join("pub.json");
    assert_eq!(
        run(&[
            "keygen",
            "--out",
            key.to_str().unwrap(),
            "--public-out",
            pub_json.to_str().unwrap()
        ])
        .status
        .code(),
        Some(0)
    );
    let pub_hex = load_json(&pub_json)["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(pub_hex.len(), 64);

    let out_dir = t.path.join("out");
    assert_eq!(
        run(&[
            "protect",
            rel.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );

    // Raw 64-char hex public key is accepted by verify --public-key.
    let vj = t.path.join("verify.json");
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--public-key",
        &pub_hex,
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let v = load_json(&vj);
    assert_eq!(v["ok"], true);
    assert_eq!(v["signature_ok"], true);
    assert_eq!(v["signature_trusted"], true);

    // Malformed --public-key must fail closed: no panic, exit 1, ok=false,
    // signature_trusted=false, and a signature_invalid issue recorded.
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--public-key",
        "not-a-valid-key",
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert_eq!(v["signature_trusted"], false);
    assert!(v["issues"].as_array().unwrap().iter().any(|i| {
        i["kind"] == "signature_invalid"
            && i["detail"]
                .as_str()
                .unwrap_or("")
                .contains("trusted public key")
    }));

    // Tampered manifest sha => modified file + invalid signature.
    let manifest_path = out_dir.join("nrea-manifest.json");
    let manifest_original = fs::read(&manifest_path).unwrap();
    let mut manifest: Value = serde_json::from_slice(&manifest_original).unwrap();
    {
        let files = manifest["files"].as_array_mut().unwrap();
        let rec = files
            .iter_mut()
            .find(|f| f["path"] == "runtime.bin")
            .expect("runtime.bin in manifest");
        let mut sha = rec["sha256"].as_str().unwrap().to_string();
        let replacement = if sha.starts_with('a') { "b" } else { "a" };
        sha.replace_range(0..1, replacement);
        rec["sha256"] = Value::String(sha);
    }
    write_json(&manifest_path, &manifest);
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--public-key",
        &pub_hex,
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert_eq!(v["files_modified"], 1);
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["kind"] == "modified" && i["path"] == "runtime.bin"));
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["kind"] == "signature_invalid"));
    fs::write(&manifest_path, &manifest_original).unwrap();

    // Unsupported signature algorithm => verification fails.
    let sig_path = out_dir.join("nrea-manifest.sig.json");
    let sig_original = fs::read(&sig_path).unwrap();
    let mut sig: Value = serde_json::from_slice(&sig_original).unwrap();
    sig["algorithm"] = Value::String("rsa-pss-sha256".into());
    write_json(&sig_path, &sig);
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--public-key",
        &pub_hex,
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert_eq!(v["signature_ok"], false);
    assert!(v["issues"].as_array().unwrap().iter().any(|i| {
        i["kind"] == "signature_invalid"
            && i["detail"]
                .as_str()
                .unwrap_or("")
                .contains("unsupported signature algorithm")
    }));
    fs::write(&sig_path, &sig_original).unwrap();

    // Malformed public key inside the signature envelope => verification fails.
    let mut sig_bad_key: Value = serde_json::from_slice(&sig_original).unwrap();
    sig_bad_key["public_key"] = Value::String("not-hex".into());
    write_json(&sig_path, &sig_bad_key);
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--public-key",
        &pub_hex,
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert_eq!(v["signature_ok"], false);
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["kind"] == "signature_invalid"));
    fs::write(&sig_path, &sig_original).unwrap();

    // Manifest with an unsafe relative path must not read outside the root.
    let out2 = t.path.join("out-unsigned");
    assert_eq!(
        run(&[
            "protect",
            rel.to_str().unwrap(),
            "--output",
            out2.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );
    let outside_content = "outside payload\n";
    let outside_path = t.path.join("outside.txt");
    write_file(&outside_path, outside_content);
    let manifest2_path = out2.join("nrea-manifest.json");
    let mut manifest2 = load_json(&manifest2_path);
    let sha = nrea_core::fsutil::sha256_bytes(outside_content.as_bytes());
    manifest2["files"].as_array_mut().unwrap().push(json!({
        "path": "../outside.txt",
        "size": outside_content.len(),
        "sha256": sha,
    }));
    manifest2["file_count"] = json!(manifest2["files"].as_array().unwrap().len());
    manifest2["total_bytes"] = json!(manifest2["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["size"].as_u64().unwrap())
        .sum::<u64>());
    write_json(&manifest2_path, &manifest2);
    let out = run(&[
        "verify",
        out2.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert_eq!(v["files_missing"], 1);
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["kind"] == "missing" && i["path"] == "../outside.txt"));
    assert_eq!(
        v["files_verified"].as_u64().unwrap(),
        v["files_expected"].as_u64().unwrap() - 1
    );
    assert_eq!(fs::read_to_string(&outside_path).unwrap(), outside_content);
}

#[test]
fn depth_limits_and_output_traversal() {
    let t = TempDir::new("depth-traversal");
    let policy_path = t.path.join("policy-depth.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Standard);
    p.limits.max_depth = 3;
    write_file(&policy_path, &p.to_pretty_json());

    // Depth 3 directories succeed.
    let shallow = t.path.join("shallow");
    write_file(&shallow.join("a/b/c/deep.txt"), "deep data");
    let shallow_json = t.path.join("shallow.json");
    let _ = run(&[
        "scan",
        shallow.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--json",
        shallow_json.to_str().unwrap(),
    ]);
    let report = load_json(&shallow_json);
    assert_eq!(report["completeness"]["complete"], true);
    assert_eq!(report["files_scanned"], 1);
    assert!(report["assets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["path"] == "a/b/c/deep.txt"));

    // Exceeding max_depth truncates and marks the report incomplete.
    let deep = t.path.join("deep");
    write_file(&deep.join("a/b/c/d/too-deep.txt"), "too deep");
    let deep_json = t.path.join("deep.json");
    let _ = run(&[
        "scan",
        deep.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--json",
        deep_json.to_str().unwrap(),
    ]);
    let report = load_json(&deep_json);
    assert_eq!(report["completeness"]["complete"], false);
    assert_eq!(report["files_scanned"], 0);
    let skipped = report["completeness"]["skipped"].as_array().unwrap();
    assert!(skipped.iter().any(
        |s| s["path"] == "a/b/c/d" && s["reason"].as_str().unwrap_or("").contains("max depth")
    ));

    // Output pointing at the parent of the source (traversal escape) is refused.
    let work = t.path.join("work");
    let rel = work.join("release");
    make_fixture(&rel);
    let before_work = snapshot_tree(&work);
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        work.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(before_work, snapshot_tree(&work));
    let traversal_output = rel.join("..");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        traversal_output.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(before_work, snapshot_tree(&work));
}

#[test]
fn sarif_conversion_preserves_findings_without_repeating_evidence() {
    let temp = TempDir::new("sarif-uri");
    let release = temp.path.join("release");
    make_fixture(&release);
    let input = temp.path.join("scan.json");
    let output = temp.path.join("report.sarif");
    let scan = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        input.to_str().unwrap(),
    ]);
    assert_eq!(scan.status.code(), Some(1));
    let mut report = load_json(&input);
    let findings = report["findings"].as_array_mut().unwrap();
    assert!(findings.len() >= 2);
    findings[0]["path"] = json!("src/δ #1%20.c");
    findings[0]["evidence"] = json!("unique-marker");
    findings[1]["path"] = json!("../outside.c");
    write_json(&input, &report);
    let conversion = run(&[
        "report",
        "--input",
        input.to_str().unwrap(),
        "--format",
        "sarif",
        "--output",
        output.to_str().unwrap(),
    ]);
    assert!(conversion.status.success());
    let sarif = load_json(&output);
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(results.len(), findings.len());
    for (result, finding) in results.iter().zip(findings) {
        assert_eq!(result["properties"]["findingId"], finding["id"]);
        assert_eq!(result["ruleId"], finding["rule_id"]);
        assert_eq!(
            result["message"]["text"],
            format!(
                "{} | Evidence: {} | Remediation: {}",
                finding["title"].as_str().unwrap(),
                finding["evidence"].as_str().unwrap(),
                finding["remediation"].as_str().unwrap()
            )
        );
    }
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/%CE%B4%20%231%2520.c"
    );
    assert!(results[1].get("locations").is_none());
    assert_eq!(results[1]["properties"]["locationOmitted"], true);
}

#[test]
fn report_conversions_and_escaping() {
    let t = TempDir::new("report-convert");
    let rel = t.path.join("release");
    make_fixture(&rel);

    let scan_json = t.path.join("scan.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--json",
        scan_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let original = load_json(&scan_json);
    assert_eq!(original["schema_version"], "1.0");

    let sarif_out = t.path.join("report.sarif");
    let out = run(&[
        "report",
        "--input",
        scan_json.to_str().unwrap(),
        "--format",
        "sarif",
        "--output",
        sarif_out.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let sarif = load_json(&sarif_out);
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    let json_out = t.path.join("report.json");
    let out = run(&[
        "report",
        "--input",
        scan_json.to_str().unwrap(),
        "--format",
        "json",
        "--output",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let converted = load_json(&json_out);
    assert_eq!(converted["schema_version"], original["schema_version"]);
    assert_eq!(converted["root_label"], original["root_label"]);
    assert_eq!(converted["profile"], original["profile"]);
    assert_eq!(
        converted["findings"].as_array().unwrap().len(),
        original["findings"].as_array().unwrap().len()
    );

    let bad_out = t.path.join("bad.out");
    let out = run(&[
        "report",
        "--input",
        scan_json.to_str().unwrap(),
        "--format",
        "xml",
        "--output",
        bad_out.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!bad_out.exists());

    // HTML conversion escapes dynamic policy keywords.
    let rel2 = t.path.join("release-escape");
    write_file(
        &rel2.join("runtime.txt"),
        "contains <script>alert(1)</script> marker",
    );
    let policy_path = t.path.join("policy-escape.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Audit);
    p.architecture.keywords = vec!["<script>alert(1)</script>".into()];
    p.scan.architecture_keywords = p.architecture.keywords.clone();
    write_file(&policy_path, &p.to_pretty_json());
    let escape_scan = t.path.join("escape-scan.json");
    let out = run(&[
        "scan",
        rel2.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--json",
        escape_scan.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let escape_html = t.path.join("escape.html");
    let out = run(&[
        "report",
        "--input",
        escape_scan.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        escape_html.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let html = fs::read_to_string(&escape_html).unwrap();
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(!html.contains("contains <script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[test]
fn ai_shield_edge_cases() {
    let t = TempDir::new("ai-edges");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let tasks = t.path.join("tasks.json");
    make_tasks(&tasks);

    // Without --protected, protected fields are null.
    let no_prot = t.path.join("ai-no-prot.json");
    let out = run(&[
        "ai",
        "benchmark",
        rel.to_str().unwrap(),
        "--tasks",
        tasks.to_str().unwrap(),
        "--json",
        no_prot.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let r = load_json(&no_prot);
    assert!(r["protected_label"].is_null());
    assert!(r["protected_artifact_sha256"].is_null());
    assert!(r["summary"]["protected_exposed"].is_null());
    assert!(r["summary"]["protected_success_rate"].is_null());
    assert!(r["summary"]["exposure_reduction_tasks"].is_null());
    assert_eq!(r["summary"]["baseline_exposed"], 5);
    for task in r["tasks"].as_array().unwrap() {
        assert!(task["protected"].is_null());
    }

    // Missing tasks file => usage/IO error exit 2.
    let out = run(&[
        "ai",
        "benchmark",
        rel.to_str().unwrap(),
        "--tasks",
        t.path.join("missing-tasks.json").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("tasks file not found"));

    // Prepare a protected artifact.
    let out_dir = t.path.join("out");
    assert_eq!(
        run(&[
            "protect",
            rel.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(0)
    );

    // AI scan on the clean protected artifact exits 0.
    let ai_scan_json = t.path.join("ai-scan.json");
    let out = run(&[
        "ai",
        "scan",
        out_dir.to_str().unwrap(),
        "--tasks",
        tasks.to_str().unwrap(),
        "--json",
        ai_scan_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let scan = load_json(&ai_scan_json);
    assert_eq!(scan["summary"]["findings_total"], 0);
    assert!(scan["findings"].as_array().unwrap().is_empty());

    // `ai compare` alias matches `ai benchmark --protected`.
    let bench_json = t.path.join("ai-bench.json");
    let out = run(&[
        "ai",
        "benchmark",
        rel.to_str().unwrap(),
        "--protected",
        out_dir.to_str().unwrap(),
        "--tasks",
        tasks.to_str().unwrap(),
        "--json",
        bench_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let cmp_json = t.path.join("ai-compare.json");
    let out = run(&[
        "ai",
        "compare",
        rel.to_str().unwrap(),
        out_dir.to_str().unwrap(),
        "--tasks",
        tasks.to_str().unwrap(),
        "--json",
        cmp_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let bench = load_json(&bench_json);
    let cmp = load_json(&cmp_json);
    for key in [
        "suite_name",
        "tasks_file_sha256",
        "baseline_label",
        "baseline_artifact_sha256",
        "protected_label",
        "protected_artifact_sha256",
    ] {
        assert_eq!(cmp[key], bench[key], "mismatch in {key}");
    }
    assert_eq!(cmp["summary"], bench["summary"]);
    assert_eq!(cmp["tasks"], bench["tasks"]);
    assert_eq!(cmp["summary"]["protected_exposed"], 1);
    assert_eq!(cmp["summary"]["exposure_reduction_tasks"], 4);
}

#[test]
fn dry_run_audit_profile_plans_no_actions() {
    let t = TempDir::new("dry-audit");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let before = snapshot_tree(&rel);
    let out_dir = t.path.join("out");
    let dry_json = t.path.join("dry.json");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--profile",
        "audit",
        "--dry-run",
        "--json",
        dry_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!out_dir.exists());
    assert!(!t.path.join("out-private").exists());
    assert_eq!(before, snapshot_tree(&rel));
    let report = load_json(&dry_json);
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["profile"], "audit");
    assert!(report["actions"].as_array().unwrap().is_empty());
    assert_eq!(report["manifest_written"], false);
    assert_eq!(report["manifest_signed"], false);
}

#[test]
fn nested_junction_or_symlink_is_skipped_and_not_copied() {
    let t = TempDir::new("junction");
    let rel = t.path.join("release");
    write_file(&rel.join("runtime.bin"), "runtime-binary-data");
    write_file(&rel.join("sub/keep.txt"), "keep me");
    let outside = t.path.join("outside");
    write_file(
        &outside.join("outside-secret.c"),
        "int outside_secret(void) { return 1; }\n",
    );
    let link = rel.join("sub/linked-outside");
    if !make_dir_link(&link, &outside) {
        return;
    }

    let scan_json = t.path.join("scan.json");
    let scan_out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--json",
        scan_json.to_str().unwrap(),
    ]);
    let report = load_json(&scan_json);
    let out_dir = t.path.join("out");
    let protect_out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
    ]);
    let out_files = if out_dir.exists() {
        non_metadata_files(&out_dir)
    } else {
        Vec::new()
    };
    remove_dir_link(&link);
    assert!(
        outside.join("outside-secret.c").is_file(),
        "removing the link must not touch the outside target"
    );

    assert_eq!(
        scan_out.status.code(),
        Some(0),
        "outside source must not be followed"
    );
    let assets = report["assets"].as_array().unwrap();
    assert!(!assets.iter().any(|a| {
        let p = a["path"].as_str().unwrap_or("");
        p.contains("linked-outside") || p.contains("outside-secret")
    }));
    let skipped = report["completeness"]["skipped"].as_array().unwrap();
    assert!(skipped.iter().any(|s| {
        s["path"] == "sub/linked-outside"
            && s["reason"]
                .as_str()
                .unwrap_or("")
                .contains("symlink or reparse point")
    }));
    assert_eq!(protect_out.status.code(), Some(0));
    assert!(!out_files
        .iter()
        .any(|p| p.contains("linked-outside") || p.contains("outside-secret")));
    assert!(out_files.iter().any(|p| p == "sub/keep.txt"));
}

#[test]
fn benchmark_nonzero_command_fails_gate() {
    let t = TempDir::new("bench-fail");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let bench_json = t.path.join("bench.json");
    let cmd = format!("\"{}\" not-a-real-subcommand", nrea_bin().display());
    let out = run(&[
        "benchmark",
        rel.to_str().unwrap(),
        "--command",
        &cmd,
        "--runs",
        "1",
        "--json",
        bench_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let bench = load_json(&bench_json);
    let functional = &bench["functional"];
    assert_eq!(functional["measurement"], "MEASURED");
    assert_eq!(functional["passed"], 0);
    assert!(functional["failed"].as_u64().unwrap() > 0);
    assert_eq!(functional["runs"], 1);
    assert!(functional["exit_codes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c.as_i64().unwrap() != 0));
}

#[test]
fn private_dir_inside_source_is_refused_without_touching_source() {
    let t = TempDir::new("privatesrc");
    let rel = t.path.join("release");
    write_file(&rel.join("runtime.bin"), "runtime");
    write_file(&rel.join("debug/app.pdb"), "pdb placeholder");
    write_file(&rel.join("src/main.c"), "int main(){return 0;}\n");
    let before = snapshot_tree(&rel);
    let out_dir = t.path.join("out");
    let inside_source = rel.join("private-archive");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--private-dir",
        inside_source.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!inside_source.exists());
    assert!(!out_dir.exists());
    assert_eq!(before, snapshot_tree(&rel));
}

#[test]
fn manifest_size_limit_and_empty_manifest_are_rejected() {
    let t = TempDir::new("manifestlimits");
    let rel = t.path.join("release");
    write_file(&rel.join("runtime.bin"), "runtime");
    let out_dir = t.path.join("out");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let vj = t.path.join("v.json");
    let manifest_path = out_dir.join("nrea-manifest.json");
    let original = fs::read(&manifest_path).unwrap();

    // Empty manifest must produce an explicit manifest_invalid issue.
    fs::write(&manifest_path, b"").unwrap();
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert!(v["issues"].as_array().unwrap().iter().any(|i| {
        i["kind"] == "manifest_invalid" && i["detail"].as_str().unwrap_or("").contains("empty")
    }));

    // Oversized manifest (> 16 MiB) must be rejected by the bounded reader.
    fs::write(&manifest_path, vec![b' '; 16 * 1024 * 1024 + 16]).unwrap();
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert!(v["issues"].as_array().unwrap().iter().any(|i| {
        i["kind"] == "manifest_invalid" && i["detail"].as_str().unwrap_or("").contains("size limit")
    }));

    fs::write(&manifest_path, original).unwrap();
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn truncated_verify_walk_fails_closed() {
    let t = TempDir::new("verifytrunc");
    let rel = t.path.join("release");
    write_file(&rel.join("runtime.bin"), "runtime");
    let policy_path = t.path.join("policy.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Standard);
    p.limits.max_depth = 2;
    write_file(&policy_path, &p.to_pretty_json());
    let out_dir = t.path.join("out");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    // Add an unexpected file deeper than max_depth=2: verification must NOT report ok.
    write_file(&out_dir.join("a/b/c/hidden.bin"), "hidden payload");
    let vj = t.path.join("v.json");
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| { i["kind"] == "verification_incomplete" }));
}

#[test]
fn relative_output_inside_source_is_refused() {
    let t = TempDir::new("relbound");
    let rel = t.path.join("release");
    write_file(&rel.join("runtime.bin"), "runtime");
    write_file(&rel.join("debug/app.pdb"), "pdb");
    // Run from inside the source with a relative --output: must be refused.
    let out = Command::new(nrea_bin())
        .current_dir(&rel)
        .args(["protect", ".", "--output", "out"])
        .output()
        .expect("run nrea");
    assert_eq!(out.status.code(), Some(2));
    assert!(!rel.join("out").exists());
    assert!(!rel.join("out-private").exists());
}

#[test]
fn relative_mapping_dir_inside_output_is_refused() {
    let t = TempDir::new("relmap");
    let rel = t.path.join("release");
    write_file(&rel.join("app.js"), "module.exports = { x: 1 };\n");
    let out_dir = t.path.join("out");
    // --output absolute, --mapping-dir relative pointing inside that output.
    let out = Command::new(nrea_bin())
        .current_dir(&t.path)
        .args([
            "harden",
            rel.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--adapter",
            "js-terser",
            "--target",
            "app.js",
            "--mapping-dir",
            "out/private",
        ])
        .output()
        .expect("run nrea");
    assert_eq!(out.status.code(), Some(2));
    assert!(!out_dir.exists());
}

#[test]
fn custom_metadata_prefix_is_rejected() {
    let t = TempDir::new("prefix");
    let rel = t.path.join("release");
    write_file(&rel.join("runtime.bin"), "runtime");
    let policy = t.path.join("policy.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Standard);
    p.protect.metadata_prefix = "custom-".into();
    write_file(&policy, &p.to_pretty_json());
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        t.path.join("out").to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!t.path.join("out").exists());
}
