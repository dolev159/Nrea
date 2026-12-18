use serde_json::Value;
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
        let path =
            std::env::temp_dir().join(format!("nrea-it-{}-{}-{}", tag, std::process::id(), nanos));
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

fn required_report_keys() -> Vec<String> {
    let schema_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("schemas")
        .join("report.schema.json");
    let schema = load_json(&schema_path);
    schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn scan_detects_exposures_and_report_contract() {
    let t = TempDir::new("scan");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let json_out = t.path.join("report.json");
    let sarif_out = t.path.join("report.sarif");
    let html_out = t.path.join("report.html");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
        "--sarif",
        sarif_out.to_str().unwrap(),
        "--html",
        html_out.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "high findings should fail standard gate"
    );
    let report = load_json(&json_out);
    for key in required_report_keys() {
        assert!(
            report.get(&key).is_some(),
            "report missing required key {key}"
        );
    }
    assert_eq!(report["schema_version"], "1.0");
    assert_eq!(report["completeness"]["complete"], true);
    let rule_ids: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect();
    for expected in [
        "NREA-SRC-001",
        "NREA-DBG-001",
        "NREA-MAP-001",
        "NREA-CFG-001",
        "NREA-DOC-001",
        "NREA-ASSET-001",
    ] {
        assert!(
            rule_ids.iter().any(|r| r == expected),
            "missing rule {expected}"
        );
    }
    let sarif = load_json(&sarif_out);
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());
    let html = fs::read_to_string(&html_out).unwrap();
    assert!(html.contains("Exposure findings"));
    assert!(html.contains("Known limitations"));
    // --fail-on critical must pass when there are no critical findings.
    let out2 = run(&["scan", rel.to_str().unwrap(), "--fail-on", "critical"]);
    assert_eq!(out2.status.code(), Some(0));
}

#[test]
fn html_output_escapes_dynamic_content() {
    let t = TempDir::new("escape");
    let rel = t.path.join("release");
    write_file(
        &rel.join("runtime.txt"),
        "contains <script>alert(1)</script> marker",
    );
    let policy = t.path.join("policy.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Audit);
    p.architecture.keywords = vec!["<script>alert(1)</script>".into()];
    p.scan.architecture_keywords = p.architecture.keywords.clone();
    write_file(&policy, &p.to_pretty_json());
    let html_out = t.path.join("report.html");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--html",
        html_out.to_str().unwrap(),
        "--fail-on",
        "none",
    ]);
    // "none" is not a severity, so the command must fail with a usage error, not crash.
    assert_eq!(out.status.code(), Some(2));
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--html",
        html_out.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let html = fs::read_to_string(&html_out).unwrap();
    assert!(!html.contains("contains <script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[test]
fn dry_run_writes_nothing() {
    let t = TempDir::new("dryrun");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let before = snapshot_tree(&rel);
    let out_dir = t.path.join("out");
    let dry_json = t.path.join("dry.json");
    let dry_html = t.path.join("dry.html");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--dry-run",
        "--json",
        dry_json.to_str().unwrap(),
        "--html",
        dry_html.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("zero output/archive writes")
            && stdout.contains("optional external adapters may use OS temp files")
            && !stdout.contains("zero filesystem writes"),
        "unexpected dry-run wording: {stdout}"
    );
    assert!(!out_dir.exists(), "dry-run created the output directory");
    assert!(
        !t.path.join("out-private").exists(),
        "dry-run created a private archive directory"
    );
    assert_eq!(
        before,
        snapshot_tree(&rel),
        "dry-run modified the source artifact"
    );
    let report = load_json(&dry_json);
    assert_eq!(report["dry_run"], true);
    assert!(
        report["rollback"]
            .as_str()
            .unwrap()
            .contains("optional external scanner adapters"),
        "dry-run rollback must include temp-file caveat: {}",
        report["rollback"]
    );
    assert!(report["actions"].as_array().unwrap().len() >= 5);
    let html = fs::read_to_string(&dry_html).unwrap();
    assert!(html.contains("yes (zero output/archive writes)"));
    assert!(html.contains("optional external scanner adapters"));
    assert!(!html.contains("yes (zero writes)"));
}

#[test]
fn protect_verify_roundtrip_original_unchanged_and_manifest_deterministic() {
    let t = TempDir::new("roundtrip");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let before = snapshot_tree(&rel);
    let out1 = t.path.join("out1");
    let out2 = t.path.join("out2");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out1.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out2.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(before, snapshot_tree(&rel), "source artifact was modified");
    let m1 = fs::read(out1.join("nrea-manifest.json")).unwrap();
    let m2 = fs::read(out2.join("nrea-manifest.json")).unwrap();
    assert_eq!(
        m1, m2,
        "manifest must be deterministic across identical runs"
    );
    assert!(out1.join("runtime.bin").is_file());
    assert!(!out1.join("src/main.c").exists());
    assert!(!out1.join("debug/app.pdb").exists());
    assert!(t.path.join("out1-private/debug/app.pdb").is_file());
    assert!(!out1.join("assets/private-design.dat").exists());
    let verify_json = t.path.join("verify.json");
    let out = run(&[
        "verify",
        out1.to_str().unwrap(),
        "--json",
        verify_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let v = load_json(&verify_json);
    assert_eq!(v["ok"], true);
    assert_eq!(v["files_missing"], 0);
    assert_eq!(v["files_modified"], 0);
    assert_eq!(v["files_unexpected"], 0);
    assert!(v["signature_present"].as_bool() == Some(false));
    let summary = String::from_utf8_lossy(&out.stdout);
    assert!(summary.contains("signature: none"));
    assert!(summary.contains("integrity only"));
}

#[test]
fn protect_refuses_unsafe_outputs() {
    let t = TempDir::new("boundary");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let before = snapshot_tree(&rel);
    // Output inside source must be refused.
    let inside = rel.join("staged");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        inside.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!inside.exists());
    assert_eq!(before, snapshot_tree(&rel));
    // Non-empty output directory must be refused without touching it.
    let nonempty = t.path.join("nonempty");
    write_file(&nonempty.join("keep.txt"), "keep me");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        nonempty.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        fs::read_to_string(nonempty.join("keep.txt")).unwrap(),
        "keep me"
    );
    assert!(!nonempty.join("runtime.bin").exists());
    // Private archive directory inside output must be refused.
    let out_dir = t.path.join("out");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--private-dir",
        out_dir.join("private").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn tampering_is_detected() {
    let t = TempDir::new("tamper");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let out_dir = t.path.join("out");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let vj = t.path.join("v.json");
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));

    // Modified file.
    let original = fs::read(out_dir.join("runtime.bin")).unwrap();
    fs::write(out_dir.join("runtime.bin"), b"tampered").unwrap();
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["files_modified"], 1);
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["kind"] == "modified" && i["path"] == "runtime.bin"));
    fs::write(out_dir.join("runtime.bin"), &original).unwrap();

    // Missing file.
    fs::remove_file(out_dir.join("runtime.bin")).unwrap();
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["files_missing"], 1);
    fs::write(out_dir.join("runtime.bin"), &original).unwrap();

    // Unexpected file.
    fs::write(out_dir.join("extra.bin"), b"unexpected").unwrap();
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["files_unexpected"], 1);
    fs::remove_file(out_dir.join("extra.bin")).unwrap();

    // Restored artifact verifies again.
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn signatures_and_trusted_keys() {
    let t = TempDir::new("sign");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let key = t.path.join("key.json");
    let pubkey = t.path.join("pub.json");
    let out = run(&[
        "keygen",
        "--out",
        key.to_str().unwrap(),
        "--public-out",
        pubkey.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    // Refuse overwriting an existing key.
    let out = run(&["keygen", "--out", key.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    let other_key = t.path.join("other-key.json");
    let other_pub = t.path.join("other-pub.json");
    assert_eq!(
        run(&[
            "keygen",
            "--out",
            other_key.to_str().unwrap(),
            "--public-out",
            other_pub.to_str().unwrap()
        ])
        .status
        .code(),
        Some(0)
    );
    let out_dir = t.path.join("out");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--profile",
        "hardened",
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let vj = t.path.join("v.json");
    // Trusted public key verifies.
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let v = load_json(&vj);
    assert_eq!(v["signature_ok"], true);
    assert_eq!(v["signature_trusted"], true);
    assert!(String::from_utf8_lossy(&out.stdout).contains("signature: valid, trusted"));
    // --require-signature without a trusted public key fails closed: the
    // embedded-key signature is integrity evidence, not publisher authenticity.
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--require-signature",
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert_eq!(v["signature_ok"], true);
    assert!(v["signature_trusted"].is_null());
    let summary = String::from_utf8_lossy(&out.stdout);
    assert!(summary.contains("signature: valid, publisher not trusted"));
    assert!(v["issues"].as_array().unwrap().iter().any(|i| {
        i["kind"] == "signature_untrusted" && i["detail"].as_str().unwrap().contains("embedded key")
    }));
    // Without --require-signature, embedded-key verification remains integrity-only.
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let v = load_json(&vj);
    assert_eq!(v["ok"], true);
    assert!(v["signature_trusted"].is_null());
    let summary = String::from_utf8_lossy(&out.stdout);
    assert!(summary.contains("signature: valid, publisher not trusted"));
    assert!(summary.contains("Pass --public-key"));
    // Wrong trusted key fails.
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--public-key",
        other_pub.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert!(String::from_utf8_lossy(&out.stdout).contains("signature: INVALID"));
    // Signature file tampering fails.
    let sig_path = out_dir.join("nrea-manifest.sig.json");
    let sig_original = fs::read(&sig_path).unwrap();
    let mut sig: Value = serde_json::from_slice(&sig_original).unwrap();
    let mut hexsig = sig["signature"].as_str().unwrap().to_string();
    let first = if hexsig.starts_with('a') { "b" } else { "a" };
    hexsig.replace_range(0..1, first);
    sig["signature"] = Value::String(hexsig);
    fs::write(&sig_path, serde_json::to_string_pretty(&sig).unwrap()).unwrap();
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    fs::write(&sig_path, &sig_original).unwrap();
    // Hardened protect without key is refused before writing output.
    // Standard profile signs when --sign-key is supplied.
    let out_std = t.path.join("out-standard-signed");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_std.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out_std.join("nrea-manifest.sig.json").is_file());
    let out = run(&[
        "verify",
        out_std.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let v = load_json(&vj);
    assert_eq!(v["signature_ok"], true);
    assert_eq!(v["signature_trusted"], true);
    let out_nokey = t.path.join("out-nokey");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_nokey.to_str().unwrap(),
        "--profile",
        "hardened",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!out_nokey.exists());
}

#[test]
fn missing_manifest_is_reported() {
    let t = TempDir::new("nomanifest");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let vj = t.path.join("v.json");
    let out = run(&[
        "verify",
        rel.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&vj);
    assert_eq!(v["manifest_present"], false);
    assert!(String::from_utf8_lossy(&out.stdout).contains("signature: not checked"));
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("staged output containing nrea-manifest.json"));
    assert_eq!(v["ok"], false);
}

#[test]
fn bounded_walk_truncates_and_symlinks_are_not_followed() {
    let t = TempDir::new("bounds");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let policy = t.path.join("policy.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Audit);
    p.limits.max_files = 1;
    write_file(&policy, &p.to_pretty_json());
    let scan_json = t.path.join("scan.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--json",
        scan_json.to_str().unwrap(),
    ]);
    let _ = out;
    let report = load_json(&scan_json);
    assert_eq!(report["completeness"]["complete"], false);
    assert_eq!(report["files_scanned"], 1);
    assert!(!report["completeness"]["skipped"]
        .as_array()
        .unwrap()
        .is_empty());

    // Junction/symlink safety: link to an outside directory must be skipped, never followed.
    let outside = t.path.join("outside");
    write_file(&outside.join("outside-secret.c"), "outside source");
    let link = rel.join("linked-outside");
    #[cfg(windows)]
    let made = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            link.to_str().unwrap(),
            outside.to_str().unwrap(),
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    #[cfg(not(windows))]
    let made = std::os::unix::fs::symlink(&outside, &link).is_ok();
    if made {
        let scan_json2 = t.path.join("scan2.json");
        let _ = run(&[
            "scan",
            rel.to_str().unwrap(),
            "--json",
            scan_json2.to_str().unwrap(),
            "--fail-on",
            "critical",
        ]);
        let report = load_json(&scan_json2);
        let assets = report["assets"].as_array().unwrap();
        assert!(!assets
            .iter()
            .any(|a| a["path"].as_str().unwrap().contains("linked-outside")));
        assert!(report["completeness"]["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["path"] == "linked-outside"));
        let _ = fs::remove_dir(&link);
    }
}

#[test]
fn xml_map_files_are_not_flagged_as_source_maps() {
    let t = TempDir::new("mapxml");
    let rel = t.path.join("release");
    write_file(
        &rel.join("MonoBleedingEdge/etc/mono/2.0/settings.map"),
        "<?xml version=\"1.0\"?><settingsMap><map sectionType=\"x\"/></settingsMap>",
    );
    write_file(
        &rel.join("app.js.map"),
        r#"{"version":3,"sources":["app.js"],"sourcesContent":["const x = 1;"],"mappings":""}"#,
    );
    let json_out = t.path.join("scan.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = load_json(&json_out);
    let map_paths: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "NREA-MAP-001")
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(map_paths, vec!["app.js.map".to_string()]);
}

#[test]
fn policy_ignore_globs_suppresses_findings_with_note() {
    let t = TempDir::new("ignore");
    let rel = t.path.join("release");
    write_file(
        &rel.join("vendor/framework/lib.c"),
        "int vendor(void){return 1;}\n",
    );
    write_file(&rel.join("src/main.c"), "int main(void){return 0;}\n");
    let policy = t.path.join("policy.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Standard);
    p.scan.ignore_globs = vec!["**/vendor/**".into()];
    write_file(&policy, &p.to_pretty_json());
    let json_out = t.path.join("scan.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        policy.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = load_json(&json_out);
    let paths: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    assert!(paths.iter().any(|p| p == "src/main.c"));
    assert!(!paths.iter().any(|p| p.contains("vendor/framework/lib.c")));
    assert!(report["completeness"]["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n.as_str().unwrap().contains("ignore_globs")));
}

#[test]
fn malformed_inputs_fail_cleanly() {
    let t = TempDir::new("malformed");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let bad_policy = t.path.join("bad-policy.json");
    write_file(&bad_policy, "{ not valid json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--policy",
        bad_policy.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let out = run(&["scan", rel.to_str().unwrap(), "--profile", "nope"]);
    assert_eq!(out.status.code(), Some(2));
    let bad_report = t.path.join("bad-report.json");
    write_file(&bad_report, "[]");
    let out = run(&["report", "--input", bad_report.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    let out = run(&[
        "report",
        "--input",
        t.path.join("missing.json").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let out = run(&[
        "protect",
        t.path.join("missing-dir").to_str().unwrap(),
        "--output",
        t.path.join("o").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn compare_benchmark_ai_sbom_doctor_init_report() {
    let t = TempDir::new("features");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let out_dir = t.path.join("out");

    // init
    let init_dir = t.path.join("initdir");
    let out = run(&[
        "init",
        "--dir",
        init_dir.to_str().unwrap(),
        "--profile",
        "standard",
        "--generate-keys",
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(init_dir.join("nrea.policy.json").is_file());
    assert!(init_dir.join("nrea-signing-key.json").is_file());
    let out = run(&["init", "--dir", init_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    let out = run(&["init", "--dir", init_dir.to_str().unwrap(), "--force"]);
    assert_eq!(out.status.code(), Some(0));

    // protect
    let protect_json = t.path.join("protect.json");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--json",
        protect_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let pr = load_json(&protect_json);
    assert_eq!(pr["dry_run"], false);
    assert!(
        pr["after_findings"]["total"].as_u64().unwrap()
            < pr["before_findings"]["total"].as_u64().unwrap()
    );

    // compare
    let compare_json = t.path.join("compare.json");
    let out = run(&[
        "compare",
        rel.to_str().unwrap(),
        out_dir.to_str().unwrap(),
        "--json",
        compare_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let cr = load_json(&compare_json);
    assert!(cr["removed_files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f == "src/main.c"));
    assert!(
        cr["findings_remaining"].as_u64().unwrap() < cr["findings_resolved"].as_u64().unwrap() + 1
    );
    assert_eq!(cr["right_files"].as_u64().unwrap(), 2);

    // benchmark with the nrea binary itself as a quick functional smoke test
    let bench_json = t.path.join("bench.json");
    let cmd = format!("\"{}\" --version", nrea_bin().display());
    let out = run(&[
        "benchmark",
        out_dir.to_str().unwrap(),
        "--command",
        &cmd,
        "--runs",
        "2",
        "--timeout-secs",
        "60",
        "--json",
        bench_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let br = load_json(&bench_json);
    assert_eq!(br["functional"]["passed"], 2);
    assert_eq!(br["functional"]["measurement"], "MEASURED");
    if br["memory_peak_kb"].is_number() {
        assert!(br["memory_measurement"]
            .as_str()
            .unwrap()
            .starts_with("MEASURED"));
    } else {
        assert_eq!(br["memory_measurement"], "NOT MEASURED");
    }

    // AI Shield tasks + benchmark + scan
    let tasks_path = t.path.join("tasks.json");
    write_file(
        &tasks_path,
        r#"{
          "schema_version": "1.0",
          "name": "temp-suite",
          "description": "temp tasks",
          "tasks": [
            {"id":"T1","description":"source present","type":"source_extension","extensions":[".c"]},
            {"id":"T2","description":"pdb present","type":"file_glob","globs":["**/*.pdb"]},
            {"id":"T3","description":"design notes marker","type":"marker","marker":"Secret sauce"},
            {"id":"T4","description":"private asset","type":"file_glob","globs":["**/*private-design*"]},
            {"id":"T5","description":"runtime present","type":"file_glob","globs":["**/runtime.bin"]}
          ]
        }"#,
    );
    let ai_json = t.path.join("ai.json");
    let out = run(&[
        "ai",
        "benchmark",
        rel.to_str().unwrap(),
        "--protected",
        out_dir.to_str().unwrap(),
        "--tasks",
        tasks_path.to_str().unwrap(),
        "--json",
        ai_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let ai = load_json(&ai_json);
    assert_eq!(ai["summary"]["total_tasks"], 5);
    assert_eq!(ai["summary"]["baseline_exposed"], 5);
    assert_eq!(ai["summary"]["protected_exposed"], 1);
    assert_eq!(ai["summary"]["exposure_reduction_tasks"], 4);
    assert_eq!(ai["summary"]["model_runs"], "NOT MEASURED");
    assert!(ai["tasks"][0]["task_sha256"].as_str().unwrap().len() == 64);

    let ai_scan_json = t.path.join("ai-scan.json");
    let out = run(&[
        "ai",
        "scan",
        rel.to_str().unwrap(),
        "--tasks",
        tasks_path.to_str().unwrap(),
        "--json",
        ai_scan_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let shield = load_json(&ai_scan_json);
    assert_eq!(shield["summary"]["shipped_source_files"], 1);
    assert!(!shield["recommendations"].as_array().unwrap().is_empty());

    // sbom
    let sbom_json = t.path.join("sbom.json");
    let out = run(&[
        "sbom",
        out_dir.to_str().unwrap(),
        "--output",
        sbom_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let sbom = load_json(&sbom_json);
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    assert!(!sbom["components"].as_array().unwrap().is_empty());

    // doctor
    let doctor_json = t.path.join("doctor.json");
    let out = run(&["doctor", "--json", doctor_json.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let doc = load_json(&doctor_json);
    assert!(doc["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["detail"].as_str().unwrap().contains("UNKNOWN")));

    // report conversion from stored scan JSON
    let scan_json = t.path.join("scan.json");
    let _ = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--json",
        scan_json.to_str().unwrap(),
        "--html",
        t.path.join("direct.html").to_str().unwrap(),
    ]);
    let report_html = t.path.join("report-from-json.html");
    let out = run(&[
        "report",
        "--input",
        scan_json.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        report_html.to_str().unwrap(),
        "--protect",
        protect_json.to_str().unwrap(),
        "--compare",
        compare_json.to_str().unwrap(),
        "--benchmark",
        bench_json.to_str().unwrap(),
        "--ai",
        ai_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let html = fs::read_to_string(&report_html).unwrap();
    assert!(html.contains("Protection actions"));
    assert!(html.contains("Before / after comparison"));
    assert!(html.contains("AI Shield"));
    assert!(html.contains("NOT MEASURED"));
}
#[test]
fn benchmark_timeout_secs_accepts_valid_values() {
    let t = TempDir::new("benchtimeoutvalid");
    let rel = t.path.join("release");
    make_fixture(&rel);
    let cmd = format!("\"{}\" --version", nrea_bin().display());
    for timeout in ["1", "3600"] {
        let bench_json = t.path.join(format!("bench-{timeout}.json"));
        let out = run(&[
            "benchmark",
            rel.to_str().unwrap(),
            "--command",
            &cmd,
            "--runs",
            "1",
            "--timeout-secs",
            timeout,
            "--json",
            bench_json.to_str().unwrap(),
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "timeout {timeout} should be accepted; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let br = load_json(&bench_json);
        assert_eq!(br["functional"]["passed"], 1);
        assert_eq!(br["functional"]["measurement"], "MEASURED");
    }
}

#[test]
fn benchmark_timeout_secs_rejects_invalid_values_before_running_command() {
    let t = TempDir::new("benchtimeoutinvalid");
    let rel = t.path.join("release");
    make_fixture(&rel);
    for (idx, timeout) in ["0", "3601", "abc"].iter().enumerate() {
        let marker_dir = t.path.join(format!("marker-{idx}"));
        let bench_json = t.path.join(format!("bench-{idx}.json"));
        let cmd = format!(
            "\"{}\" init --dir \"{}\" --profile standard",
            nrea_bin().display(),
            marker_dir.display()
        );
        let out = run(&[
            "benchmark",
            rel.to_str().unwrap(),
            "--command",
            &cmd,
            "--runs",
            "1",
            "--timeout-secs",
            timeout,
            "--json",
            bench_json.to_str().unwrap(),
        ]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "timeout {timeout} must be rejected by clap; stderr: {stderr}"
        );
        assert!(
            stderr.contains("invalid value")
                && stderr.contains("--timeout-secs")
                && stderr.contains("timeout must be"),
            "expected clap timeout validation error for {timeout}, got: {stderr}"
        );
        assert!(
            !marker_dir.exists(),
            "command ran despite invalid timeout {timeout}"
        );
        assert!(
            !bench_json.exists(),
            "benchmark output written despite invalid timeout {timeout}"
        );
    }
}

#[test]
fn duplicate_key_and_unparseable_json_maps_are_flagged_as_source_maps() {
    let t = TempDir::new("mapdup");
    let rel = t.path.join("release");
    write_file(
        &rel.join("top.js.map"),
        r#"{"version":3,"version":3,"sources":["app.js"],"sourcesContent":["const x = 1;"],"mappings":""}"#,
    );
    write_file(
        &rel.join("nested.js.map"),
        r#"{"version":3,"sources":["app.js"],"mappings":"","x":{"a":1,"a":2}}"#,
    );
    write_file(
        &rel.join("malformed.js.map"),
        r#"{"version":3,"sources":["app.js"]"#,
    );
    fs::write(
        rel.join("bom.js.map"),
        b"\xef\xbb\xbf{\"version\":3,\"sources\":[\"app.js\"],\"sourcesContent\":[\"const x = 1;\"],\"mappings\":\"\"}",
    )
    .unwrap();
    fs::write(
        rel.join("bomdup.js.map"),
        b"\xef\xbb\xbf{\"version\":3,\"version\":3,\"sources\":[\"app.js\"],\"sourcesContent\":[\"const x = 1;\"],\"mappings\":\"\"}",
    )
    .unwrap();
    fs::write(
        rel.join("bommalformed.js.map"),
        b"\xef\xbb\xbf{\"version\":3,",
    )
    .unwrap();
    write_file(
        &rel.join("MonoBleedingEdge/etc/mono/2.0/settings.map"),
        "<?xml version=\"1.0\"?><settingsMap><map sectionType=\"x\"/></settingsMap>",
    );
    let json_out = t.path.join("scan.json");
    let out = run(&[
        "scan",
        rel.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = load_json(&json_out);
    let map_findings: Vec<&Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "NREA-MAP-001")
        .collect();
    let paths: Vec<&str> = map_findings
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        vec![
            "bom.js.map",
            "bomdup.js.map",
            "top.js.map",
            "bommalformed.js.map",
            "malformed.js.map",
            "nested.js.map"
        ]
    );
    let top = map_findings
        .iter()
        .find(|f| f["path"] == "top.js.map")
        .unwrap();
    assert_eq!(top["severity"], "high");
    assert!(top["evidence"]
        .as_str()
        .unwrap()
        .contains("Duplicate JSON object keys"));
    let bom = map_findings
        .iter()
        .find(|f| f["path"] == "bom.js.map")
        .unwrap();
    assert_eq!(bom["severity"], "high");
    let bomdup = map_findings
        .iter()
        .find(|f| f["path"] == "bomdup.js.map")
        .unwrap();
    assert_eq!(bomdup["severity"], "high");
    assert!(bomdup["evidence"]
        .as_str()
        .unwrap()
        .contains("Duplicate JSON object keys"));
    let bommalformed = map_findings
        .iter()
        .find(|f| f["path"] == "bommalformed.js.map")
        .unwrap();
    assert_eq!(bommalformed["severity"], "medium");
    assert!(bommalformed["evidence"]
        .as_str()
        .unwrap()
        .contains("malformed, truncated or invalid encoding"));
}
