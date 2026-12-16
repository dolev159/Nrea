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
            "nrea-assets-it-{}-{}-{}",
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

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn make_fixture(root: &Path) {
    write_file(&root.join("README.txt"), "public readme\n");
    write_file(&root.join("assets/level1.dat"), "internal level data\n");
    write_file(
        &root.join("assets/private-design.dat"),
        "sensitive design data\n",
    );
    write_file(&root.join("config/prod.json"), "{\"mode\":\"prod\"}\n");
}

fn make_release(tag: &str) -> (TempDir, PathBuf) {
    let tmp = TempDir::new(tag);
    let rel = tmp.path.join("release");
    make_fixture(&rel);
    (tmp, rel)
}

fn keygen(tmp: &TempDir, name: &str) -> (PathBuf, PathBuf) {
    let key = tmp.path.join(format!("{name}-key.json"));
    let public = tmp.path.join(format!("{name}-pub.json"));
    let out = run(&[
        "keygen",
        "--out",
        key.to_str().unwrap(),
        "--public-out",
        public.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "keygen failed: {}",
        stderr(&out)
    );
    (key, public)
}

#[test]
fn manifest_and_verify_roundtrip_with_distribution_counts() {
    let (tmp, rel) = make_release("roundtrip");
    let report_path = tmp.path.join("manifest-report.json");
    let out = run(&[
        "assets",
        "manifest",
        rel.to_str().unwrap(),
        "--json",
        report_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "manifest failed: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("asset manifest 'release': 4 assets"));
    let manifest_path = rel.join("nrea-assets.json");
    assert!(manifest_path.is_file());
    let manifest = load_json(&manifest_path);
    assert_eq!(manifest["schema_version"], "1.0");
    assert_eq!(manifest["algorithm"], "sha256");
    assert_eq!(manifest["artifact_label"], "release");
    assert_eq!(manifest["asset_count"], 4);
    let assets = manifest["assets"].as_array().unwrap();
    assert_eq!(assets.len(), 4);
    let paths: Vec<&str> = assets.iter().map(|a| a["path"].as_str().unwrap()).collect();
    assert_eq!(
        paths,
        vec![
            "README.txt",
            "assets/level1.dat",
            "assets/private-design.dat",
            "config/prod.json"
        ]
    );
    let by_path = |p: &str| {
        assets
            .iter()
            .find(|a| a["path"] == p)
            .unwrap_or_else(|| panic!("missing asset {p}"))
    };
    assert_eq!(by_path("README.txt")["sensitivity"], "public");
    assert_eq!(by_path("README.txt")["distribution"], "public");
    assert_eq!(by_path("assets/level1.dat")["sensitivity"], "internal");
    assert_eq!(
        by_path("assets/level1.dat")["distribution"],
        "authenticated"
    );
    assert_eq!(
        by_path("assets/private-design.dat")["sensitivity"],
        "sensitive"
    );
    assert_eq!(
        by_path("assets/private-design.dat")["distribution"],
        "private"
    );
    assert_eq!(by_path("config/prod.json")["sensitivity"], "unknown");
    assert_eq!(by_path("config/prod.json")["distribution"], "authenticated");
    for a in assets {
        assert_eq!(a["sha256"].as_str().unwrap().len(), 64);
        assert!(!a["reason"].as_str().unwrap().is_empty());
    }
    let manifest_text = fs::read_to_string(&manifest_path).unwrap();
    assert!(!manifest_text.contains(&tmp.path.display().to_string()));

    let report = load_json(&report_path);
    assert_eq!(report["asset_count"], 4);
    assert_eq!(report["public_assets"], 1);
    assert_eq!(report["authenticated_assets"], 2);
    assert_eq!(report["private_assets"], 1);
    assert_eq!(report["signed"], false);
    assert_eq!(report["manifest_sha256"].as_str().unwrap().len(), 64);

    let verify_path = tmp.path.join("verify.json");
    let out = run(&[
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--json",
        verify_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "verify failed: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("assets verify 'release': OK"));
    let verify = load_json(&verify_path);
    assert_eq!(verify["present"], true);
    assert_eq!(verify["valid"], true);
    assert_eq!(verify["asset_count"], 4);
    assert_eq!(verify["public_assets"], 1);
    assert_eq!(verify["authenticated_assets"], 2);
    assert_eq!(verify["private_assets"], 1);
    assert_eq!(verify["signature_present"], false);
    assert!(verify["signature_ok"].is_null());
    assert!(verify["signature_trusted"].is_null());
    assert!(verify["issues"].as_array().unwrap().is_empty());
    assert!(!verify["notes"].as_array().unwrap().is_empty());

    // NREA root metadata files are ignored by manifest building and verification.
    write_file(&rel.join("nrea-manifest.json"), "{\"metadata\":true}\n");
    write_file(&rel.join("nrea-provenance.json"), "{\"metadata\":true}\n");
    let out = run(&["assets", "verify", rel.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "verify with metadata failed: {}",
        stderr(&out)
    );
    let out = run(&["assets", "manifest", rel.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "manifest failed: {}",
        stderr(&out)
    );
    let manifest = load_json(&manifest_path);
    assert_eq!(manifest["asset_count"], 4);
    let assets = manifest["assets"].as_array().unwrap();
    assert!(!assets
        .iter()
        .any(|a| a["path"].as_str().unwrap().starts_with("nrea-")));
}

#[test]
fn manifest_output_option_and_determinism_across_runs() {
    let (tmp, rel) = make_release("deterministic");
    let out = run(&["assets", "manifest", rel.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "manifest failed: {}",
        stderr(&out)
    );
    let first = fs::read(rel.join("nrea-assets.json")).unwrap();
    let out = run(&["assets", "manifest", rel.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "manifest failed: {}",
        stderr(&out)
    );
    let second = fs::read(rel.join("nrea-assets.json")).unwrap();
    assert_eq!(first, second, "asset manifest must be deterministic");

    let custom_dir = tmp.path.join("custom-out");
    let custom = custom_dir.join("manifest.json");
    let out = run(&[
        "assets",
        "manifest",
        rel.to_str().unwrap(),
        "--output",
        custom.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "manifest failed: {}",
        stderr(&out)
    );
    assert_eq!(fs::read(&custom).unwrap(), first);
    let manifest = load_json(&custom);
    assert_eq!(manifest["asset_count"], 4);
}

#[test]
fn tamper_missing_and_unexpected_assets_are_detected() {
    let (tmp, rel) = make_release("tamper");
    let out = run(&["assets", "manifest", rel.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "manifest failed: {}",
        stderr(&out)
    );
    let verify_path = tmp.path.join("verify.json");

    // Modified asset.
    write_file(&rel.join("assets/level1.dat"), "tampered level data\n");
    let out = run(&[
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--json",
        verify_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "expected gate failure");
    let verify = load_json(&verify_path);
    assert_eq!(verify["valid"], false);
    assert!(verify["issues"].as_array().unwrap().iter().any(|i| i
        .as_str()
        .unwrap()
        .starts_with("[modified] assets/level1.dat")));
    write_file(&rel.join("assets/level1.dat"), "internal level data\n");

    // Missing asset.
    fs::remove_file(rel.join("README.txt")).unwrap();
    let out = run(&[
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--json",
        verify_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "expected gate failure");
    let verify = load_json(&verify_path);
    assert_eq!(verify["valid"], false);
    assert!(verify["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i.as_str().unwrap().starts_with("[missing] README.txt")));
    write_file(&rel.join("README.txt"), "public readme\n");

    // Unexpected asset.
    write_file(&rel.join("extra.txt"), "unexpected file\n");
    let out = run(&[
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--json",
        verify_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "expected gate failure");
    let verify = load_json(&verify_path);
    assert_eq!(verify["valid"], false);
    assert!(verify["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i.as_str().unwrap().starts_with("[unexpected] extra.txt")));
    fs::remove_file(rel.join("extra.txt")).unwrap();

    // Restored artifact verifies.
    let out = run(&["assets", "verify", rel.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "verify failed: {}",
        stderr(&out)
    );
}

#[test]
fn signing_trust_wrong_key_malformed_key_and_required_signature() {
    let (tmp, rel) = make_release("signed");
    let (key, public) = keygen(&tmp, "signer");
    let (_, other_public) = keygen(&tmp, "other");

    let out = run(&[
        "assets",
        "manifest",
        rel.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "signed manifest failed: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("signature: signed"));
    let sig_path = rel.join("nrea-assets.sig.json");
    assert!(sig_path.is_file());
    let sig = load_json(&sig_path);
    assert_eq!(sig["schema_version"], "1.0");
    assert_eq!(sig["algorithm"], "ed25519");
    assert_eq!(sig["public_key"].as_str().unwrap().len(), 64);
    assert_eq!(sig["manifest_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(sig["signature"].as_str().unwrap().len(), 128);

    // Re-signing the same unchanged tree is deterministic.
    let sig_first = fs::read(&sig_path).unwrap();
    let out = run(&[
        "assets",
        "manifest",
        rel.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "re-sign failed: {}",
        stderr(&out)
    );
    assert_eq!(fs::read(&sig_path).unwrap(), sig_first);

    let verify_path = tmp.path.join("verify-signed.json");
    let out = run(&[
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--public-key",
        public.to_str().unwrap(),
        "--require-signature",
        "--json",
        verify_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "verify signed failed: {}",
        stderr(&out)
    );
    let verify = load_json(&verify_path);
    assert_eq!(verify["valid"], true);
    assert_eq!(verify["signature_present"], true);
    assert_eq!(verify["signature_ok"], true);
    assert_eq!(verify["signature_trusted"], true);

    // Raw hex public key is accepted too.
    let pub_hex = load_json(&public)["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    let out = run(&[
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--public-key",
        &pub_hex,
        "--require-signature",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "verify with raw hex failed: {}",
        stderr(&out)
    );

    // Without a trusted key the signature is cryptographically valid but untrusted.
    let out = run(&[
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--require-signature",
        "--json",
        verify_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "verify failed: {}",
        stderr(&out)
    );
    let verify = load_json(&verify_path);
    assert_eq!(verify["valid"], true);
    assert_eq!(verify["signature_ok"], true);
    assert!(verify["signature_trusted"].is_null());
    assert!(!verify["notes"].as_array().unwrap().is_empty());

    // Wrong trusted key fails.
    let out = run(&[
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--public-key",
        other_public.to_str().unwrap(),
        "--require-signature",
        "--json",
        verify_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "wrong key must fail");
    let verify = load_json(&verify_path);
    assert_eq!(verify["valid"], false);
    assert_eq!(verify["signature_ok"], false);
    assert_eq!(verify["signature_trusted"], false);
    assert!(verify["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i.as_str().unwrap().starts_with("[signature_invalid]")));

    // Malformed trusted key fails closed.
    let bad_key = tmp.path.join("bad-key.json");
    write_file(&bad_key, "{\"public_key\":\"not-hex\"}\n");
    let out = run(&[
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--public-key",
        bad_key.to_str().unwrap(),
        "--require-signature",
        "--json",
        verify_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "malformed key must fail closed");
    let verify = load_json(&verify_path);
    assert_eq!(verify["valid"], false);
    assert_eq!(verify["signature_trusted"], false);
    assert!(verify["issues"].as_array().unwrap().iter().any(|i| i
        .as_str()
        .unwrap()
        .contains("cannot load trusted public key")));

    // Require-signature without any signature fails.
    fs::remove_file(&sig_path).unwrap();
    let out = run(&[
        "assets",
        "verify",
        rel.to_str().unwrap(),
        "--require-signature",
        "--json",
        verify_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "missing required signature must fail"
    );
    let verify = load_json(&verify_path);
    assert_eq!(verify["valid"], false);
    assert_eq!(verify["signature_present"], false);
    assert!(verify["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i.as_str().unwrap().starts_with("[unsigned]")));
}

#[test]
fn exit_codes_for_missing_manifest_and_io_errors() {
    let tmp = TempDir::new("exitcodes");
    let rel = tmp.path.join("release");
    make_fixture(&rel);

    // Manifest missing: verification is invalid (exit 1), not a usage error.
    let out = run(&["assets", "verify", rel.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "missing manifest must be exit 1"
    );

    // Nonexistent directory: IO/usage error (exit 2).
    let missing = tmp.path.join("does-not-exist");
    let out = run(&["assets", "verify", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2), "nonexistent dir must be exit 2");
    let out = run(&["assets", "manifest", missing.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "nonexistent dir manifest must be exit 2"
    );

    // Missing policy file: usage/IO error (exit 2).
    let out = run(&[
        "assets",
        "manifest",
        rel.to_str().unwrap(),
        "--policy",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "missing policy must be exit 2");
}
