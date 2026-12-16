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

fn asset_keygen(tmp: &TempDir, name: &str) -> PathBuf {
    let key = tmp.path.join(format!("{name}.key"));
    let out = run(&["assets", "keygen", "--out", key.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "asset keygen failed: {}",
        stderr(&out)
    );
    key
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[test]
fn asset_encryption_keygen_creates_key_and_refuses_overwrite() {
    let tmp = TempDir::new("asset-keygen");
    let key_path = tmp.path.join("asset-encryption.key");
    let out = run(&["assets", "keygen", "--out", key_path.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "asset keygen failed: {}",
        stderr(&out)
    );
    assert!(key_path.is_file());
    let key_json = load_json(&key_path);
    assert_eq!(key_json["schema_version"], "1.0");
    assert_eq!(key_json["algorithm"], "aes-256-gcm");
    let key_hex = key_json["key"].as_str().unwrap().to_string();
    assert_eq!(key_hex.len(), 64);
    assert!(key_hex.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(key_json["warning"]
        .as_str()
        .unwrap()
        .contains("never commit"));
    // The key material must never be printed to stdout or stderr.
    assert!(!stdout(&out).contains(&key_hex));
    assert!(!stderr(&out).contains(&key_hex));
    assert!(stdout(&out).contains("KEEP SECRET"));

    // Refuses to overwrite an existing key file and leaves it unchanged.
    let original = fs::read(&key_path).unwrap();
    let out = run(&["assets", "keygen", "--out", key_path.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "overwrite keygen must be exit 2"
    );
    assert!(stderr(&out).contains("refusing to overwrite"));
    assert!(!stderr(&out).contains(&key_hex));
    assert_eq!(fs::read(&key_path).unwrap(), original);

    // A second keygen produces a different random key.
    let key2_path = tmp.path.join("second.key");
    let out = run(&["assets", "keygen", "--out", key2_path.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "keygen failed: {}",
        stderr(&out)
    );
    let key2_json = load_json(&key2_path);
    assert_ne!(key2_json["key"].as_str().unwrap(), key_hex);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "asset key file must be 0600 on Unix");
    }
}

#[test]
fn asset_encryption_encrypt_decrypt_roundtrip_byte_identical() {
    let tmp = TempDir::new("asset-roundtrip");
    let key_path = asset_keygen(&tmp, "roundtrip");
    let key_hex = load_json(&key_path)["key"].as_str().unwrap().to_string();
    let input = tmp.path.join("private-design.dat");
    let plaintext: Vec<u8> = (0..=255u8).cycle().take(777).collect();
    fs::write(&input, &plaintext).unwrap();
    let enc_path = tmp.path.join("private-design.dat.enc");

    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        enc_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "encrypt failed: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("encrypted"));
    assert!(stdout(&out).contains("aes-256-gcm"));
    assert!(!stdout(&out).contains(&key_hex));
    assert!(!stderr(&out).contains(&key_hex));
    assert!(enc_path.is_file());
    let envelope = load_json(&enc_path);
    assert_eq!(envelope["magic"], "nrea-asset-encrypted");
    assert_eq!(envelope["schema_version"], "1.0");
    assert_eq!(envelope["algorithm"], "aes-256-gcm");
    assert_eq!(envelope["nonce"].as_str().unwrap().len(), 24);
    assert_eq!(envelope["aad_sha256"], sha256_hex(b""));
    let ciphertext_hex = envelope["ciphertext"].as_str().unwrap();
    assert_eq!(ciphertext_hex.len(), 2 * (plaintext.len() + 16));
    let envelope_text = fs::read_to_string(&enc_path).unwrap();
    assert!(!envelope_text.contains(&sha256_hex(&plaintext)));
    assert!(!envelope_text.contains("private-design"));

    let dec_path = tmp.path.join("decrypted.dat");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        dec_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "decrypt failed: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("decrypted"));
    assert!(stdout(&out).contains(&sha256_hex(&plaintext)));
    assert!(!stdout(&out).contains(&key_hex));
    assert!(!stderr(&out).contains(&key_hex));
    assert_eq!(fs::read(&dec_path).unwrap(), plaintext);

    // Decrypt refuses to overwrite an existing output file.
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        dec_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "decrypt overwrite must be exit 2"
    );
    assert!(stderr(&out).contains("refusing to overwrite"));
    assert_eq!(fs::read(&dec_path).unwrap(), plaintext);

    // Encrypting the same plaintext again uses a fresh nonce.
    let enc_path2 = tmp.path.join("private-design.dat.enc2");
    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        enc_path2.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "encrypt2 failed: {}",
        stderr(&out)
    );
    let envelope2 = load_json(&enc_path2);
    assert_ne!(envelope2["nonce"], envelope["nonce"]);
    assert_ne!(envelope2["ciphertext"], envelope["ciphertext"]);
}

#[test]
fn asset_encryption_aad_is_authenticated() {
    let tmp = TempDir::new("asset-aad");
    let key_path = asset_keygen(&tmp, "aad");
    let input = tmp.path.join("private-design.dat");
    write_file(&input, "sensitive design data\n");
    let enc_path = tmp.path.join("private-design.dat.enc");
    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        enc_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--aad",
        "asset:private-design:v1",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "encrypt failed: {}",
        stderr(&out)
    );
    let envelope = load_json(&enc_path);
    assert_eq!(
        envelope["aad_sha256"],
        sha256_hex(b"asset:private-design:v1")
    );

    // Missing AAD fails with a gate error and creates no output.
    let out_missing = tmp.path.join("missing-aad.dat");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        out_missing.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "missing AAD must be exit 1");
    assert!(stderr(&out).contains("authentication failed"));
    assert!(!out_missing.exists());

    // Wrong AAD fails with a gate error and creates no output.
    let out_wrong = tmp.path.join("wrong-aad.dat");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        out_wrong.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--aad",
        "asset:other:v1",
    ]);
    assert_eq!(out.status.code(), Some(1), "wrong AAD must be exit 1");
    assert!(stderr(&out).contains("authentication failed"));
    assert!(!out_wrong.exists());

    // Matching AAD decrypts successfully.
    let out_ok = tmp.path.join("ok.dat");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        out_ok.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--aad",
        "asset:private-design:v1",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "decrypt failed: {}",
        stderr(&out)
    );
    assert_eq!(
        fs::read_to_string(&out_ok).unwrap(),
        "sensitive design data\n"
    );
}

#[test]
fn asset_encryption_encrypt_refuses_existing_output_and_bad_inputs() {
    let tmp = TempDir::new("asset-encrypt-errors");
    let key_path = asset_keygen(&tmp, "encrypt-errors");
    let input = tmp.path.join("private-design.dat");
    write_file(&input, "sensitive design data\n");
    let existing = tmp.path.join("existing.enc");
    write_file(&existing, "keep me\n");

    // Existing output is never overwritten.
    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        existing.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "existing output must be exit 2");
    assert!(stderr(&out).contains("refusing to overwrite"));
    assert_eq!(fs::read_to_string(&existing).unwrap(), "keep me\n");

    // Same input and output path is rejected.
    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        input.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "same path must be exit 2");
    assert_eq!(
        fs::read_to_string(&input).unwrap(),
        "sensitive design data\n"
    );

    // Missing input, missing key, and malformed key are usage/IO errors (exit 2).
    let missing = tmp.path.join("does-not-exist.dat");
    let out_path = tmp.path.join("out.enc");
    let out = run(&[
        "assets",
        "encrypt",
        missing.to_str().unwrap(),
        "--output",
        out_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "missing input must be exit 2");
    assert!(!out_path.exists());

    let missing_key = tmp.path.join("missing.key");
    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        out_path.to_str().unwrap(),
        "--key-file",
        missing_key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "missing key must be exit 2");
    assert!(!out_path.exists());

    let bad_key = tmp.path.join("bad.key");
    write_file(
        &bad_key,
        "{\"schema_version\":\"1.0\",\"algorithm\":\"aes-256-gcm\",\"key\":\"not-hex\"}\n",
    );
    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        out_path.to_str().unwrap(),
        "--key-file",
        bad_key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "malformed key must be exit 2");
    assert!(!out_path.exists());

    let wrong_alg_key = tmp.path.join("wrong-alg.key");
    write_file(
        &wrong_alg_key,
        "{\"schema_version\":\"1.0\",\"algorithm\":\"ed25519\",\"key\":\"0000000000000000000000000000000000000000000000000000000000000000\"}\n",
    );
    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        out_path.to_str().unwrap(),
        "--key-file",
        wrong_alg_key.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "wrong algorithm key must be exit 2"
    );
    assert!(!out_path.exists());
}

#[test]
fn asset_encryption_decrypt_tamper_wrong_key_and_bad_format_fail() {
    let tmp = TempDir::new("asset-decrypt-errors");
    let key_path = asset_keygen(&tmp, "decrypt-errors");
    let other_key_path = asset_keygen(&tmp, "decrypt-other");
    let input = tmp.path.join("private-design.dat");
    write_file(&input, "sensitive design data\n");
    let enc_path = tmp.path.join("private-design.dat.enc");
    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        enc_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "encrypt failed: {}",
        stderr(&out)
    );
    let envelope_text = fs::read_to_string(&enc_path).unwrap();
    let envelope = load_json(&enc_path);

    // Wrong key fails with exit 1 and creates no output.
    let wrong_out = tmp.path.join("wrong-key.dat");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        wrong_out.to_str().unwrap(),
        "--key-file",
        other_key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "wrong key must be exit 1");
    assert!(stderr(&out).contains("authentication failed"));
    assert!(!wrong_out.exists());

    // Tampered ciphertext body fails with exit 1 and creates no output.
    let mut tampered = envelope.clone();
    let cipher = tampered["ciphertext"].as_str().unwrap();
    let mut chars: Vec<char> = cipher.chars().collect();
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    tampered["ciphertext"] = serde_json::json!(chars.into_iter().collect::<String>());
    let tampered_path = tmp.path.join("tampered.enc");
    fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let tampered_out = tmp.path.join("tampered.dat");
    let out = run(&[
        "assets",
        "decrypt",
        tampered_path.to_str().unwrap(),
        "--output",
        tampered_out.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "tampered ciphertext must be exit 1"
    );
    assert!(stderr(&out).contains("authentication failed"));
    assert!(!tampered_out.exists());

    // Tampered GCM tag (last hex nibble) fails with exit 1.
    let mut tag_tampered = envelope.clone();
    let cipher = tag_tampered["ciphertext"].as_str().unwrap();
    let mut chars: Vec<char> = cipher.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '0' { '1' } else { '0' };
    tag_tampered["ciphertext"] = serde_json::json!(chars.into_iter().collect::<String>());
    let tag_path = tmp.path.join("tag-tampered.enc");
    fs::write(
        &tag_path,
        serde_json::to_string_pretty(&tag_tampered).unwrap(),
    )
    .unwrap();
    let tag_out = tmp.path.join("tag-tampered.dat");
    let out = run(&[
        "assets",
        "decrypt",
        tag_path.to_str().unwrap(),
        "--output",
        tag_out.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "tampered tag must be exit 1");
    assert!(stderr(&out).contains("authentication failed"));
    assert!(!tag_out.exists());

    // Tampered nonce fails with exit 1.
    let mut nonce_tampered = envelope.clone();
    let nonce = nonce_tampered["nonce"].as_str().unwrap();
    let mut chars: Vec<char> = nonce.chars().collect();
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    nonce_tampered["nonce"] = serde_json::json!(chars.into_iter().collect::<String>());
    let nonce_path = tmp.path.join("nonce-tampered.enc");
    fs::write(
        &nonce_path,
        serde_json::to_string_pretty(&nonce_tampered).unwrap(),
    )
    .unwrap();
    let nonce_out = tmp.path.join("nonce-tampered.dat");
    let out = run(&[
        "assets",
        "decrypt",
        nonce_path.to_str().unwrap(),
        "--output",
        nonce_out.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "tampered nonce must be exit 1");
    assert!(stderr(&out).contains("authentication failed"));
    assert!(!nonce_out.exists());

    // Wrong format fails with exit 1 and a clear error.
    let not_json = tmp.path.join("not-json.enc");
    fs::write(&not_json, b"not an encrypted asset\n").unwrap();
    let bad_out = tmp.path.join("bad.dat");
    let out = run(&[
        "assets",
        "decrypt",
        not_json.to_str().unwrap(),
        "--output",
        bad_out.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "not-json must be exit 1");
    assert!(stderr(&out).contains("invalid encrypted asset"));
    assert!(!bad_out.exists());

    let mut wrong_magic = envelope.clone();
    wrong_magic["magic"] = serde_json::json!("nrea-asset");
    let wrong_magic_path = tmp.path.join("wrong-magic.enc");
    fs::write(
        &wrong_magic_path,
        serde_json::to_string_pretty(&wrong_magic).unwrap(),
    )
    .unwrap();
    let out = run(&[
        "assets",
        "decrypt",
        wrong_magic_path.to_str().unwrap(),
        "--output",
        bad_out.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "wrong magic must be exit 1");
    assert!(stderr(&out).contains("invalid encrypted asset"));
    assert!(!bad_out.exists());

    let mut wrong_algorithm = envelope.clone();
    wrong_algorithm["algorithm"] = serde_json::json!("aes-128-gcm");
    let wrong_alg_path = tmp.path.join("wrong-alg.enc");
    fs::write(
        &wrong_alg_path,
        serde_json::to_string_pretty(&wrong_algorithm).unwrap(),
    )
    .unwrap();
    let out = run(&[
        "assets",
        "decrypt",
        wrong_alg_path.to_str().unwrap(),
        "--output",
        bad_out.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "wrong algorithm must be exit 1");
    assert!(stderr(&out).contains("invalid encrypted asset"));
    assert!(!bad_out.exists());

    // Missing input is an IO error (exit 2).
    let missing = tmp.path.join("missing.enc");
    let out = run(&[
        "assets",
        "decrypt",
        missing.to_str().unwrap(),
        "--output",
        bad_out.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "missing input must be exit 2");
    assert!(!bad_out.exists());

    // Sanity: the original envelope still decrypts after all negative checks.
    let ok_out = tmp.path.join("ok.dat");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        ok_out.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "decrypt failed: {}",
        stderr(&out)
    );
    assert_eq!(
        fs::read_to_string(&ok_out).unwrap(),
        fs::read_to_string(&input).unwrap()
    );
    assert!(!envelope_text.contains("sensitive design data"));
}
