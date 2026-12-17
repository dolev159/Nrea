use nrea_assets::{
    encrypt_bytes, ASSET_STREAM_CHUNK_SIZE, ASSET_STREAM_MAGIC, ASSET_STREAM_SCHEMA_VERSION,
};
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

    // Without a trusted key the signature is cryptographically valid but
    // untrusted, so --require-signature fails closed for authenticity.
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
        "untrusted required signature must fail: {}",
        stderr(&out)
    );
    let verify = load_json(&verify_path);
    assert_eq!(verify["valid"], false);
    assert_eq!(verify["signature_ok"], true);
    assert!(verify["signature_trusted"].is_null());
    assert!(verify["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i.as_str().unwrap().starts_with("[signature_untrusted]")));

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

fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(7)) % 256) as u8)
        .collect()
}

fn parse_stream_header(bytes: &[u8]) -> (Value, usize) {
    let magic = format!("{ASSET_STREAM_MAGIC}\n");
    assert!(
        bytes.starts_with(magic.as_bytes()),
        "missing stream magic line"
    );
    let rest = &bytes[magic.len()..];
    let newline = rest
        .iter()
        .position(|&b| b == b'\n')
        .expect("stream header newline");
    let header_end = magic.len() + newline + 1;
    let header: Value = serde_json::from_slice(&bytes[magic.len()..header_end]).unwrap();
    assert_eq!(header["magic"], ASSET_STREAM_MAGIC);
    assert_eq!(header["schema_version"], ASSET_STREAM_SCHEMA_VERSION);
    assert_eq!(header["algorithm"], "aes-256-gcm");
    let stream_id = header["stream_id"].as_str().expect("stream_id");
    assert_eq!(stream_id.len(), 32);
    assert!(stream_id.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(header["chunk_size"], ASSET_STREAM_CHUNK_SIZE as u64);
    (header, header_end)
}

fn stream_chunk_ranges(bytes: &[u8]) -> (Value, usize, Vec<(usize, usize)>) {
    let (header, header_end) = parse_stream_header(bytes);
    let chunk_count = header["chunk_count"].as_u64().unwrap();
    let plaintext_bytes = header["plaintext_bytes"].as_u64().unwrap();
    let chunk_size = header["chunk_size"].as_u64().unwrap() as usize;
    let mut ranges = Vec::new();
    let mut cursor = header_end;
    let mut remaining = plaintext_bytes;
    for _ in 0..chunk_count {
        let len = remaining.min(chunk_size as u64) as usize;
        let record_len = 12 + len + 16;
        ranges.push((cursor, record_len));
        cursor += record_len;
        remaining -= len as u64;
    }
    assert_eq!(remaining, 0);
    assert_eq!(cursor, bytes.len());
    (header, header_end, ranges)
}

fn run_decrypt_expect_gate(
    tmp: &TempDir,
    name: &str,
    enc_path: &Path,
    key_path: &Path,
    aad: Option<&str>,
    expected_stderr: &str,
) {
    let out_path = tmp.path.join(format!("{name}.out"));
    let mut args = vec![
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        out_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ];
    if let Some(aad) = aad {
        args.push("--aad");
        args.push(aad);
    }
    let out = run(&args);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{name} must be exit 1: {}",
        stderr(&out)
    );
    assert!(
        stderr(&out).contains(expected_stderr),
        "{name}: {}",
        stderr(&out)
    );
    assert!(!out_path.exists(), "{name}: partial output left behind");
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
    let enc_report_path = tmp.path.join("encrypt-report.json");

    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        enc_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--json",
        enc_report_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "encrypt failed: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("encrypted"));
    assert!(stdout(&out).contains("aes-256-gcm"));
    assert!(stdout(&out).contains("format stream"));
    assert!(stdout(&out).contains("chunks 1"));
    assert!(!stdout(&out).contains(&key_hex));
    assert!(!stderr(&out).contains(&key_hex));
    assert!(enc_path.is_file());
    let enc_bytes = fs::read(&enc_path).unwrap();
    let (header, header_end) = parse_stream_header(&enc_bytes);
    assert_eq!(header["chunk_count"], 1);
    assert_eq!(header["plaintext_bytes"], plaintext.len() as u64);
    assert_eq!(header["aad_sha256"], sha256_hex(b""));
    let (_, _, ranges) = stream_chunk_ranges(&enc_bytes);
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].1, 12 + plaintext.len() + 16);
    assert_eq!(enc_bytes.len(), header_end + 12 + plaintext.len() + 16);
    let header_text = std::str::from_utf8(&enc_bytes[..header_end]).unwrap();
    assert!(!header_text.contains(&sha256_hex(&plaintext)));
    assert!(!header_text.contains("private-design"));
    assert!(!enc_bytes
        .windows(plaintext.len())
        .any(|w| w == plaintext.as_slice()));

    let enc_report = load_json(&enc_report_path);
    assert_eq!(enc_report["algorithm"], "aes-256-gcm");
    assert_eq!(enc_report["format"], "stream");
    assert_eq!(enc_report["plaintext_bytes"], plaintext.len() as u64);
    assert_eq!(enc_report["plaintext_sha256"], sha256_hex(&plaintext));
    assert_eq!(enc_report["envelope_bytes"], enc_bytes.len() as u64);
    assert_eq!(enc_report["chunks"], 1);
    assert!(enc_report["nonce"].is_null());
    assert_eq!(enc_report["aad_sha256"], sha256_hex(b""));
    assert!(!fs::read_to_string(&enc_report_path)
        .unwrap()
        .contains(&key_hex));

    let dec_path = tmp.path.join("decrypted.dat");
    let dec_report_path = tmp.path.join("decrypt-report.json");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        dec_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--json",
        dec_report_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "decrypt failed: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("decrypted"));
    assert!(stdout(&out).contains("format stream"));
    assert!(stdout(&out).contains(&sha256_hex(&plaintext)));
    assert!(!stdout(&out).contains(&key_hex));
    assert!(!stderr(&out).contains(&key_hex));
    assert_eq!(fs::read(&dec_path).unwrap(), plaintext);
    let dec_report = load_json(&dec_report_path);
    assert_eq!(dec_report["algorithm"], "aes-256-gcm");
    assert_eq!(dec_report["format"], "stream");
    assert_eq!(dec_report["envelope_bytes"], enc_bytes.len() as u64);
    assert_eq!(dec_report["plaintext_bytes"], plaintext.len() as u64);
    assert_eq!(dec_report["plaintext_sha256"], sha256_hex(&plaintext));
    assert_eq!(dec_report["chunks"], 1);
    assert_eq!(dec_report["aad_sha256"], sha256_hex(b""));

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

    // Decrypt refuses the same input/output path.
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        enc_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "same path must be exit 2");
    assert!(stderr(&out).contains("different files"));
    assert_eq!(fs::read(&enc_path).unwrap(), enc_bytes);

    // Encrypting the same plaintext again uses fresh per-chunk nonces.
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
    let enc_bytes2 = fs::read(&enc_path2).unwrap();
    let (header2, header_end2) = parse_stream_header(&enc_bytes2);
    assert_ne!(header["stream_id"], header2["stream_id"]);
    assert_eq!(header_end, header_end2);
    assert_ne!(enc_bytes[header_end..], enc_bytes2[header_end2..]);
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
    let enc_bytes = fs::read(&enc_path).unwrap();
    let (header, _) = parse_stream_header(&enc_bytes);
    assert_eq!(header["aad_sha256"], sha256_hex(b"asset:private-design:v1"));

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
fn asset_encryption_decrypt_stream_tamper_wrong_key_and_bad_format_fail() {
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
    let enc_bytes = fs::read(&enc_path).unwrap();
    let (header, header_end, ranges) = stream_chunk_ranges(&enc_bytes);
    assert_eq!(ranges.len(), 1);
    let (r0, _) = ranges[0];

    // Wrong key fails with exit 1 and creates no output.
    run_decrypt_expect_gate(
        &tmp,
        "wrong-key",
        &enc_path,
        &other_key_path,
        None,
        "authentication failed",
    );

    // Tampered header field fails with exit 1 and a clear format error.
    let mut bad_header = header.clone();
    bad_header["schema_version"] = serde_json::json!("2.0");
    let mut bad_header_line = serde_json::to_vec(&bad_header).unwrap();
    bad_header_line.push(b'\n');
    let mut bad_header_file = format!("{ASSET_STREAM_MAGIC}\n").into_bytes();
    bad_header_file.extend_from_slice(&bad_header_line);
    bad_header_file.extend_from_slice(&enc_bytes[header_end..]);
    let bad_header_path = tmp.path.join("bad-header.enc");
    fs::write(&bad_header_path, &bad_header_file).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "bad-header",
        &bad_header_path,
        &key_path,
        None,
        "invalid encrypted asset",
    );

    // Tampered nonce fails with exit 1.
    let mut nonce_tampered = enc_bytes.clone();
    nonce_tampered[r0] ^= 0x01;
    let nonce_path = tmp.path.join("nonce-tampered.enc");
    fs::write(&nonce_path, &nonce_tampered).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "nonce-tampered",
        &nonce_path,
        &key_path,
        None,
        "authentication failed",
    );

    // Tampered ciphertext body fails with exit 1 and creates no output.
    let mut cipher_tampered = enc_bytes.clone();
    cipher_tampered[r0 + 12 + 3] ^= 0x01;
    let cipher_path = tmp.path.join("cipher-tampered.enc");
    fs::write(&cipher_path, &cipher_tampered).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "cipher-tampered",
        &cipher_path,
        &key_path,
        None,
        "authentication failed",
    );

    // Tampered GCM tag (last byte of the chunk record) fails with exit 1.
    let mut tag_tampered = enc_bytes.clone();
    let last = r0 + ranges[0].1 - 1;
    tag_tampered[last] ^= 0x01;
    let tag_path = tmp.path.join("tag-tampered.enc");
    fs::write(&tag_path, &tag_tampered).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "tag-tampered",
        &tag_path,
        &key_path,
        None,
        "authentication failed",
    );

    // Truncation and trailing garbage fail with exit 1 and create no output.
    let trunc_path = tmp.path.join("truncated.enc");
    fs::write(&trunc_path, &enc_bytes[..enc_bytes.len() - 1]).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "truncated",
        &trunc_path,
        &key_path,
        None,
        "invalid encrypted asset",
    );
    let trailing_path = tmp.path.join("trailing.enc");
    let mut trailing = enc_bytes.clone();
    trailing.extend_from_slice(b"garbage");
    fs::write(&trailing_path, &trailing).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "trailing",
        &trailing_path,
        &key_path,
        None,
        "invalid encrypted asset",
    );

    // Tampered magic line falls back to legacy parsing and fails closed.
    let mut magic_tampered = enc_bytes.clone();
    magic_tampered[0] = b'x';
    let magic_path = tmp.path.join("magic-tampered.enc");
    fs::write(&magic_path, &magic_tampered).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "magic-tampered",
        &magic_path,
        &key_path,
        None,
        "invalid encrypted asset",
    );

    // Wrong format fails with exit 1 and a clear error.
    let not_json = tmp.path.join("not-json.enc");
    fs::write(&not_json, b"not an encrypted asset\n").unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "not-json",
        &not_json,
        &key_path,
        None,
        "invalid encrypted asset",
    );

    // Missing input is an IO error (exit 2).
    let missing = tmp.path.join("missing.enc");
    let bad_out = tmp.path.join("missing.out");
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

    // Sanity: the original stream still decrypts after all negative checks.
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
    assert!(stdout(&out).contains("format stream"));
    assert_eq!(
        fs::read_to_string(&ok_out).unwrap(),
        fs::read_to_string(&input).unwrap()
    );
    assert!(!enc_bytes
        .windows(b"sensitive design data".len())
        .any(|w| w == b"sensitive design data"));
}

#[test]
fn asset_encryption_streaming_handles_empty_and_multi_chunk_files() {
    let tmp = TempDir::new("asset-streaming");
    let key_path = asset_keygen(&tmp, "streaming");

    // Empty file: one final empty chunk (nonce + tag only).
    let empty_input = tmp.path.join("empty.dat");
    fs::write(&empty_input, b"").unwrap();
    let empty_enc = tmp.path.join("empty.dat.enc");
    let out = run(&[
        "assets",
        "encrypt",
        empty_input.to_str().unwrap(),
        "--output",
        empty_enc.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "empty encrypt: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("chunks 1"));
    let empty_bytes = fs::read(&empty_enc).unwrap();
    let (empty_header, empty_header_end) = parse_stream_header(&empty_bytes);
    assert_eq!(empty_header["plaintext_bytes"], 0);
    assert_eq!(empty_header["chunk_count"], 1);
    assert_eq!(empty_bytes.len(), empty_header_end + 12 + 16);
    let empty_out = tmp.path.join("empty.dec");
    let out = run(&[
        "assets",
        "decrypt",
        empty_enc.to_str().unwrap(),
        "--output",
        empty_out.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "empty decrypt: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("format stream"));
    assert!(stdout(&out).contains("chunks 1"));
    assert_eq!(fs::read(&empty_out).unwrap(), b"");

    // Multi-MiB file spanning four chunks.
    let size = 3 * 1024 * 1024 + 123;
    let plaintext = pattern_bytes(size);
    let input = tmp.path.join("large.dat");
    fs::write(&input, &plaintext).unwrap();
    let enc_path = tmp.path.join("large.dat.enc");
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
        "large encrypt: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("format stream"));
    assert!(stdout(&out).contains("chunks 4"));
    let enc_bytes = fs::read(&enc_path).unwrap();
    let (header, header_end, ranges) = stream_chunk_ranges(&enc_bytes);
    assert_eq!(header["plaintext_bytes"], size as u64);
    assert_eq!(header["chunk_count"], 4);
    assert_eq!(ranges.len(), 4);
    assert_eq!(enc_bytes.len(), header_end + size + 4 * (12 + 16));

    let dec_path = tmp.path.join("large.dec");
    let dec_report_path = tmp.path.join("large-dec-report.json");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        dec_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--json",
        dec_report_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "large decrypt: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("format stream"));
    assert!(stdout(&out).contains("chunks 4"));
    assert_eq!(fs::read(&dec_path).unwrap(), plaintext);
    let dec_report = load_json(&dec_report_path);
    assert_eq!(dec_report["format"], "stream");
    assert_eq!(dec_report["chunks"], 4);
    assert_eq!(dec_report["plaintext_bytes"], size as u64);
    assert_eq!(dec_report["envelope_bytes"], enc_bytes.len() as u64);
    assert_eq!(dec_report["plaintext_sha256"], sha256_hex(&plaintext));

    // Reordering equal-size chunk records fails authentication.
    let mut swapped = enc_bytes[..header_end].to_vec();
    swapped.extend_from_slice(&enc_bytes[ranges[1].0..ranges[1].0 + ranges[1].1]);
    swapped.extend_from_slice(&enc_bytes[ranges[0].0..ranges[0].0 + ranges[0].1]);
    swapped.extend_from_slice(&enc_bytes[ranges[2].0..]);
    let swapped_path = tmp.path.join("swapped.enc");
    fs::write(&swapped_path, &swapped).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "swapped",
        &swapped_path,
        &key_path,
        None,
        "authentication failed",
    );

    // Tampering the final chunk leaves no partial output behind.
    let mut bad_last = enc_bytes.clone();
    bad_last[ranges[3].0 + 12] ^= 0x01;
    let bad_last_path = tmp.path.join("bad-last.enc");
    fs::write(&bad_last_path, &bad_last).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "bad-last",
        &bad_last_path,
        &key_path,
        None,
        "authentication failed",
    );

    // Removing the final chunk is a truncation failure.
    let truncated_path = tmp.path.join("truncated-final.enc");
    fs::write(&truncated_path, &enc_bytes[..ranges[3].0]).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "truncated-final",
        &truncated_path,
        &key_path,
        None,
        "invalid encrypted asset",
    );
}

#[test]
fn asset_encryption_legacy_envelope_still_decrypts_via_cli() {
    let tmp = TempDir::new("asset-legacy");
    let key_path = asset_keygen(&tmp, "legacy");
    let other_key_path = asset_keygen(&tmp, "legacy-other");
    let key_hex = load_json(&key_path)["key"].as_str().unwrap().to_string();
    let key_vec = hex::decode(&key_hex).unwrap();
    let key: [u8; 32] = key_vec.try_into().unwrap();
    let plaintext = b"legacy whole-file payload\n";
    let aad = b"legacy-aad";
    let envelope = encrypt_bytes(plaintext, &key, aad).unwrap();
    let mut legacy_json = serde_json::to_string_pretty(&envelope).unwrap();
    legacy_json.push('\n');
    let legacy_path = tmp.path.join("legacy.enc");
    fs::write(&legacy_path, &legacy_json).unwrap();

    let dec_path = tmp.path.join("legacy.dec");
    let report_path = tmp.path.join("legacy-report.json");
    let out = run(&[
        "assets",
        "decrypt",
        legacy_path.to_str().unwrap(),
        "--output",
        dec_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--aad",
        "legacy-aad",
        "--json",
        report_path.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "legacy decrypt failed: {}",
        stderr(&out)
    );
    assert!(stdout(&out).contains("format envelope"));
    assert!(stdout(&out).contains("chunks 1"));
    assert!(!stdout(&out).contains(&key_hex));
    assert_eq!(fs::read(&dec_path).unwrap(), plaintext);
    let report = load_json(&report_path);
    assert_eq!(report["algorithm"], "aes-256-gcm");
    assert_eq!(report["format"], "envelope");
    assert_eq!(report["chunks"], 1);
    assert_eq!(report["envelope_bytes"], legacy_json.len() as u64);
    assert_eq!(report["plaintext_bytes"], plaintext.len() as u64);
    assert_eq!(report["plaintext_sha256"], sha256_hex(plaintext));
    assert_eq!(report["aad_sha256"], sha256_hex(aad));

    // Wrong key, wrong AAD, and missing AAD fail with exit 1 and no output.
    run_decrypt_expect_gate(
        &tmp,
        "legacy-wrong-key",
        &legacy_path,
        &other_key_path,
        Some("legacy-aad"),
        "authentication failed",
    );
    run_decrypt_expect_gate(
        &tmp,
        "legacy-wrong-aad",
        &legacy_path,
        &key_path,
        Some("other-aad"),
        "authentication failed",
    );
    run_decrypt_expect_gate(
        &tmp,
        "legacy-missing-aad",
        &legacy_path,
        &key_path,
        None,
        "authentication failed",
    );

    // Legacy tampered ciphertext, wrong magic, and wrong algorithm fail closed.
    let mut tampered = envelope.clone();
    let mut chars: Vec<char> = tampered.ciphertext.chars().collect();
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    tampered.ciphertext = chars.into_iter().collect();
    let tampered_path = tmp.path.join("legacy-tampered.enc");
    fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "legacy-tampered",
        &tampered_path,
        &key_path,
        Some("legacy-aad"),
        "authentication failed",
    );

    let mut wrong_magic = envelope.clone();
    wrong_magic.magic = "nrea-asset".into();
    let wrong_magic_path = tmp.path.join("legacy-wrong-magic.enc");
    fs::write(
        &wrong_magic_path,
        serde_json::to_string_pretty(&wrong_magic).unwrap(),
    )
    .unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "legacy-wrong-magic",
        &wrong_magic_path,
        &key_path,
        Some("legacy-aad"),
        "invalid encrypted asset",
    );

    let mut wrong_algorithm = envelope.clone();
    wrong_algorithm.algorithm = "aes-128-gcm".into();
    let wrong_alg_path = tmp.path.join("legacy-wrong-alg.enc");
    fs::write(
        &wrong_alg_path,
        serde_json::to_string_pretty(&wrong_algorithm).unwrap(),
    )
    .unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "legacy-wrong-alg",
        &wrong_alg_path,
        &key_path,
        Some("legacy-aad"),
        "invalid encrypted asset",
    );
}

fn key_id_from_key_json(key_json: &Value) -> String {
    let key_hex = key_json["key"].as_str().expect("key hex");
    let key_bytes = hex::decode(key_hex).expect("valid key hex");
    sha256_hex(&key_bytes)[..16].to_string()
}

#[test]
fn asset_encryption_key_id_in_key_file_header_reports_and_fail_closed() {
    let tmp = TempDir::new("asset-key-id");
    let key_path = asset_keygen(&tmp, "key-id");
    let other_key_path = asset_keygen(&tmp, "key-id-other");
    let key_json = load_json(&key_path);
    let key_hex = key_json["key"].as_str().unwrap().to_string();
    let key_id = key_json["key_id"]
        .as_str()
        .expect("key_id field")
        .to_string();
    assert_eq!(key_id.len(), 16);
    assert!(key_id
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_eq!(key_id, key_id_from_key_json(&key_json));
    let other_id = key_id_from_key_json(&load_json(&other_key_path));
    assert_ne!(key_id, other_id);

    let input = tmp.path.join("private-design.dat");
    let plaintext = pattern_bytes(2000);
    fs::write(&input, &plaintext).unwrap();
    let enc_path = tmp.path.join("private-design.dat.enc");
    let enc_report = tmp.path.join("encrypt-report.json");
    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        enc_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
        "--aad",
        "key-id-aad",
        "--json",
        enc_report.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "encrypt: {}", stderr(&out));
    assert!(stdout(&out).contains(&format!("key_id {key_id}")));
    assert!(!stdout(&out).contains(&key_hex));
    assert!(!stderr(&out).contains(&key_hex));
    let enc_bytes = fs::read(&enc_path).unwrap();
    let (header, _) = parse_stream_header(&enc_bytes);
    assert_eq!(header["key_id"], key_id);
    let report = load_json(&enc_report);
    assert_eq!(report["key_id"], key_id);
    assert_eq!(report["format"], "stream");
    assert!(!fs::read_to_string(&enc_report).unwrap().contains(&key_hex));

    // Wrong key fails fast with a key_id mismatch, exit 1, no output.
    run_decrypt_expect_gate(
        &tmp,
        "key-id-wrong-key",
        &enc_path,
        &other_key_path,
        Some("key-id-aad"),
        "key_id mismatch",
    );

    // Old key file without key_id still decrypts a new stream.
    let mut old_key_json = load_json(&key_path);
    old_key_json.as_object_mut().unwrap().remove("key_id");
    let old_key_path = tmp.path.join("old-format.key");
    fs::write(
        &old_key_path,
        serde_json::to_vec_pretty(&old_key_json).unwrap(),
    )
    .unwrap();
    let dec_path = tmp.path.join("old-key.dec");
    let dec_report = tmp.path.join("old-key-report.json");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        dec_path.to_str().unwrap(),
        "--key-file",
        old_key_path.to_str().unwrap(),
        "--aad",
        "key-id-aad",
        "--json",
        dec_report.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "old key decrypt: {}",
        stderr(&out)
    );
    assert_eq!(fs::read(&dec_path).unwrap(), plaintext);
    let dec_json = load_json(&dec_report);
    assert_eq!(dec_json["key_id"], key_id);
    assert_eq!(dec_json["format"], "stream");

    // A key file whose stored key_id does not match its key fails closed (exit 2).
    let mut mismatched_key = load_json(&key_path);
    mismatched_key["key_id"] = serde_json::json!(other_id);
    let mismatched_path = tmp.path.join("mismatched.key");
    fs::write(
        &mismatched_path,
        serde_json::to_vec_pretty(&mismatched_key).unwrap(),
    )
    .unwrap();
    let bad_out = tmp.path.join("mismatched.dec");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        bad_out.to_str().unwrap(),
        "--key-file",
        mismatched_path.to_str().unwrap(),
        "--aad",
        "key-id-aad",
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "mismatched key_id must be exit 2"
    );
    assert!(stderr(&out).contains("key_id mismatch"), "{}", stderr(&out));
    assert!(!stderr(&out).contains(&key_hex));
    assert!(!bad_out.exists());

    // Tampering the header key_id to another valid ID fails with exit 1.
    let (header, header_end) = parse_stream_header(&enc_bytes);
    let mut bad_header = header.clone();
    bad_header["key_id"] = serde_json::json!(other_id);
    let mut bad_header_line = serde_json::to_vec(&bad_header).unwrap();
    bad_header_line.push(b'\n');
    let mut tampered = format!("{ASSET_STREAM_MAGIC}\n").into_bytes();
    tampered.extend_from_slice(&bad_header_line);
    tampered.extend_from_slice(&enc_bytes[header_end..]);
    let tampered_path = tmp.path.join("tampered-key-id.enc");
    fs::write(&tampered_path, &tampered).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "key-id-tampered",
        &tampered_path,
        &key_path,
        Some("key-id-aad"),
        "key_id mismatch",
    );

    // Malformed header key_id fails closed as invalid.
    let mut malformed_header = header.clone();
    malformed_header["key_id"] = serde_json::json!("not-a-key-id");
    let mut malformed_line = serde_json::to_vec(&malformed_header).unwrap();
    malformed_line.push(b'\n');
    let mut malformed = format!("{ASSET_STREAM_MAGIC}\n").into_bytes();
    malformed.extend_from_slice(&malformed_line);
    malformed.extend_from_slice(&enc_bytes[header_end..]);
    let malformed_path = tmp.path.join("malformed-key-id.enc");
    fs::write(&malformed_path, &malformed).unwrap();
    run_decrypt_expect_gate(
        &tmp,
        "key-id-malformed",
        &malformed_path,
        &key_path,
        Some("key-id-aad"),
        "invalid encrypted asset",
    );
}

#[test]
fn asset_encryption_keyring_and_rotation_cli_workflow() {
    let tmp = TempDir::new("asset-keyring-rotate");
    let k1_path = asset_keygen(&tmp, "kr1");
    let k2_path = asset_keygen(&tmp, "kr2");
    let k3_path = asset_keygen(&tmp, "kr3");
    let k1_json = load_json(&k1_path);
    let k2_json = load_json(&k2_path);
    let k3_json = load_json(&k3_path);
    let k1_hex = k1_json["key"].as_str().unwrap().to_string();
    let k2_hex = k2_json["key"].as_str().unwrap().to_string();
    let k3_hex = k3_json["key"].as_str().unwrap().to_string();
    let k1_id = key_id_from_key_json(&k1_json);
    let k2_id = key_id_from_key_json(&k2_json);
    let k3_id = key_id_from_key_json(&k3_json);

    // Keyring directory: k1 new format, k2 old format (no key_id), k3 new.
    let keyring = tmp.path.join("keyring");
    fs::create_dir_all(&keyring).unwrap();
    fs::copy(&k1_path, keyring.join("01.key")).unwrap();
    let mut old_k2 = k2_json.clone();
    old_k2.as_object_mut().unwrap().remove("key_id");
    fs::write(
        keyring.join("02-old.key"),
        serde_json::to_vec_pretty(&old_k2).unwrap(),
    )
    .unwrap();
    fs::copy(&k3_path, keyring.join("03.key")).unwrap();

    let input = tmp.path.join("private-design.dat");
    let plaintext = pattern_bytes(4096);
    fs::write(&input, &plaintext).unwrap();
    let enc_path = tmp.path.join("private-design.dat.enc");
    let out = run(&[
        "assets",
        "encrypt",
        input.to_str().unwrap(),
        "--output",
        enc_path.to_str().unwrap(),
        "--key-file",
        k2_path.to_str().unwrap(),
        "--aad",
        "kr-aad",
    ]);
    assert_eq!(out.status.code(), Some(0), "encrypt: {}", stderr(&out));
    let enc_bytes = fs::read(&enc_path).unwrap();
    let (header, _) = parse_stream_header(&enc_bytes);
    assert_eq!(header["key_id"], k2_id);

    // Keyring decrypt selects k2 by key_id even though k2 has no key_id in its
    // old-format key file.
    let dec_path = tmp.path.join("keyring.dec");
    let dec_report = tmp.path.join("keyring-decrypt.json");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        dec_path.to_str().unwrap(),
        "--keyring",
        keyring.to_str().unwrap(),
        "--aad",
        "kr-aad",
        "--json",
        dec_report.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "keyring decrypt: {}",
        stderr(&out)
    );
    assert_eq!(fs::read(&dec_path).unwrap(), plaintext);
    assert!(stdout(&out).contains(&format!("key_id {k2_id}")));
    for key_hex in [&k1_hex, &k2_hex, &k3_hex] {
        assert!(!stdout(&out).contains(key_hex));
        assert!(!stderr(&out).contains(key_hex));
    }
    assert_eq!(load_json(&dec_report)["key_id"], k2_id);
    assert!(!fs::read_to_string(&dec_report).unwrap().contains(&k2_hex));

    // Keyring without the matching key_id fails closed with exit 1.
    let other_ring = tmp.path.join("keyring-other");
    fs::create_dir_all(&other_ring).unwrap();
    fs::copy(&k3_path, other_ring.join("only.key")).unwrap();
    let missing_out = tmp.path.join("missing.dec");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        missing_out.to_str().unwrap(),
        "--keyring",
        other_ring.to_str().unwrap(),
        "--aad",
        "kr-aad",
    ]);
    assert_eq!(out.status.code(), Some(1), "missing key_id must be exit 1");
    assert!(stderr(&out).contains("no key in keyring matches"));
    assert!(!missing_out.exists());

    // Malformed key file in keyring fails closed with exit 2 and no key leaked.
    let bad_ring = tmp.path.join("keyring-bad");
    fs::create_dir_all(&bad_ring).unwrap();
    fs::copy(&k1_path, bad_ring.join("ok.key")).unwrap();
    write_file(&bad_ring.join("bad.key"), "{\"not\":\"a key\"}\n");
    let bad_ring_out = tmp.path.join("bad-ring.dec");
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        bad_ring_out.to_str().unwrap(),
        "--keyring",
        bad_ring.to_str().unwrap(),
        "--aad",
        "kr-aad",
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "malformed keyring must be exit 2"
    );
    assert!(!stderr(&out).contains(&k1_hex));
    assert!(!bad_ring_out.exists());

    // Empty keyring and more than 64 keys fail closed with exit 2.
    let empty_ring = tmp.path.join("keyring-empty");
    fs::create_dir_all(&empty_ring).unwrap();
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        bad_ring_out.to_str().unwrap(),
        "--keyring",
        empty_ring.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "empty keyring must be exit 2");
    assert!(stderr(&out).contains("contains no key files"));
    let many_ring = tmp.path.join("keyring-many");
    fs::create_dir_all(&many_ring).unwrap();
    let body = fs::read_to_string(&k1_path).unwrap();
    for i in 0..=64 {
        fs::write(many_ring.join(format!("{i:03}.key")), &body).unwrap();
    }
    let out = run(&[
        "assets",
        "decrypt",
        enc_path.to_str().unwrap(),
        "--output",
        bad_ring_out.to_str().unwrap(),
        "--keyring",
        many_ring.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "too many keys must be exit 2");
    assert!(stderr(&out).contains("exceeding the maximum"));

    // Legacy envelope has no key_id: keyring tries every key and finds k1.
    let k1_bytes: [u8; 32] = hex::decode(&k1_hex).unwrap().try_into().unwrap();
    let legacy_plain = b"legacy keyring payload\n";
    let envelope = encrypt_bytes(legacy_plain, &k1_bytes, b"legacy-kr").unwrap();
    let legacy_path = tmp.path.join("legacy.enc");
    fs::write(
        &legacy_path,
        serde_json::to_string_pretty(&envelope).unwrap(),
    )
    .unwrap();
    let legacy_dec = tmp.path.join("legacy.dec");
    let legacy_report = tmp.path.join("legacy-report.json");
    let out = run(&[
        "assets",
        "decrypt",
        legacy_path.to_str().unwrap(),
        "--output",
        legacy_dec.to_str().unwrap(),
        "--keyring",
        keyring.to_str().unwrap(),
        "--aad",
        "legacy-kr",
        "--json",
        legacy_report.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "legacy keyring: {}",
        stderr(&out)
    );
    assert_eq!(fs::read(&legacy_dec).unwrap(), legacy_plain);
    let legacy_json = load_json(&legacy_report);
    assert_eq!(legacy_json["format"], "envelope");
    assert_eq!(legacy_json["key_id"], k1_id);

    // Rotate streaming asset from k2 to k3 via CLI.
    let rotated_path = tmp.path.join("private-design.dat.rotated.enc");
    let rotate_report = tmp.path.join("rotate-report.json");
    let out = run(&[
        "assets",
        "rotate",
        enc_path.to_str().unwrap(),
        "--output",
        rotated_path.to_str().unwrap(),
        "--old-key-file",
        k2_path.to_str().unwrap(),
        "--new-key-file",
        k3_path.to_str().unwrap(),
        "--aad",
        "kr-aad",
        "--json",
        rotate_report.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "rotate: {}", stderr(&out));
    assert!(stdout(&out).contains(&format!("old_key_id {k2_id}")));
    assert!(stdout(&out).contains(&format!("new_key_id {k3_id}")));
    for key_hex in [&k1_hex, &k2_hex, &k3_hex] {
        assert!(!stdout(&out).contains(key_hex));
        assert!(!stderr(&out).contains(key_hex));
    }
    let rotated_bytes = fs::read(&rotated_path).unwrap();
    let (rotated_header, _) = parse_stream_header(&rotated_bytes);
    assert_eq!(rotated_header["key_id"], k3_id);
    assert_eq!(rotated_header["chunk_count"], 1);
    assert_eq!(rotated_header["plaintext_bytes"], plaintext.len() as u64);
    assert!(!rotated_bytes.windows(64).any(|w| w == &plaintext[..64]));
    let report = load_json(&rotate_report);
    assert_eq!(report["format"], "stream");
    assert_eq!(report["input_format"], "stream");
    assert_eq!(report["old_key_id"], k2_id);
    assert_eq!(report["new_key_id"], k3_id);
    assert_eq!(report["plaintext_bytes"], plaintext.len() as u64);
    assert_eq!(report["plaintext_sha256"], sha256_hex(&plaintext));
    assert!(!fs::read_to_string(&rotate_report)
        .unwrap()
        .contains(&k2_hex));
    assert!(!fs::read_to_string(&rotate_report)
        .unwrap()
        .contains(&k3_hex));
    // Original encrypted input unchanged.
    assert_eq!(fs::read(&enc_path).unwrap(), enc_bytes);

    // Rotated asset decrypts with k3/keyring and rejects old key k2.
    let rotated_dec = tmp.path.join("rotated.dec");
    let out = run(&[
        "assets",
        "decrypt",
        rotated_path.to_str().unwrap(),
        "--output",
        rotated_dec.to_str().unwrap(),
        "--keyring",
        keyring.to_str().unwrap(),
        "--aad",
        "kr-aad",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "rotated decrypt: {}",
        stderr(&out)
    );
    assert_eq!(fs::read(&rotated_dec).unwrap(), plaintext);
    run_decrypt_expect_gate(
        &tmp,
        "rotated-old-key",
        &rotated_path,
        &k2_path,
        Some("kr-aad"),
        "key_id mismatch",
    );

    // Rotate refuses overwrite and rejects a tampered input with cleanup.
    let out = run(&[
        "assets",
        "rotate",
        enc_path.to_str().unwrap(),
        "--output",
        rotated_path.to_str().unwrap(),
        "--old-key-file",
        k2_path.to_str().unwrap(),
        "--new-key-file",
        k3_path.to_str().unwrap(),
        "--aad",
        "kr-aad",
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "rotate overwrite must be exit 2"
    );
    assert!(stderr(&out).contains("refusing to overwrite"));
    let mut tampered = enc_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tampered_path = tmp.path.join("tampered.enc");
    fs::write(&tampered_path, &tampered).unwrap();
    let tampered_out = tmp.path.join("tampered.rotated.enc");
    let out = run(&[
        "assets",
        "rotate",
        tampered_path.to_str().unwrap(),
        "--output",
        tampered_out.to_str().unwrap(),
        "--old-key-file",
        k2_path.to_str().unwrap(),
        "--new-key-file",
        k3_path.to_str().unwrap(),
        "--aad",
        "kr-aad",
    ]);
    assert_eq!(out.status.code(), Some(1), "tampered rotate must be exit 1");
    assert!(stderr(&out).contains("authentication failed"));
    assert!(!tampered_out.exists());

    // Legacy envelope rotates to streaming under k3.
    let legacy_rotated = tmp.path.join("legacy.rotated.enc");
    let out = run(&[
        "assets",
        "rotate",
        legacy_path.to_str().unwrap(),
        "--output",
        legacy_rotated.to_str().unwrap(),
        "--old-key-file",
        k1_path.to_str().unwrap(),
        "--new-key-file",
        k3_path.to_str().unwrap(),
        "--aad",
        "legacy-kr",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "legacy rotate: {}",
        stderr(&out)
    );
    let legacy_rotated_bytes = fs::read(&legacy_rotated).unwrap();
    let (legacy_header, _) = parse_stream_header(&legacy_rotated_bytes);
    assert_eq!(legacy_header["key_id"], k3_id);
    let legacy_rotated_dec = tmp.path.join("legacy.rotated.dec");
    let out = run(&[
        "assets",
        "decrypt",
        legacy_rotated.to_str().unwrap(),
        "--output",
        legacy_rotated_dec.to_str().unwrap(),
        "--key-file",
        k3_path.to_str().unwrap(),
        "--aad",
        "legacy-kr",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "legacy rotated decrypt: {}",
        stderr(&out)
    );
    assert_eq!(fs::read(&legacy_rotated_dec).unwrap(), legacy_plain);
}
