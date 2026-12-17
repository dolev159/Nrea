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
            "nrea-prov-it-{}-{}-{}",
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
    write_file(&root.join("runtime.bin"), "runtime-binary-data");
    write_file(&root.join("bin/app.dat"), "internal asset data");
    write_file(
        &root.join("src/main.c"),
        "int level_score(int level){ return level * 100; }\n",
    );
}

struct Prepared {
    tmp: TempDir,
    out_dir: PathBuf,
    key: PathBuf,
    pubkey: PathBuf,
    other_pub: PathBuf,
}

fn prepare(tag: &str) -> Prepared {
    let tmp = TempDir::new(tag);
    let rel = tmp.path.join("release");
    make_fixture(&rel);
    let key = tmp.path.join("key.json");
    let pubkey = tmp.path.join("pub.json");
    let other_key = tmp.path.join("other-key.json");
    let other_pub = tmp.path.join("other-pub.json");
    assert_eq!(
        run(&[
            "keygen",
            "--out",
            key.to_str().unwrap(),
            "--public-out",
            pubkey.to_str().unwrap()
        ])
        .status
        .code(),
        Some(0)
    );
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
    let out_dir = tmp.path.join("out");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "protect failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Prepared {
        tmp,
        out_dir,
        key,
        pubkey,
        other_pub,
    }
}

#[test]
fn attest_and_verify_roundtrip_with_schema_fields() {
    let p = prepare("roundtrip");
    let copy = p.tmp.path.join("provenance-copy.json");
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
        "--json",
        copy.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "attest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout(&out).contains("attested"));
    let prov_path = p.out_dir.join("nrea-provenance.json");
    assert!(prov_path.is_file());
    let prov = load_json(&prov_path);
    assert_eq!(prov, load_json(&copy));

    assert_eq!(prov["schema_version"], "1.0");
    assert_eq!(prov["payload_type"], "application/vnd.in-toto+json");
    assert_eq!(prov["public_key"].as_str().unwrap().len(), 64);
    assert_eq!(prov["statement_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(prov["signature"].as_str().unwrap().len(), 128);

    let manifest_bytes = fs::read(p.out_dir.join("nrea-manifest.json")).unwrap();
    let manifest_sha = nrea_core::fsutil::sha256_bytes(&manifest_bytes);
    let stmt = &prov["statement"];
    assert_eq!(stmt["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(stmt["predicate_type"], "https://slsa.dev/provenance/v1");
    let subject = &stmt["subject"][0];
    assert_eq!(subject["name"], "out");
    assert_eq!(subject["digest"]["sha256"], manifest_sha);
    let build = &stmt["predicate"]["build_definition"];
    assert_eq!(
        build["build_type"],
        "https://github.com/dolev159/Nrea/attest/v1"
    );
    let params = &build["external_parameters"];
    assert_eq!(params["profile"], "standard");
    assert_eq!(params["policy_name"], "nrea-standard");
    assert_eq!(params["tool"]["name"], "nrea");
    assert_eq!(params["tool"]["version"], nrea_core::TOOL_VERSION);
    assert_eq!(params["manifest_sha256"], manifest_sha);
    assert_eq!(params["file_count"], 2);
    let run_details = &stmt["predicate"]["run_details"];
    assert_eq!(run_details["builder"]["id"], "nrea");
    assert!(run_details["metadata"]["invocation_id"]
        .as_str()
        .unwrap()
        .starts_with("nrea-"));
    assert!(run_details["metadata"]["generated_utc"]
        .as_str()
        .unwrap()
        .ends_with('Z'));
    // No absolute local paths may leak into the attestation.
    let prov_text = fs::read_to_string(&prov_path).unwrap();
    assert!(!prov_text.contains(p.tmp.path.to_str().unwrap()));

    // Verify with the trusted key and provenance required.
    let pv_json = p.tmp.path.join("pv.json");
    let v_json = p.tmp.path.join("v.json");
    let out = run(&[
        "verify",
        p.out_dir.to_str().unwrap(),
        "--provenance",
        "--public-key",
        p.pubkey.to_str().unwrap(),
        "--json",
        v_json.to_str().unwrap(),
        "--provenance-json",
        pv_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout(&out).contains("provenance: OK"));
    let v = load_json(&v_json);
    assert_eq!(v["ok"], true);
    let pv = load_json(&pv_json);
    assert_eq!(pv["present"], true);
    assert_eq!(pv["valid"], true);
    assert_eq!(pv["signature_valid"], true);
    assert_eq!(pv["signature_trusted"], true);
    assert_eq!(pv["subject_digest_matches_manifest"], true);
    assert!(pv["issues"].as_array().unwrap().is_empty());

    // Plain verify still succeeds and reports provenance as OK.
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("provenance: OK"));
}

#[test]
fn strict_integrity_json_inputs_fail_closed() {
    let p = prepare("strict-json");
    let manifest_path = p.out_dir.join("nrea-manifest.json");
    let manifest_original = fs::read_to_string(&manifest_path).unwrap();
    let manifest_dup = manifest_original.replacen(
        "\"schema_version\": \"1.0\"",
        "\"schema_version\": \"1.0\", \"schema_version\": \"1.0\"",
        1,
    );
    fs::write(&manifest_path, manifest_dup).unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate JSON object key"),
        "{}",
        stderr(&out)
    );
    fs::write(&manifest_path, &manifest_original).unwrap();
    let nested_dup = manifest_original.replacen("\"path\": \"", "\"path\": \"x\", \"path\": \"", 1);
    fs::write(&manifest_path, nested_dup).unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate JSON object key"),
        "{}",
        stderr(&out)
    );
    fs::write(&manifest_path, b"{\"schema_version\":\"\xff\"}").unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("manifest is not valid UTF-8"),
        "{}",
        stderr(&out)
    );
    fs::write(&manifest_path, &manifest_original).unwrap();
    let mut manifest_value: Value = serde_json::from_str(&manifest_original).unwrap();
    let first_file = manifest_value["files"][0].clone();
    manifest_value["files"]
        .as_array_mut()
        .unwrap()
        .push(first_file);
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest_value).unwrap(),
    )
    .unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("manifest lists duplicate file path"),
        "{}",
        stderr(&out)
    );
    fs::write(&manifest_path, &manifest_original).unwrap();

    let sig_path = p.out_dir.join("nrea-manifest.sig.json");
    let sig_original = fs::read_to_string(&sig_path).unwrap();
    let sig_dup = sig_original.replacen(
        "\"schema_version\": \"1.0\"",
        "\"schema_version\": \"1.0\", \"schema_version\": \"1.0\"",
        1,
    );
    fs::write(&sig_path, sig_dup).unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate JSON object key"),
        "{}",
        stderr(&out)
    );
    fs::write(&sig_path, &sig_original).unwrap();
    fs::write(&sig_path, b"{\"schema_version\":\"\xff\"}").unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("signature is not valid UTF-8"),
        "{}",
        stderr(&out)
    );
    fs::write(&sig_path, &sig_original).unwrap();

    let prov_path = p.out_dir.join("nrea-provenance.json");
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let prov_original = fs::read_to_string(&prov_path).unwrap();
    let prov_dup = prov_original.replacen(
        "\"schema_version\": \"1.0\"",
        "\"schema_version\": \"1.0\", \"schema_version\": \"1.0\"",
        1,
    );
    fs::write(&prov_path, prov_dup).unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap(), "--provenance"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate JSON object key"),
        "{}",
        stderr(&out)
    );
    fs::write(&prov_path, &prov_original).unwrap();
    fs::write(&prov_path, b"{\"schema_version\":\"\xff\"}").unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap(), "--provenance"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("provenance is not valid UTF-8"),
        "{}",
        stderr(&out)
    );
    fs::write(&prov_path, &prov_original).unwrap();

    let invalid_pub = p.tmp.path.join("invalid-pub.json");
    fs::write(&invalid_pub, b"{\"public_key\":\"\xff\"}").unwrap();
    let out = run(&[
        "verify",
        p.out_dir.to_str().unwrap(),
        "--public-key",
        invalid_pub.to_str().unwrap(),
    ]);
    assert_ne!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("not valid UTF-8"), "{}", stderr(&out));

    let invalid_key = p.tmp.path.join("invalid-key.json");
    fs::create_dir_all(p.tmp.path.join("source2")).unwrap();
    fs::write(&invalid_key, b"{\"private_key\":\"\xff\"}").unwrap();
    let out = run(&[
        "protect",
        p.tmp.path.join("source2").to_str().unwrap(),
        "--output",
        p.tmp.path.join("protected2").to_str().unwrap(),
        "--sign-key",
        invalid_key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("not valid UTF-8"), "{}", stderr(&out));
}

#[test]
fn tampering_manifest_or_statement_fails_provenance() {
    let p = prepare("tamper");
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));

    let pv_json = p.tmp.path.join("pv.json");
    let v_json = p.tmp.path.join("v.json");

    // Tamper manifest file bytes (append whitespace): manifest still parses
    // and its signature still verifies, but provenance subject digest breaks.
    let manifest_path = p.out_dir.join("nrea-manifest.json");
    let manifest_original = fs::read(&manifest_path).unwrap();
    let mut modified = manifest_original.clone();
    modified.extend_from_slice(b"\n");
    fs::write(&manifest_path, &modified).unwrap();
    let out = run(&[
        "verify",
        p.out_dir.to_str().unwrap(),
        "--provenance",
        "--public-key",
        p.pubkey.to_str().unwrap(),
        "--json",
        v_json.to_str().unwrap(),
        "--provenance-json",
        pv_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v = load_json(&v_json);
    assert_eq!(v["ok"], true, "manifest verification should still pass");
    let pv = load_json(&pv_json);
    assert_eq!(pv["present"], true);
    assert_eq!(pv["valid"], false);
    assert_eq!(pv["subject_digest_matches_manifest"], false);
    assert!(!pv["issues"].as_array().unwrap().is_empty());
    fs::write(&manifest_path, &manifest_original).unwrap();

    // Tamper the statement inside nrea-provenance.json.
    let prov_path = p.out_dir.join("nrea-provenance.json");
    let prov_original = fs::read(&prov_path).unwrap();
    let mut prov: Value = serde_json::from_slice(&prov_original).unwrap();
    prov["statement"]["predicate"]["build_definition"]["external_parameters"]["profile"] =
        Value::String("tampered".into());
    fs::write(&prov_path, serde_json::to_string_pretty(&prov).unwrap()).unwrap();
    let out = run(&[
        "verify",
        p.out_dir.to_str().unwrap(),
        "--provenance",
        "--public-key",
        p.pubkey.to_str().unwrap(),
        "--provenance-json",
        pv_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let pv = load_json(&pv_json);
    assert_eq!(pv["valid"], false);
    assert_eq!(pv["signature_valid"], false);
    fs::write(&prov_path, &prov_original).unwrap();

    // Restored release verifies again.
    let out = run(&[
        "verify",
        p.out_dir.to_str().unwrap(),
        "--provenance",
        "--public-key",
        p.pubkey.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn wrong_public_key_and_untrusted_embedded_key() {
    let p = prepare("trust");
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let pv_json = p.tmp.path.join("pv.json");

    // Without a trusted public key the signature is cryptographically valid but
    // untrusted, so --provenance fails closed for authenticity.
    let out = run(&[
        "verify",
        p.out_dir.to_str().unwrap(),
        "--provenance",
        "--provenance-json",
        pv_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let pv = load_json(&pv_json);
    assert_eq!(pv["valid"], false);
    assert_eq!(pv["signature_valid"], true);
    assert_eq!(pv["signature_trusted"], Value::Null);
    assert!(pv["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i.as_str().unwrap().contains("provenance_untrusted")));

    // Wrong trusted public key fails provenance trust.
    let out = run(&[
        "verify",
        p.out_dir.to_str().unwrap(),
        "--provenance",
        "--public-key",
        p.other_pub.to_str().unwrap(),
        "--provenance-json",
        pv_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let pv = load_json(&pv_json);
    assert_eq!(pv["valid"], false);
    assert_eq!(pv["signature_trusted"], false);
}

#[test]
fn missing_provenance_and_attest_errors() {
    let p = prepare("missing");
    let pv_json = p.tmp.path.join("pv.json");

    // --provenance on a directory without provenance fails with provenance_invalid.
    let out = run(&[
        "verify",
        p.out_dir.to_str().unwrap(),
        "--provenance",
        "--public-key",
        p.pubkey.to_str().unwrap(),
        "--provenance-json",
        pv_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("provenance: FAILED"));
    let pv = load_json(&pv_json);
    assert_eq!(pv["present"], false);
    assert_eq!(pv["valid"], false);
    assert!(pv["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i.as_str().unwrap().contains("provenance_invalid")));

    // Plain verify without --provenance still passes and reports none.
    let out = run(&[
        "verify",
        p.out_dir.to_str().unwrap(),
        "--public-key",
        p.pubkey.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("provenance: none"));

    // Attest requires an existing signing key.
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.tmp.path.join("missing-key.json").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));

    // Attest requires an existing manifest.
    let empty = p.tmp.path.join("empty");
    fs::create_dir_all(&empty).unwrap();
    let out = run(&[
        "attest",
        empty.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
}
#[test]
fn key_paths_through_parent_junction_are_rejected_when_supported() {
    let p = prepare("junction-keys");
    let real_dir = p.tmp.path.join("real-keys");
    fs::create_dir_all(&real_dir).unwrap();
    fs::copy(&p.key, real_dir.join("signing-key.json")).unwrap();
    fs::copy(&p.pubkey, real_dir.join("public-key.json")).unwrap();
    let link = p.tmp.path.join("linked-keys");
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(&real_dir, &link).is_ok();
    #[cfg(windows)]
    let created = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            link.to_str().unwrap(),
            real_dir.to_str().unwrap(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if created {
        let release = p.tmp.path.join("release2");
        fs::create_dir_all(&release).unwrap();
        let out = run(&[
            "protect",
            release.to_str().unwrap(),
            "--output",
            p.tmp.path.join("out2").to_str().unwrap(),
            "--sign-key",
            link.join("signing-key.json").to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("symlink or reparse point"),
            "{}",
            stderr(&out)
        );
        let out = run(&[
            "verify",
            p.out_dir.to_str().unwrap(),
            "--public-key",
            link.join("public-key.json").to_str().unwrap(),
        ]);
        assert_ne!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("symlink or reparse point"),
            "{}",
            stderr(&out)
        );
        let _ = fs::remove_dir(&link);
    }
}
#[test]
fn attest_rejects_duplicate_paths_or_unsupported_manifest_metadata() {
    let p = prepare("attest-manifest");
    let manifest_path = p.out_dir.join("nrea-manifest.json");
    let original = fs::read_to_string(&manifest_path).unwrap();
    let mut value: Value = serde_json::from_str(&original).unwrap();
    let first = value["files"][0].clone();
    value["files"].as_array_mut().unwrap().push(first);
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&value).unwrap(),
    )
    .unwrap();
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate file path"),
        "{}",
        stderr(&out)
    );
    assert!(!p.out_dir.join("nrea-provenance.json").exists());

    let mut alias: Value = serde_json::from_str(&original).unwrap();
    let first_path = alias["files"][0]["path"].as_str().unwrap().to_string();
    let mut alias_copy = alias["files"][0].clone();
    alias_copy["path"] = Value::String(format!("./{first_path}"));
    alias["files"].as_array_mut().unwrap().push(alias_copy);
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&alias).unwrap(),
    )
    .unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate file path"),
        "{}",
        stderr(&out)
    );
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate file path"),
        "{}",
        stderr(&out)
    );
    assert!(!p.out_dir.join("nrea-provenance.json").exists());

    let mut slash_alias: Value = serde_json::from_str(&original).unwrap();
    let first_path = slash_alias["files"][0]["path"]
        .as_str()
        .unwrap()
        .to_string();
    let mut slash_copy = slash_alias["files"][0].clone();
    slash_copy["path"] = Value::String(first_path.replacen('/', "//", 1));
    slash_alias["files"]
        .as_array_mut()
        .unwrap()
        .push(slash_copy);
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&slash_alias).unwrap(),
    )
    .unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate file path"),
        "{}",
        stderr(&out)
    );
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("duplicate file path"),
        "{}",
        stderr(&out)
    );
    assert!(!p.out_dir.join("nrea-provenance.json").exists());

    let mut unsafe_path: Value = serde_json::from_str(&original).unwrap();
    unsafe_path["files"][0]["path"] = Value::String("../escape.txt".into());
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&unsafe_path).unwrap(),
    )
    .unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("manifest_invalid") && stderr(&out).contains("unsafe path"),
        "{}",
        stderr(&out)
    );
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("unsafe path"), "{}", stderr(&out));
    assert!(!p.out_dir.join("nrea-provenance.json").exists());

    for alias in [
        "bin/./app.dat",
        "bin//app.dat",
        "bin/app.dat/",
        "bin\\app.dat",
    ] {
        let mut single_alias: Value = serde_json::from_str(&original).unwrap();
        let first = single_alias["files"][0]["path"]
            .as_str()
            .unwrap()
            .to_string();
        let replaced = alias.replace("bin/app.dat", &first);
        single_alias["files"][0]["path"] = Value::String(replaced.clone());
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&single_alias).unwrap(),
        )
        .unwrap();
        let out = run(&["verify", p.out_dir.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(1), "{alias}: {}", stderr(&out));
        let verify_err = stderr(&out);
        assert!(
            verify_err.contains("manifest_invalid")
                && (verify_err.contains("canonical") || verify_err.contains("unsafe path")),
            "{alias}: {verify_err}"
        );
        let out = run(&[
            "attest",
            p.out_dir.to_str().unwrap(),
            "--sign-key",
            p.key.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(2), "{alias}: {}", stderr(&out));
        let attest_err = stderr(&out);
        assert!(
            attest_err.contains("not canonical") || attest_err.contains("unsafe path"),
            "{alias}: {attest_err}"
        );
        assert!(!p.out_dir.join("nrea-provenance.json").exists());
    }

    let mut bad: Value = serde_json::from_str(&original).unwrap();
    bad["schema_version"] = Value::String("9.9".into());
    fs::write(&manifest_path, serde_json::to_string_pretty(&bad).unwrap()).unwrap();
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("unsupported manifest schema_version"),
        "{}",
        stderr(&out)
    );
    assert!(!p.out_dir.join("nrea-provenance.json").exists());
    let mut bad_alg: Value = serde_json::from_str(&original).unwrap();
    bad_alg["algorithm"] = Value::String("md5".into());
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&bad_alg).unwrap(),
    )
    .unwrap();
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("unsupported manifest algorithm"),
        "{}",
        stderr(&out)
    );
    assert!(!p.out_dir.join("nrea-provenance.json").exists());
    let mut bad_count: Value = serde_json::from_str(&original).unwrap();
    bad_count["file_count"] = Value::Number(999.into());
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&bad_count).unwrap(),
    )
    .unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("file_count"), "{}", stderr(&out));
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("file_count"), "{}", stderr(&out));
    assert!(!p.out_dir.join("nrea-provenance.json").exists());

    let mut bad_total: Value = serde_json::from_str(&original).unwrap();
    bad_total["total_bytes"] = Value::Number(999.into());
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&bad_total).unwrap(),
    )
    .unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("total_bytes"), "{}", stderr(&out));
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("total_bytes"), "{}", stderr(&out));
    assert!(!p.out_dir.join("nrea-provenance.json").exists());

    let mut overflow: Value = serde_json::from_str(&original).unwrap();
    overflow["files"][0]["size"] = Value::Number(u64::MAX.into());
    overflow["files"][1]["size"] = Value::Number(1u64.into());
    overflow["file_count"] = Value::Number(2u64.into());
    overflow["total_bytes"] = Value::Number(0u64.into());
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&overflow).unwrap(),
    )
    .unwrap();
    let out = run(&["verify", p.out_dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("overflow"), "{}", stderr(&out));
    let out = run(&[
        "attest",
        p.out_dir.to_str().unwrap(),
        "--sign-key",
        p.key.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("overflow"), "{}", stderr(&out));
    assert!(!p.out_dir.join("nrea-provenance.json").exists());
    fs::write(&manifest_path, original).unwrap();
}

#[test]
fn verify_and_attest_enforce_manifest_invariants() {
    let prepared = prepare("invariants");
    let root = prepared.out_dir.to_str().unwrap();
    let manifest = prepared.out_dir.join("nrea-manifest.json");
    let provenance = prepared.out_dir.join("nrea-provenance.json");
    let report = prepared.tmp.path.join("verification.json");
    let original = load_json(&manifest);
    let reason = "invalid sha256";
    let attest = ["attest", root, "--sign-key", prepared.key.to_str().unwrap()];
    for digest in [
        "f".repeat(63),
        "A".repeat(64),
        "z".repeat(64),
        "0".repeat(65),
    ] {
        let mut value = original.clone();
        value["files"][0]["sha256"] = digest.into();
        fs::write(&manifest, serde_json::to_vec(&value).unwrap()).unwrap();
        let out = run(&["verify", root, "--json", report.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        let result = load_json(&report);
        assert_eq!(result["manifest_ok"], false);
        assert!(
            result["issues"].as_array().unwrap().iter().any(|issue| {
                issue["kind"] == "manifest_invalid"
                    && issue["detail"].as_str().unwrap().contains(reason)
            }),
            "expected {reason}: {result}"
        );
        fs::remove_file(&report).unwrap();
        let out = run(&attest);
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(stderr(&out).contains(reason), "{}", stderr(&out));
        assert!(!provenance.exists());
    }
    let mut reordered = original;
    reordered["files"].as_array_mut().unwrap().reverse();
    fs::write(&manifest, serde_json::to_vec(&reordered).unwrap()).unwrap();
    assert!(run(&attest).status.success());
    assert!(run(&[
        "verify",
        root,
        "--provenance",
        "--public-key",
        prepared.pubkey.to_str().unwrap()
    ])
    .status
    .success());
}
