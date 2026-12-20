//! Validate real CLI JSON outputs against the dedicated schemas in `schemas/`.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn nrea_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nrea"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("nrea-schema-{tag}-{}-{nanos}", std::process::id()));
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

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn load_schema(name: &str) -> Value {
    let path = repo_root().join("schemas").join(name);
    serde_json::from_str(&fs::read_to_string(&path).unwrap())
        .unwrap_or_else(|e| panic!("read schema {}: {e}", path.display()))
}

fn assert_valid(schema_name: &str, instance: &Value) {
    let schema = load_schema(schema_name);
    let validator =
        jsonschema::validator_for(&schema).unwrap_or_else(|e| panic!("compile {schema_name}: {e}"));
    if let Err(error) = validator.validate(instance) {
        panic!("{schema_name} rejected CLI output: {error}\n{instance}");
    }
}

fn assert_invalid(schema_name: &str, instance: &Value) {
    let schema = load_schema(schema_name);
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(
        validator.validate(instance).is_err(),
        "{schema_name} accepted invalid instance {instance}"
    );
}

fn write_release(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("app.dat"), b"playable\n").unwrap();
    fs::write(dir.join("src/main.c"), b"int main(){return 0;}\n").unwrap();
}

#[test]
fn committed_schema_examples_match_their_schemas() {
    let root = repo_root().join("schemas/examples");
    let cases = [
        ("verify.schema.json", "verify.json"),
        ("doctor.schema.json", "doctor.json"),
        ("sbom.schema.json", "sbom.json"),
        ("compare.schema.json", "compare.json"),
        ("benchmark.schema.json", "benchmark.json"),
        ("scan.schema.json", "scan.json"),
        ("plan.schema.json", "plan.json"),
        ("protect.schema.json", "protect.json"),
        ("assets-cli.schema.json", "assets-cli.json"),
        ("assets-verify.schema.json", "assets-verify.json"),
        ("assets-encrypt.schema.json", "assets-encrypt.json"),
        ("assets-decrypt.schema.json", "assets-decrypt.json"),
        ("assets-rotate.schema.json", "assets-rotate.json"),
        ("ai-scan.schema.json", "ai-scan.json"),
        ("sarif.schema.json", "sarif.json"),
        ("report.schema.json", "scan.json"),
    ];
    for (schema, example) in cases {
        let valid = load_json(&root.join("valid").join(example));
        assert_valid(schema, &valid);
        let invalid = load_json(&root.join("invalid").join(example));
        assert_invalid(schema, &invalid);
    }
}

#[test]
fn cli_json_outputs_validate_against_dedicated_schemas() {
    let t = TempDir::new("cli");
    let rel = t.path.join("release");
    write_release(&rel);
    let staged = t.path.join("staged");

    let scan_json = t.path.join("scan.json");
    let _ = run(&[
        "--no-config",
        "--color",
        "never",
        "scan",
        rel.to_str().unwrap(),
        "--json",
        scan_json.to_str().unwrap(),
    ]);
    assert_valid("scan.schema.json", &load_json(&scan_json));
    assert_valid("report.schema.json", &load_json(&scan_json));

    let plan_json = t.path.join("plan.json");
    let plan = run(&[
        "--no-config",
        "plan",
        scan_json.to_str().unwrap(),
        "--json",
        plan_json.to_str().unwrap(),
    ]);
    assert_eq!(
        plan.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    assert_valid("plan.schema.json", &load_json(&plan_json));

    let protect_json = t.path.join("protect.json");
    let protect = run(&[
        "--no-config",
        "protect",
        rel.to_str().unwrap(),
        "--output",
        staged.to_str().unwrap(),
        "--json",
        protect_json.to_str().unwrap(),
    ]);
    assert_eq!(
        protect.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&protect.stderr)
    );
    assert_valid("protect.schema.json", &load_json(&protect_json));

    let verify_json = t.path.join("verify.json");
    let _ = run(&[
        "--no-config",
        "verify",
        staged.to_str().unwrap(),
        "--json",
        verify_json.to_str().unwrap(),
    ]);
    assert_valid("verify.schema.json", &load_json(&verify_json));

    let compare_json = t.path.join("compare.json");
    let compare = run(&[
        "--no-config",
        "compare",
        rel.to_str().unwrap(),
        staged.to_str().unwrap(),
        "--json",
        compare_json.to_str().unwrap(),
    ]);
    assert_eq!(compare.status.code(), Some(0));
    assert_valid("compare.schema.json", &load_json(&compare_json));

    let bench_json = t.path.join("bench.json");
    let bench = run(&[
        "--no-config",
        "benchmark",
        staged.to_str().unwrap(),
        "--json",
        bench_json.to_str().unwrap(),
    ]);
    assert_eq!(bench.status.code(), Some(0));
    assert_valid("benchmark.schema.json", &load_json(&bench_json));

    let doctor_json = t.path.join("doctor.json");
    let doctor = run(&[
        "--no-config",
        "doctor",
        "--json",
        doctor_json.to_str().unwrap(),
    ]);
    assert_eq!(doctor.status.code(), Some(0));
    assert_valid("doctor.schema.json", &load_json(&doctor_json));

    let sbom = run(&["--no-config", "sbom", staged.to_str().unwrap()]);
    assert_eq!(sbom.status.code(), Some(0));
    let sbom_json: Value = serde_json::from_slice(&sbom.stdout).unwrap();
    assert_valid("sbom.schema.json", &sbom_json);

    let assets_json = t.path.join("assets.json");
    let assets = run(&[
        "--no-config",
        "assets",
        "manifest",
        staged.to_str().unwrap(),
        "--json",
        assets_json.to_str().unwrap(),
    ]);
    assert_eq!(
        assets.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&assets.stderr)
    );
    assert_valid("assets-cli.schema.json", &load_json(&assets_json));
    assert_valid(
        "assets.schema.json",
        &load_json(&staged.join("nrea-assets.json")),
    );

    let assets_verify = t.path.join("assets-verify.json");
    let _ = run(&[
        "--no-config",
        "assets",
        "verify",
        staged.to_str().unwrap(),
        "--json",
        assets_verify.to_str().unwrap(),
    ]);
    assert_valid("assets-verify.schema.json", &load_json(&assets_verify));

    let sarif_out = t.path.join("scan.sarif");
    let _ = run(&[
        "--no-config",
        "scan",
        rel.to_str().unwrap(),
        "--sarif",
        sarif_out.to_str().unwrap(),
    ]);
    let sarif = load_json(&sarif_out);
    assert_valid("sarif.schema.json", &sarif);
    nrea_report::validate_sarif_structure(&sarif).unwrap();

    let report_json = t.path.join("report.json");
    let report = run(&[
        "--no-config",
        "report",
        "--input",
        scan_json.to_str().unwrap(),
        "--format",
        "json",
        "--output",
        report_json.to_str().unwrap(),
    ]);
    assert_eq!(report.status.code(), Some(0));
    assert_valid("scan.schema.json", &load_json(&report_json));
    assert_valid("report.schema.json", &load_json(&report_json));

    let ai_json = t.path.join("ai-scan.json");
    let _ = run(&[
        "--no-config",
        "ai",
        "scan",
        rel.to_str().unwrap(),
        "--json",
        ai_json.to_str().unwrap(),
    ]);
    assert_valid("ai-scan.schema.json", &load_json(&ai_json));

    let harden_json = t.path.join("harden.json");
    let harden = run(&[
        "--no-config",
        "harden",
        rel.to_str().unwrap(),
        "--output",
        t.path.join("hardened").to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.dat",
        "--dry-run",
        "--json",
        harden_json.to_str().unwrap(),
    ]);
    if harden.status.code() == Some(0) && harden_json.exists() {
        assert_valid("harden.schema.json", &load_json(&harden_json));
    }

    let key = t.path.join("asset.key");
    let keygen = run(&[
        "--no-config",
        "assets",
        "keygen",
        "--out",
        key.to_str().unwrap(),
    ]);
    assert_eq!(
        keygen.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let plain = t.path.join("secret.dat");
    fs::write(&plain, b"synthetic-secret\n").unwrap();
    let enc = t.path.join("secret.dat.enc");
    let enc_json = t.path.join("encrypt.json");
    let encrypt = run(&[
        "--no-config",
        "assets",
        "encrypt",
        plain.to_str().unwrap(),
        "--output",
        enc.to_str().unwrap(),
        "--key-file",
        key.to_str().unwrap(),
        "--json",
        enc_json.to_str().unwrap(),
    ]);
    assert_eq!(
        encrypt.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&encrypt.stderr)
    );
    assert_valid("assets-encrypt.schema.json", &load_json(&enc_json));

    let dec = t.path.join("secret.out");
    let dec_json = t.path.join("decrypt.json");
    let decrypt = run(&[
        "--no-config",
        "assets",
        "decrypt",
        enc.to_str().unwrap(),
        "--output",
        dec.to_str().unwrap(),
        "--key-file",
        key.to_str().unwrap(),
        "--json",
        dec_json.to_str().unwrap(),
    ]);
    assert_eq!(decrypt.status.code(), Some(0));
    assert_valid("assets-decrypt.schema.json", &load_json(&dec_json));

    let key2 = t.path.join("asset2.key");
    let _ = run(&[
        "--no-config",
        "assets",
        "keygen",
        "--out",
        key2.to_str().unwrap(),
    ]);
    let rotated = t.path.join("secret.rot");
    let rot_json = t.path.join("rotate.json");
    let rotate = run(&[
        "--no-config",
        "assets",
        "rotate",
        enc.to_str().unwrap(),
        "--output",
        rotated.to_str().unwrap(),
        "--old-key-file",
        key.to_str().unwrap(),
        "--new-key-file",
        key2.to_str().unwrap(),
        "--json",
        rot_json.to_str().unwrap(),
    ]);
    assert_eq!(
        rotate.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rotate.stderr)
    );
    assert_valid("assets-rotate.schema.json", &load_json(&rot_json));

    let attest_json = t.path.join("attest.json");
    let signing = t.path.join("sign.json");
    let _ = run(&["--no-config", "keygen", "--out", signing.to_str().unwrap()]);
    let protect_signed = t.path.join("signed-stage");
    let _ = run(&[
        "--no-config",
        "protect",
        rel.to_str().unwrap(),
        "--output",
        protect_signed.to_str().unwrap(),
        "--sign-key",
        signing.to_str().unwrap(),
    ]);
    let attest = run(&[
        "--no-config",
        "attest",
        protect_signed.to_str().unwrap(),
        "--sign-key",
        signing.to_str().unwrap(),
        "--json",
        attest_json.to_str().unwrap(),
    ]);
    assert_eq!(
        attest.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&attest.stderr)
    );
    assert_valid("provenance.schema.json", &load_json(&attest_json));

    let provenance_json = t.path.join("provenance-verify.json");
    let _ = run(&[
        "--no-config",
        "verify",
        protect_signed.to_str().unwrap(),
        "--provenance",
        "--provenance-json",
        provenance_json.to_str().unwrap(),
    ]);
    assert_valid(
        "provenance-verify.schema.json",
        &load_json(&provenance_json),
    );
}
