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
            "nrea-vm-cli-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).unwrap();
        let path = path.canonicalize().unwrap();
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

#[test]
fn vm_compile_exec_matches_license_logic_and_fails_closed_on_tamper() {
    let tmp = TempDir::new("exec");
    let src = tmp.path.join("license.nrea");
    let module = tmp.path.join("license.nreavm");
    let sample = run(&["vm", "sample", "--output", src.to_str().unwrap()]);
    assert!(sample.status.success(), "{:?}", sample);
    let compiled = run(&[
        "vm",
        "compile",
        "--source",
        src.to_str().unwrap(),
        "--output",
        module.to_str().unwrap(),
    ]);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let bytes = fs::read(&module).unwrap();
    assert!(
        !bytes
            .windows(b"NREA-DEMO-LICENSE-KEY".len())
            .any(|w| w == b"NREA-DEMO-LICENSE-KEY"),
        "sealed module leaked the license string"
    );

    let ok = run(&[
        "vm",
        "exec",
        "--module",
        module.to_str().unwrap(),
        "--entry",
        "license_ok",
        "--arg",
        "NREA-DEMO-LICENSE-KEY",
    ]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "true");

    let bad = run(&[
        "vm",
        "exec",
        "--module",
        module.to_str().unwrap(),
        "--entry",
        "license_ok",
        "--arg",
        "wrong",
    ]);
    assert!(bad.status.success());
    assert_eq!(String::from_utf8_lossy(&bad.stdout).trim(), "false");

    let mut tampered = bytes;
    let idx = tampered.len() / 2;
    tampered[idx] ^= 0x01;
    fs::write(&module, tampered).unwrap();
    let fail = run(&[
        "vm",
        "exec",
        "--module",
        module.to_str().unwrap(),
        "--entry",
        "license_ok",
        "--arg",
        "NREA-DEMO-LICENSE-KEY",
    ]);
    assert!(!fail.status.success(), "tampered module must fail closed");
}

#[test]
fn protect_vm_strips_plaintext_source_and_verify_detects_tamper() {
    let tmp = TempDir::new("protect");
    let release = tmp.path.join("release");
    let output = tmp.path.join("protected");
    write_file(&release.join("license.nrea"), nrea_vm_sample());
    write_file(&release.join("app.js"), "console.log('ok');\n");
    write_file(&release.join("README.txt"), "quickstart sample\n");

    let key = tmp.path.join("key.json");
    let pubkey = tmp.path.join("pub.json");
    let keygen = run(&[
        "keygen",
        "--out",
        key.to_str().unwrap(),
        "--public-out",
        pubkey.to_str().unwrap(),
    ]);
    assert!(keygen.status.success());

    let protect = run(&[
        "protect",
        release.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--vm",
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert!(
        protect.status.success() || protect.status.code() == Some(1),
        "protect --vm failed: {}",
        String::from_utf8_lossy(&protect.stderr)
    );
    assert!(
        !output.join("license.nrea").exists(),
        "plaintext VM source must be stripped from the staged copy"
    );
    assert!(output.join("license.nreavm").exists());
    assert!(output.join("nrea-vm-runtime.js").exists());

    let verify = run(&[
        "verify",
        output.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
        "--require-signature",
    ]);
    assert!(
        verify.status.success(),
        "verify after protect --vm: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    let module = output.join("license.nreavm");
    let mut bytes = fs::read(&module).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&module, bytes).unwrap();
    let verify_bad = run(&[
        "verify",
        output.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
        "--require-signature",
    ]);
    assert_eq!(verify_bad.status.code(), Some(1));
}

fn nrea_vm_sample() -> &'static str {
    r#"
fn license_ok(key) {
    return key == "NREA-DEMO-LICENSE-KEY";
}
fn can_enter(score, lives) {
    return score >= 1000 && lives > 0;
}
"#
}

#[test]
fn env_example_is_not_a_scan_finding() {
    let tmp = TempDir::new("env");
    write_file(&tmp.path.join(".env.example"), "API_KEY=changeme\n");
    write_file(&tmp.path.join(".env"), "APP_MODE=dev\n");
    let json = tmp.path.join("scan.json");
    let scan = run(&[
        "scan",
        tmp.path.to_str().unwrap(),
        "--json",
        json.to_str().unwrap(),
    ]);
    assert!(scan.status.code() == Some(0) || scan.status.code() == Some(1));
    let report: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json).unwrap()).unwrap();
    let paths: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["path"].as_str())
        .collect();
    assert!(
        !paths.iter().any(|p| p.ends_with(".env.example")),
        "template .env.example must not be a finding: {paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|p| p.ends_with(".env") && !p.ends_with(".env.example")),
        "live .env must still be flagged: {paths:?}"
    );
}
