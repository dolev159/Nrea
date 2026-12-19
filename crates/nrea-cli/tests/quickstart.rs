use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn nrea_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nrea"))
}

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/quickstart")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("nrea-quickstart-{}-{}", std::process::id(), nanos));
        fs::create_dir_all(&path).expect("temp dir");
        let path = path.canonicalize().expect("canonical temp dir");
        TempDir { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(nrea_bin())
        .args(args)
        .output()
        .expect("run nrea")
}

#[test]
fn quickstart_scan_protect_vm_verify_and_tamper_fail() {
    let tmp = TempDir::new();
    let sample = fixture();
    assert!(sample.join("license.nrea").is_file());

    let scan_json = tmp.path.join("scan.json");
    let scan = run(&[
        "--no-config",
        "scan",
        sample.to_str().unwrap(),
        "--json",
        scan_json.to_str().unwrap(),
    ]);
    assert!(
        scan.status.code() == Some(0) || scan.status.code() == Some(1),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let scan_text = fs::read_to_string(&scan_json).expect("scan json");
    assert!(
        scan_text.contains("\"total\":") && !scan_text.contains("\"total\": 0"),
        "expected at least one scan finding: {scan_text}"
    );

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

    let output = tmp.path.join("protected");
    let protect = run(&[
        "--no-config",
        "protect",
        sample.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--vm",
        "--sign-key",
        key.to_str().unwrap(),
    ]);
    assert!(
        protect.status.success() || protect.status.code() == Some(1),
        "{}",
        String::from_utf8_lossy(&protect.stderr)
    );
    assert!(!output.join("license.nrea").exists());
    let module = output.join("license.nreavm");
    assert!(module.is_file());
    let bytes = fs::read(&module).unwrap();
    assert!(!bytes
        .windows(b"NREA-DEMO-LICENSE-KEY".len())
        .any(|w| w == b"NREA-DEMO-LICENSE-KEY"));

    let granted = run(&[
        "vm",
        "exec",
        "--module",
        module.to_str().unwrap(),
        "--entry",
        "license_ok",
        "--arg",
        "NREA-DEMO-LICENSE-KEY",
    ]);
    assert!(granted.status.success());
    assert_eq!(String::from_utf8_lossy(&granted.stdout).trim(), "true");

    let verify = run(&[
        "verify",
        output.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
        "--require-signature",
    ]);
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );

    let mut tampered = bytes;
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    fs::write(&module, tampered).unwrap();
    let verify_bad = run(&[
        "verify",
        output.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
        "--require-signature",
    ]);
    assert_eq!(verify_bad.status.code(), Some(1));
}
