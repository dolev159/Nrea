use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn nrea() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nrea"))
}

fn temp(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!("nrea-vm-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn protect_vm_quickstart_scan_protect_verify_tamper() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sample-game");
    let work = temp("e2e");
    let key = work.join("private.json");
    let public = work.join("public.json");
    let output = work.join("protected");

    let scan = Command::new(nrea())
        .args(["--no-config", "scan", root.to_str().unwrap(), "--json"])
        .arg(work.join("scan.json"))
        .output()
        .unwrap();
    assert_eq!(
        scan.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );

    let keygen = Command::new(nrea())
        .args([
            "--no-config",
            "keygen",
            "--out",
            key.to_str().unwrap(),
            "--public-out",
            public.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        keygen.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen.stderr)
    );

    let protect = Command::new(nrea())
        .args([
            "--no-config",
            "protect",
            root.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--vm",
            "--sign-key",
            key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    // Remaining findings after protect may still trip the policy gate (exit 1).
    assert!(
        matches!(protect.status.code(), Some(0) | Some(1)),
        "protect --vm failed: {}\n{}",
        String::from_utf8_lossy(&protect.stdout),
        String::from_utf8_lossy(&protect.stderr)
    );
    assert!(output.join("logic/license.nrea.nreavm").is_file());
    assert!(!output.join("logic/license.nrea").exists());

    let run = Command::new(nrea())
        .args([
            "--no-config",
            "vm",
            "run",
            output.join("logic/license.nrea.nreavm").to_str().unwrap(),
            "--func",
            "check_license",
            "--arg",
            "424242",
            "--public-key",
            public.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "1");

    let verify = Command::new(nrea())
        .args([
            "--no-config",
            "verify",
            output.to_str().unwrap(),
            "--public-key",
            public.to_str().unwrap(),
            "--require-signature",
        ])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );

    let target = output.join("game.dat");
    let mut bytes = fs::read(&target).unwrap();
    bytes[0] ^= 0x01;
    fs::write(&target, bytes).unwrap();
    let tampered = Command::new(nrea())
        .args([
            "--no-config",
            "verify",
            output.to_str().unwrap(),
            "--public-key",
            public.to_str().unwrap(),
            "--require-signature",
        ])
        .output()
        .unwrap();
    assert_eq!(tampered.status.code(), Some(1));
    let _ = fs::remove_dir_all(&work);
}
